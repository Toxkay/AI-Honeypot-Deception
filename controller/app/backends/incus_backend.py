"""Real decoys on Incus. Built in Phase 1.

Notes from the Phase 0 spike (see spike-results.md):
- always pass --uid, --gid and --mode to `incus file push`
- `incus file push` does not refuse to overwrite, so check the path first
- mtime is set afterwards with `incus exec ... touch -d`; ctime and Birth cannot be backdated
- store the identity with `incus config set <name> user.identity_id=<id>`
"""

import base64
import http.client
import json
import logging
import os
import posixpath
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from datetime import UTC, datetime
from typing import Any

from ..errors import BackendError
from ..events import emit
from ..models import (
    AllocateResponse,
    ContainerSummary,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
    Resources,
)
from ..paths import is_container_id, validate_path

log = logging.getLogger("backend.incus")

ALLOCATED_AT_KEY = "user.allocated_at"
ZFS_DATASET = os.getenv("ZFS_CONTAINERS_DATASET", "")  # e.g. "default/containers"
BASELINE = "baseline"
INCUS_BIN = os.getenv("INCUS_BIN", "incus")
GOLDEN_IMAGE = os.getenv("GOLDEN_IMAGE", "golden-base")
DECOY_PROFILE = os.getenv("DECOY_PROFILE", "decoy")
POOL_KEY = "user.pool"  # "creating", "warm" or "allocated"
IDENTITY_KEY = "user.identity_id"  # who owns this container
SSH_USERS = ("deploy", "admin", "backup")
KEY_TYPES = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")


class IncusError(Exception):
    """An incus command failed, timed out, or could not be started."""


def _int_env(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number, got {raw!r}")
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}")
    return value


def _incus(*args: str, timeout: int = 30) -> str:
    """Run `incus <args>` and return stdout. Never uses a shell."""
    cmd = [INCUS_BIN, *args]
    try:
        r = subprocess.run(
            cmd, check=False, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        raise IncusError(f"timed out after {timeout}s: {' '.join(cmd)}")
    except OSError as e:
        raise IncusError(f"cannot run incus: {e}")
    if r.returncode != 0:
        raise IncusError(f"{' '.join(cmd)} failed ({r.returncode}): {r.stderr.strip()}")
    return r.stdout


def _list_decoys() -> list[dict]:
    """All instances that are ours: names like decoy-1a2b3c4d. Others are ignored."""
    rows = json.loads(_incus("list", "--format", "json"))
    return [r for r in rows if is_container_id(r["name"])]


def _ip_of(row: dict) -> str:
    """The container's IPv4 address, or "" if it has none yet (or is stopped)."""
    nets = (row.get("state") or {}).get("network") or {}
    for addr in (nets.get("eth0") or {}).get("addresses", []):
        if addr.get("family") == "inet" and addr.get("scope") == "global":
            return addr["address"]
    return ""


def _proxy_key() -> str:
    """The proxy's public key from PROXY_PUBLIC_KEY. One line, known key type."""
    key = os.getenv("PROXY_PUBLIC_KEY", "").strip()
    if not key or "\n" in key or "\r" in key or not key.startswith(KEY_TYPES):
        raise IncusError("PROXY_PUBLIC_KEY must be one OpenSSH public key line")
    return key


def _wait(check, what: str, timeout: float = 20.0, interval: float = 0.5):
    """Call check() until it returns something truthy, or give up."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(interval)
    raise IncusError(f"timed out waiting for {what}")


def _row(name: str) -> dict:
    return next((r for r in _list_decoys() if r["name"] == name), {})


def _cpu_ns(row: dict) -> int:
    return int(((row.get("state") or {}).get("cpu") or {}).get("usage", 0) or 0)


def _state_of(row: dict) -> str:
    if row["config"].get(POOL_KEY) == "destroying":
        return "destroying"
    if row["status"] == "Running":
        return "running" if _ip_of(row) else "starting"
    return "starting" if row["status"] == "Starting" else "stopped"


def _iso(raw: str) -> str:
    return datetime.fromisoformat(raw).astimezone(UTC).isoformat()


def _ssh_ready(ip: str) -> bool:
    """sshd sends its banner as soon as we connect."""
    try:
        with socket.create_connection((ip, 22), timeout=2) as s:
            s.settimeout(2)
            return s.recv(64).startswith(b"SSH-")
    except OSError:
        return False


def _healthz_ok(ip: str) -> bool:
    try:
        with urllib.request.urlopen(f"http://{ip}/healthz", timeout=2) as r:
            return r.status == 200 and r.read(16).strip() == b"ok"
    except (OSError, http.client.HTTPException):
        return False


def _install_proxy_key(name: str, key: str) -> None:
    """authorized_keys for each login user: dir 0700, file 0600, owned by that user."""
    with tempfile.NamedTemporaryFile("w", suffix=".pub") as f:
        f.write(key + "\n")
        f.flush()
        for user in SSH_USERS:
            entry = _incus("exec", name, "--", "getent", "passwd", user).strip()
            uid, gid = entry.split(":")[2:4]  # name:x:uid:gid:...
            _incus(
                "exec",
                name,
                "--",
                "install",
                "-d",
                "-m",
                "0700",
                "-o",
                uid,
                "-g",
                gid,
                f"/home/{user}/.ssh",
            )
            _incus(
                "file",
                "push",
                f.name,
                f"{name}/home/{user}/.ssh/authorized_keys",
                "--uid",
                uid,
                "--gid",
                gid,
                "--mode",
                "0600",
            )


def _delete(name: str) -> None:
    try:
        _incus("delete", "-f", name)
    except IncusError:
        pass  # best effort: this runs while cleaning up another failure


def _create_warm() -> str:
    """Build one ready-to-hand-out container and return its name."""
    key = _proxy_key()  # fail early, before creating anything
    name = "decoy-" + secrets.token_hex(4)
    try:
        _incus(
            "init",
            GOLDEN_IMAGE,
            name,
            "-p",
            DECOY_PROFILE,
            "-c",
            f"{POOL_KEY}=creating",
        )
        _incus("start", name)
        ip = _wait(lambda: _ip_of(_row(name)), "an IP address")
        _wait(lambda: _ssh_ready(ip), "sshd")
        _wait(lambda: _healthz_ok(ip), "/healthz")
        _install_proxy_key(name, key)
        _incus("snapshot", "create", name, BASELINE)
        _incus("config", "set", name, f"{POOL_KEY}=warm")  # last: now it is claimable
    except Exception:
        _delete(name)
        raise
    return name


def _exec(name: str, *cmd: str, timeout: int = 30) -> str:
    return _incus("exec", name, "--", *cmd, timeout=timeout)


def _yes(name: str, script: str, path: str) -> bool:
    out = _exec(
        name, "sh", "-c", f"if {script}; then echo yes; else echo no; fi", "sh", path
    )
    return out.strip() == "yes"


def _exists(name: str, path: str) -> bool:  # true for a dangling symlink too
    return _yes(name, 'test -e "$1" || test -L "$1"', path)


def _is_dir(name: str, path: str) -> bool:
    return _yes(name, 'test -d "$1"', path)


def _missing_dirs(name: str, parent: str) -> list[str]:
    missing, current = [], ""
    for part in [p for p in parent.split("/") if p]:
        current += "/" + part
        if missing:
            missing.append(current)
        elif not _is_dir(name, current):
            if _exists(name, current):
                raise BackendError(
                    "inject_failed", f"{current} exists and is not a folder"
                )
            missing.append(current)
    return missing


def _check_no_symlink(name: str, ancestor: str) -> None:
    if _exec(name, "readlink", "-f", "--", ancestor).strip() != ancestor:
        raise BackendError("path_invalid", "path goes through a symlink")


def _resolve_id(name: str, kind: str, value: str) -> int:
    if value.isdigit():
        return int(value)
    db, what = ("passwd", "user") if kind == "u" else ("group", "group")
    try:
        out = _exec(name, "getent", db, value)
    except IncusError:
        raise BackendError(
            "inject_failed", f"unknown {what} {value!r} in the container"
        )
    return int(out.strip().split(":")[2])


def _rootfs_rel(p: str) -> str | None:
    """Turn a host path from `zfs diff` into the path seen inside the container."""
    i = p.find("/rootfs/")
    return p[i + 7 :] if i >= 0 else None  # "/rootfs" is 7 chars, keeps the leading "/"


class IncusBackend:
    def __init__(self):
        self.pool_size = _int_env("POOL_SIZE", 2, 0)
        self.max_containers = _int_env("MAX_CONTAINERS", 2, 1)
        self.max_age_s = _int_env("MAX_SESSION_SECONDS", 7200, 60)
        self.evidence_dir = os.getenv("EVIDENCE_DIR", "/var/lib/decoy-evidence")
        self._lock = threading.Lock()  # allocate: one container per identity
        self._wake = threading.Event()  # "please check the pool now"
        self._stop = threading.Event()
        self._inject_lock = threading.Lock()
        self._destroy_lock = threading.Lock()
        threading.Thread(
            target=self._backstop_loop, name="backstop", daemon=True
        ).start()

        try:
            for r in _list_decoys():  # leftovers from a crashed build
                if r["config"].get(POOL_KEY) == "creating":
                    _delete(r["name"])
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e))
        self._thread = threading.Thread(
            target=self._refill_loop, name="pool-refill", daemon=True
        )
        self._thread.start()
        self._wake.set()  # fill the pool right away

    def close(self) -> None:
        """Stop background threads (used by tests)."""
        self._stop.set()
        self._wake.set()

    def _backstop_loop(self) -> None:
        while not self._stop.wait(60):
            try:
                self._backstop_once()
            except Exception as e:  # noqa: BLE001
                log.warning("backstop failed: %s", e)

    def _backstop_once(self) -> None:
        now = datetime.now(UTC)
        for r in _list_decoys():
            pool, raw = r["config"].get(POOL_KEY), r["config"].get(ALLOCATED_AT_KEY)
            if pool == "destroying":  # a destroy that failed earlier: retry it
                due = True
            elif pool == "allocated" and raw:
                due = (
                    now - datetime.fromisoformat(raw)
                ).total_seconds() > self.max_age_s
            else:
                continue
            if due:
                log.warning("backstop: destroying %s", r["name"])
                try:
                    self.destroy(r["name"])
                except BackendError as e:
                    log.warning("backstop destroy failed: %s", e)

    def _refill_loop(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(timeout=30)  # woken by allocate, or every 30 s
            self._wake.clear()
            if self._stop.is_set():
                break
            try:
                self._refill_once()
            except Exception as e:  # noqa: BLE001 - the thread must survive anything
                log.warning("pool refill failed: %s", e)
                self._stop.wait(5)  # back off before the next try

    def _refill_once(self) -> None:
        rows = _list_decoys()
        for r in rows:  # a warm container that is not running is useless
            if r["config"].get(POOL_KEY) == "warm" and r["status"] != "Running":
                log.warning("removing dead warm container %s", r["name"])
                _delete(r["name"])
        warm = [
            r
            for r in rows
            if r["config"].get(POOL_KEY) == "warm" and r["status"] == "Running"
        ]
        for _ in range(self.pool_size - len(warm)):
            log.info("pool: building warm container")
            _create_warm()

    def allocate(self, identity_id: str) -> AllocateResponse:
        with self._lock:
            try:
                resp = self._allocate(identity_id)
            except IncusError as e:
                raise BackendError("allocate_failed", str(e))
        self._wake.set()  # refill the pool in the background
        return resp

    def _allocate(self, identity_id: str) -> AllocateResponse:
        rows = _list_decoys()
        owned = [r for r in rows if r["config"].get(POOL_KEY) == "allocated"]

        mine = next(
            (r for r in owned if r["config"].get(IDENTITY_KEY) == identity_id), None
        )
        if mine is not None:
            ip = _ip_of(mine)
            if mine["status"] == "Running" and ip:
                emit(
                    "container.allocated",
                    identity_id,
                    {"container_id": mine["name"], "reused": True},
                )
                return AllocateResponse(
                    container_id=mine["name"], ip=ip, ssh_port=22, reused=True
                )
            log.warning("replacing stale container %s", mine["name"])
            _delete(mine["name"])  # stale: stopped, or no address
            owned.remove(mine)

        running = [r for r in owned if r["status"] == "Running"]
        if len(running) >= self.max_containers:
            raise BackendError(
                "pool_empty",
                f"already at the maximum of {self.max_containers} containers",
            )

        name, ip = self._take_warm(rows) or self._build_now()

        _incus("config", "set", name, f"{IDENTITY_KEY}={identity_id}")
        _incus(
            "config", "set", name, f"{ALLOCATED_AT_KEY}={datetime.now(UTC).isoformat()}"
        )
        _incus("config", "set", name, f"{POOL_KEY}=allocated")
        emit(
            "container.allocated",
            identity_id,
            {"container_id": name, "reused": False},
        )
        return AllocateResponse(container_id=name, ip=ip, ssh_port=22, reused=False)

    def _take_warm(self, rows: list[dict]) -> tuple[str, str] | None:
        """A warm container that still answers, or None."""
        for r in rows:
            if r["config"].get(POOL_KEY) != "warm" or r["status"] != "Running":
                continue
            ip = _ip_of(r)
            if ip and _ssh_ready(ip) and _healthz_ok(ip):
                return r["name"], ip
            log.warning("warm container %s failed its check, removing", r["name"])
            _delete(r["name"])
        return None

    def _build_now(self) -> tuple[str, str]:
        """The pool was empty: build one right now."""
        log.warning("pool empty, building a container on demand")
        name = _create_warm()
        return name, _ip_of(_row(name))

    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse:
        path = validate_path(req.path)
        with self._inject_lock:  # check and write as one step
            row = self._get(container_id)  # not_found if unknown, warm or destroying
            try:
                return self._inject(container_id, row, path, req)
            except IncusError as e:
                raise BackendError("inject_failed", str(e))

    def _inject(
        self, name: str, row: dict, path: str, req: InjectRequest
    ) -> InjectResponse:
        data = base64.b64decode(req.content_b64)
        uid, gid = _resolve_id(name, "u", req.owner), _resolve_id(name, "g", req.group)
        parent = posixpath.dirname(path)
        missing = _missing_dirs(name, parent)
        # the deepest folder that already exists must not be, or sit behind, a symlink
        _check_no_symlink(name, posixpath.dirname(missing[0]) if missing else parent)
        if _exists(name, path):
            raise BackendError("path_exists", f"{path} already exists")

        try:
            for (
                d
            ) in missing:  # contract 3.2: parents get the file's uid/gid and mode 0750
                _exec(
                    name,
                    "install",
                    "-d",
                    "-m",
                    "0750",
                    "-o",
                    str(uid),
                    "-g",
                    str(gid),
                    d,
                )
            with tempfile.NamedTemporaryFile() as f:  # temp file is 0600 on the host
                f.write(data)
                f.flush()
                _incus(
                    "file",
                    "push",
                    f.name,
                    f"{name}{path}",
                    "--uid",
                    str(uid),
                    "--gid",
                    str(gid),
                    "--mode",
                    req.mode,
                    timeout=60,
                )
        except IncusError:
            try:  # undo partial work: the first folder we created, or the file itself
                _exec(name, "rm", "-rf", "--", (missing or [path])[0])
            except IncusError:
                pass
            raise

        mtime_set = None
        if req.mtime is not None:  # best effort, never an error
            m = req.mtime if req.mtime.tzinfo else req.mtime.replace(tzinfo=UTC)
            try:
                _exec(name, "touch", "-d", f"@{int(m.timestamp())}", "--", path)
                mtime_set = True
            except IncusError:
                mtime_set = False

        emit(
            "container.injected",
            row["config"].get(IDENTITY_KEY),
            {"container_id": name, "path": path, "mode": req.mode, "owner": req.owner},
        )
        return InjectResponse(ok=True, path=path, mtime_set=mtime_set)

    def _get(self, container_id: str, allow_destroying: bool = False) -> dict:
        if not is_container_id(container_id):
            raise BackendError("not_found", f"unknown container {container_id}")
        try:
            row = _row(container_id)
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e))
        pool = row.get("config", {}).get(POOL_KEY) if row else None
        if pool == "destroying" and not allow_destroying:
            raise BackendError(
                "not_found", f"container {container_id} is being destroyed"
            )
        if pool not in ("allocated", "destroying"):
            raise BackendError("not_found", f"unknown container {container_id}")
        return row

    def report(self, container_id: str) -> ReportResponse:
        row = self._get(container_id, allow_destroying=True)
        try:
            first = _cpu_ns(row)
            time.sleep(0.5)  # cpu usage is a running total, so take two samples
            row = _row(container_id) or row
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e))
        state = row.get("state") or {}
        cpu_pct = max(0.0, (_cpu_ns(row) - first) / 0.5e9 * 100)
        started = row.get("last_used_at") or ""
        uptime = 0
        if row["status"] == "Running" and not started.startswith("1970"):
            uptime = max(
                0,
                int(
                    (
                        datetime.now(UTC) - datetime.fromisoformat(started)
                    ).total_seconds()
                ),
            )
        return ReportResponse(
            container_id=container_id,
            identity_id=row["config"].get(IDENTITY_KEY, ""),
            state=_state_of(row),
            created_at=_iso(row["created_at"]),
            uptime_s=uptime,
            resources=Resources(
                cpu_pct=round(cpu_pct, 1),
                mem_bytes=int((state.get("memory") or {}).get("usage", 0) or 0),
                disk_bytes=int(
                    ((state.get("disk") or {}).get("root") or {}).get("usage", 0) or 0
                ),
                processes=int(state.get("processes", 0) or 0),
            ),
        )

    def destroy(self, container_id: str) -> DestroyResponse:
        if not is_container_id(container_id):
            return DestroyResponse(destroyed=True, diff_saved=False)
        with self._destroy_lock:  # a second call waits, then finds it gone
            try:
                row = _row(container_id)
            except IncusError as e:
                raise BackendError("destroy_failed", str(e))
            if not row:
                return DestroyResponse(destroyed=True, diff_saved=False)  # idempotent
            if row["config"].get(POOL_KEY) not in ("allocated", "destroying"):
                raise BackendError(
                    "not_found", "not an allocated decoy"
                )  # never touch pool members
            identity = row["config"].get(IDENTITY_KEY)

            try:  # 1. refuse new injects
                _incus("config", "set", container_id, f"{POOL_KEY}=destroying")
            except IncusError as e:
                log.warning("could not mark %s destroying: %s", container_id, e)
            diff_saved = self._save_diff(container_id, identity)  # 2. evidence first
            for attempt in range(3):  # 3. delete anyway
                try:
                    _incus("delete", "-f", container_id, timeout=60)
                    break
                except IncusError as e:
                    try:
                        if not _row(container_id):
                            break  # it is gone
                    except IncusError:
                        pass  # cannot tell: keep retrying
                    if attempt == 2:
                        raise BackendError("destroy_failed", str(e))
                    time.sleep(1)
            emit(
                "container.destroyed",
                identity,
                {"container_id": container_id, "diff_saved": diff_saved},
            )
            return DestroyResponse(destroyed=True, diff_saved=diff_saved)

    def _save_diff(self, name: str, identity) -> bool:
        """Changes since the baseline snapshot, written to EVIDENCE_DIR.

        `zfs diff -H -t` prints tab-separated lines:
            <time>  <change>  <path>              (change is M, +, -)
            <time>  R         <old path>  <new path>
        Without -t there is no time column, which made every line get skipped.
        """
        try:
            if not ZFS_DATASET:
                raise IncusError("ZFS_CONTAINERS_DATASET is not set")
            r = subprocess.run(
                ["zfs", "diff", "-H", "-t", f"{ZFS_DATASET}/{name}@snapshot-{BASELINE}"],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            kinds = {
                "M": 0,
                "+": 1,
                "-": 2,
                "R": 0,
            }  # same Kind numbers as the Docker diff
            items = []
            for line in r.stdout.splitlines():
<<<<<<< HEAD
                parts = line.split("\t")
                if len(parts) < 3:
                    continue
                ts, change, path = parts[0], parts[1], _rootfs_rel(parts[2])
                if path is None:
                    continue
                item: dict[str, Any] = {"Path": path, "Kind": kinds.get(change, 0)}
                try:
                    item["Time"] = float(ts)
                except ValueError:
                    pass
                if change == "R" and len(parts) > 3:
                    item["NewPath"] = _rootfs_rel(parts[3])
                items.append(item)

            if not items:  # a used container always changes something
                raise IncusError(f"zfs diff gave no usable lines: {r.stdout[:200]!r}")
=======
                parts = line.split("\t")  # time, change, path
                i = parts[2].find("/rootfs/") if len(parts) > 2 else -1
                if i >= 0:
                    items.append(
                        {"Path": parts[2][i + 7 :], "Kind": kinds.get(parts[1], 0)}
                    )
>>>>>>> 88248e26219980b24c7865c02ffdfe0bfa74b466
            os.makedirs(self.evidence_dir, exist_ok=True)
            with open(os.path.join(self.evidence_dir, f"{name}.diff.json"), "w") as f:
                json.dump(items, f)
            return True
        except Exception as e:  # noqa: BLE001 - evidence must never block the delete
            log.warning("diff failed for %s: %s", name, e)
            return False

    def list_containers(self) -> ListContainersResponse:
        try:
            rows = _list_decoys()
        except IncusError as e:
            raise BackendError("list_failed", str(e))
        items = []
        for r in rows:
            if r["config"].get(POOL_KEY) != "allocated" or r["status"] != "Running":
                continue
            ip = _ip_of(r)
            if not ip:
                continue
            items.append(
                ContainerSummary(
                    container_id=r["name"],
                    identity_id=r["config"].get(IDENTITY_KEY, ""),
                    ip=ip,
                    state="running",
                    created_at=_iso(r["created_at"]),
                )
            )
        return ListContainersResponse(containers=items)
