"""Real decoys on Incus. Built in Phase 1.

Notes from the Phase 0 spike (see spike-results.md):
- always pass --uid, --gid and --mode to `incus file push`
- `incus file push` does not refuse to overwrite, so check the path first
- mtime is set afterwards with `incus exec ... touch -d`; ctime and Birth cannot be backdated
- store the identity with `incus config set <name> user.identity_id=<id>`
"""

import base64
import binascii
import hashlib
import http.client
import json
import logging
import os
import posixpath
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from datetime import UTC, datetime

from ..errors import BackendError
from ..events import emit, emit_error
from ..models import (
    SSH_USERS,
    AllocateResponse,
    ContainerSummary,
    Credential,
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
INCUS_BIN = os.getenv("INCUS_BIN", "incus")
GOLDEN_IMAGE = os.getenv("GOLDEN_IMAGE", "golden-base")
DECOY_PROFILE = os.getenv("DECOY_PROFILE", "decoy")
POOL_KEY = "user.pool"  # "creating", "warm" or "allocated"
IDENTITY_KEY = "user.identity_id"  # who owns this container
MAX_DIFF_ENTRIES = 20000
ZFS_BIN = os.getenv("ZFS_BIN", "zfs")
ZFS_POOL = os.getenv("ZFS_POOL", "warm-pool")
ALLOC_SNAPSHOT = "alloc"
DIFF_CHANGE_MAP = {"+": "added", "-": "deleted", "M": "modified", "R": "renamed"}
DIFF_TYPE_MAP = {
    "F": "file",
    "/": "dir",
    "@": "symlink",
    "|": "fifo",
    "=": "socket",
    "B": "block",
    "C": "char",
}
_ZFS_OCTAL_RE = re.compile(rb"\\([0-7]{4})")
KEY_TYPES = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")
SYNC_STATUS_PATH = "/opt/portal/data/sync_status.json"
DEFAULT_SYNC_SOURCE_HOST = "alex-db01.corp.vessara.com"
SYNC_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MIN_SYNC_DT = datetime(2026, 12, 3, 6, 0, 0, tzinfo=UTC)


class IncusError(Exception):
    """An incus command failed, timed out, or could not be started."""


def _int_env(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError as e:
        raise ValueError(f"{name} must be a whole number, got {raw!r}") from e
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}")
    return value


def _incus(*args: str, timeout: int = 30, stdin: str | None = None) -> str:
    """Run `incus <args>` and return stdout. Never uses a shell."""
    cmd = [INCUS_BIN, *args]
    try:
        r = subprocess.run(
            cmd,
            input=stdin,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as e:
        raise IncusError(f"timed out after {timeout}s: {' '.join(cmd)}") from e
    except OSError as e:
        raise IncusError(f"cannot run incus: {e}") from e
    if r.returncode != 0:
        raise IncusError(f"{' '.join(cmd)} failed ({r.returncode}): {r.stderr.strip()}")
    return r.stdout


def _zfs_diff(name: str, timeout: int = 60) -> str:
    """Run host-side `zfs diff -H -F -t` against the allocation snapshot."""
    snap = f"{ZFS_POOL}/containers/{name}@snapshot-{ALLOC_SNAPSHOT}"
    cmd = [ZFS_BIN, "diff", "-H", "-F", "-t", snap]
    try:
        r = subprocess.run(
            cmd, check=False, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired as e:
        raise IncusError(f"timed out after {timeout}s: {' '.join(cmd)}") from e
    except OSError as e:
        raise IncusError(f"cannot run zfs: {e}") from e
    if r.returncode != 0:
        raise IncusError(f"{' '.join(cmd)} failed ({r.returncode}): {r.stderr.strip()}")
    return r.stdout


def _unescape_zfs_path(raw: str) -> str:
    raw_bytes = raw.encode("utf-8", errors="surrogateescape")
    decoded = _ZFS_OCTAL_RE.sub(lambda m: bytes([int(m.group(1), 8)]), raw_bytes)
    return decoded.decode("utf-8", errors="replace")


def _rootfs_rel(raw_path: str) -> str | None:
    """Convert host ZFS path under .../rootfs/<rel> to /<rel>, or None if outside rootfs."""
    if "/rootfs/" not in raw_path:
        return None
    return "/" + _unescape_zfs_path(raw_path.split("/rootfs/", 1)[1])


def _is_diff_noise(path: str) -> bool:
    return (
        path == "/run"
        or path.startswith("/run/")
        or path.startswith("/var/log/journal/")
        or path.startswith("/tmp/systemd-private-")
    )


def _parse_zfs_diff(raw: str) -> tuple[list[dict], bool]:
    """Parse `zfs diff -H -F -t` lines: `<epoch>\\t<change>\\t<type>\\t<path>[\\t<new>]`."""
    entries: list[dict] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        ts_raw, change_code, ftype_code, path_raw = (
            parts[0],
            parts[1],
            parts[2],
            parts[3],
        )
        change = DIFF_CHANGE_MAP.get(change_code)
        if not change:
            continue
        ftype = DIFF_TYPE_MAP.get(ftype_code, "other")
        if ftype == "dir" and change == "modified":
            continue
        path = _rootfs_rel(path_raw)
        if not path or _is_diff_noise(path):
            continue
        entry: dict[str, str] = {"change": change, "type": ftype, "path": path}
        try:
            entry["ts"] = datetime.fromtimestamp(float(ts_raw), tz=UTC).isoformat()
        except (TypeError, ValueError, OverflowError):
            pass
        if change == "renamed" and len(parts) >= 5:
            new_path = _rootfs_rel(parts[4])
            if new_path:
                entry["new_path"] = new_path
        entries.append(entry)
    truncated = len(entries) > MAX_DIFF_ENTRIES
    return entries[:MAX_DIFF_ENTRIES], truncated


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


def _sample_resources(container_id: str, row: dict) -> tuple[dict | None, Resources]:
    """Sample CPU over 0.5 s plus current memory, disk and process counters."""
    first = _cpu_ns(row)
    time.sleep(0.5)  # cpu usage is a running total, so take two samples
    latest = _row(container_id)
    sample = latest or row
    state = sample.get("state") or {}
    cpu_pct = max(0.0, (_cpu_ns(sample) - first) / 0.5e9 * 100)
    resources = Resources(
        cpu_pct=round(cpu_pct, 1),
        mem_bytes=int((state.get("memory") or {}).get("usage", 0) or 0),
        disk_bytes=int(
            ((state.get("disk") or {}).get("root") or {}).get("usage", 0) or 0
        ),
        processes=int(state.get("processes", 0) or 0),
    )
    return latest, resources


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


def _mtime_of(name: str, path: str) -> int | None:
    try:
        return int(_exec(name, "stat", "-c", "%Y", "--", path).strip())
    except (IncusError, ValueError):
        return None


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
    except IncusError as e:
        raise BackendError(
            "inject_failed", f"unknown {what} {value!r} in the container"
        ) from e
    return int(out.strip().split(":")[2])


class IncusBackend:
    def __init__(self, evidence_dir: str | None = None):
        self.pool_size = _int_env("POOL_SIZE", 2, 0)
        self.max_containers = _int_env("MAX_CONTAINERS", 2, 1)
        self.max_age_s = _int_env("MAX_SESSION_SECONDS", 7200, 60)
        self.resources_interval_s = _int_env("RESOURCES_INTERVAL_SECONDS", 30, 5)
        self.evidence_dir = evidence_dir or os.getenv(
            "EVIDENCE_DIR", "/tmp/honey-evidence"
        )

        self._lock = threading.Lock()  # allocate: one container per identity
        self._wake = threading.Event()  # "please check the pool now"
        self._stop = threading.Event()
        self._inject_lock = threading.Lock()
        self._destroy_lock = threading.Lock()

        try:
            for r in _list_decoys():  # leftovers from a crashed build
                if r["config"].get(POOL_KEY) == "creating":
                    _delete(r["name"])
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e)) from e

        threading.Thread(
            target=self._backstop_loop, name="backstop", daemon=True
        ).start()
        threading.Thread(
            target=self._resources_loop, name="resources", daemon=True
        ).start()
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
        now = time.time()
        for r in _list_decoys():
            pool, raw = r["config"].get(POOL_KEY), r["config"].get(ALLOCATED_AT_KEY)
            if pool == "destroying":  # a destroy that failed earlier: retry it
                reason = "backstop_retry"
            elif pool == "allocated" and raw:
                try:
                    allocated_at = float(raw)
                except (TypeError, ValueError):
                    try:
                        allocated_at = datetime.fromisoformat(str(raw)).timestamp()
                    except (TypeError, ValueError, OverflowError):
                        continue
                if now - allocated_at <= self.max_age_s:
                    continue
                reason = "backstop"
            else:
                continue
            log.warning("backstop (%s): destroying %s", reason, r["name"])
            try:
                self.destroy(r["name"], reason=reason)
            except BackendError as e:
                log.warning("backstop destroy failed: %s", e)

    def _resources_loop(self) -> None:
        while not self._stop.wait(self.resources_interval_s):
            try:
                self._resources_once()
            except Exception as e:  # noqa: BLE001 - the thread must survive anything
                log.warning("resources loop failed: %s", e)

    def _resources_once(self) -> None:
        for r in _list_decoys():
            if r["config"].get(POOL_KEY) != "allocated" or r["status"] != "Running":
                continue
            name = r["name"]
            try:
                latest, res = _sample_resources(name, r)
            except IncusError as e:
                log.warning("resources sample failed for %s: %s", name, e)
                continue
            if (
                not latest
                or latest.get("config", {}).get(POOL_KEY) != "allocated"
                or latest.get("status") != "Running"
            ):
                continue
            emit(
                "container.resources",
                latest["config"].get(IDENTITY_KEY),
                {
                    "container_id": name,
                    "cpu_pct": res.cpu_pct,
                    "mem_bytes": res.mem_bytes,
                    "disk_bytes": res.disk_bytes,
                    "processes": res.processes,
                },
            )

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
                emit_error(
                    "refill",
                    f"pool refill failed ({type(e).__name__})",
                    container_id=None,
                    identity_id=None,
                )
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

    def allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse:
        try:
            with self._lock:
                try:
                    return self._allocate(identity_id, credentials=credentials)
                except IncusError as e:
                    raise BackendError("allocate_failed", str(e)) from e
        finally:
            self._wake.set()  # refill the pool in the background

    def _allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse:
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
            self.destroy(mine["name"], reason="stale_replaced")
            rows = [r for r in rows if r["name"] != mine["name"]]

        running = [
            r
            for r in rows
            if r["config"].get(POOL_KEY) in ("allocated", "destroying")
            and r["status"] == "Running"
        ]
        if len(running) >= self.max_containers:
            raise BackendError(
                "pool_empty",
                f"already at the maximum of {self.max_containers} containers",
            )

        name, ip = self._take_warm(rows) or self._build_now()

        _incus("config", "set", name, f"{IDENTITY_KEY}={identity_id}")
        _incus("config", "set", name, f"{ALLOCATED_AT_KEY}={time.time():.6f}")
        _incus("config", "set", name, f"{POOL_KEY}=allocated")
        if credentials:
            self._set_credentials(name, identity_id, credentials)
        self._refresh_sync_status(name, identity_id)
        self._take_alloc_snapshot(name, identity_id)
        emit(
            "container.allocated",
            identity_id,
            {"container_id": name, "reused": False},
        )
        return AllocateResponse(container_id=name, ip=ip, ssh_port=22, reused=False)

    def _take_alloc_snapshot(self, name: str, identity_id: str) -> None:
        """Best-effort ZFS snapshot after setup so destroy can run host-side zfs diff."""
        try:
            _incus("snapshot", "create", name, ALLOC_SNAPSHOT)
        except Exception as e:  # noqa: BLE001 - must never fail allocation
            log.warning("alloc snapshot failed for %s: %s", name, e)
            emit_error(
                "save_diff",
                f"alloc snapshot failed ({type(e).__name__})",
                container_id=name,
                identity_id=identity_id,
            )

    def _set_credentials(
        self, name: str, identity_id: str, credentials: list[Credential]
    ) -> None:
        """Set per-visitor OS password(s) via chpasswd on stdin. Fail closed on error."""
        chpasswd_input = "\n".join(f"{c.username}:{c.password}" for c in credentials) + "\n"
        try:
            _incus("exec", "-T", name, "--", "chpasswd", stdin=chpasswd_input)
        except Exception as e:  # noqa: BLE001 - fail closed on any error
            log.warning("setting credentials failed for %s (%s)", name, type(e).__name__)
            emit_error(
                "credentials",
                f"setting credentials failed ({type(e).__name__})",
                container_id=name,
                identity_id=identity_id,
            )
            _delete(name)
            raise BackendError(
                "allocate_failed", "failed to apply container credentials"
            ) from None

    def _refresh_sync_status(self, name: str, identity_id: str) -> None:
        """Best-effort refresh of /opt/portal/data/sync_status.json on new allocation."""
        tmp_path = None
        try:
            existing: dict = {}
            try:
                raw = _exec(name, "cat", "--", SYNC_STATUS_PATH)
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    existing = parsed
            except (IncusError, ValueError):
                pass
            sync_dt = max(datetime.now(UTC), MIN_SYNC_DT)
            payload = {
                **existing,
                "source_host": existing.get("source_host") or DEFAULT_SYNC_SOURCE_HOST,
                "status": existing.get("status") or "ok",
                "last_sync_at": sync_dt.strftime(SYNC_UTC_FORMAT),
            }
            portal_gid = _resolve_id(name, "g", "portal")
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as f:
                tmp_path = f.name
                f.write(json.dumps(payload, indent=2) + "\n")
            _incus(
                "file",
                "push",
                tmp_path,
                f"{name}{SYNC_STATUS_PATH}",
                "--uid",
                "0",
                "--gid",
                str(portal_gid),
                "--mode",
                "0644",
            )
        except Exception as e:  # noqa: BLE001 - must never fail allocation
            log.warning("sync_status refresh failed for %s: %s", name, e)
            emit_error(
                "sync_status",
                f"sync_status refresh failed ({type(e).__name__})",
                container_id=name,
                identity_id=identity_id,
            )
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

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
                emit_error(
                    "inject",
                    f"file injection failed ({type(e).__name__})",
                    container_id=container_id,
                    identity_id=row["config"].get(IDENTITY_KEY),
                )
                raise BackendError("inject_failed", str(e)) from e

    def _inject(
        self, name: str, row: dict, path: str, req: InjectRequest
    ) -> InjectResponse:
        try:
            data = base64.b64decode("".join(req.content_b64.split()), validate=True)
        except (binascii.Error, ValueError) as e:
            raise BackendError("inject_failed", f"invalid base64 content: {e}") from e

        mode = "0" + req.mode[-3:]
        uid, gid = _resolve_id(name, "u", req.owner), _resolve_id(name, "g", req.group)
        parent = posixpath.dirname(path)
        missing = _missing_dirs(name, parent)
        existing_parent = posixpath.dirname(missing[0]) if missing else parent
        # the deepest folder that already exists must not be, or sit behind, a symlink
        _check_no_symlink(name, existing_parent)
        if _exists(name, path):
            raise BackendError("path_exists", f"{path} already exists")

        mtime_ts = None
        mtime_arg = None
        if req.mtime is not None:
            m = req.mtime if req.mtime.tzinfo else req.mtime.replace(tzinfo=UTC)
            mtime_ts = int(m.timestamp())
            mtime_arg = f"@{mtime_ts}"

        try:
            # contract 3.2: parents get the file's uid/gid and mode 0750
            for d in missing:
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
                    mode,
                    timeout=60,
                )
        except IncusError:
            try:  # undo partial work: the first folder we created, or the file itself
                _exec(name, "rm", "-rf", "--", (missing or [path])[0])
            except IncusError:
                pass
            raise

        mtime_set = None
        if mtime_arg is not None:  # best effort, never an error
            for d in missing:
                try:
                    _exec(name, "touch", "-d", mtime_arg, "--", d)
                except IncusError:
                    pass
            try:
                _exec(name, "touch", "-d", mtime_arg, "--", path)
                mtime_set = True
            except IncusError:
                mtime_set = False

        emit(
            "container.injected",
            row["config"].get(IDENTITY_KEY),
            {
                "container_id": name,
                "path": path,
                "mode": mode,
                "owner": req.owner,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
        )
        return InjectResponse(ok=True, path=path, mtime_set=mtime_set)

    def _get(self, container_id: str, allow_destroying: bool = False) -> dict:
        if not is_container_id(container_id):
            raise BackendError("not_found", f"unknown container {container_id}")
        try:
            row = _row(container_id)
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e)) from e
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
            latest, resources = _sample_resources(container_id, row)
        except IncusError as e:
            raise BackendError("backend_unavailable", str(e)) from e
        row = latest or row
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
            resources=resources,
        )

    def destroy(self, container_id: str, reason: str = "api") -> DestroyResponse:
        if not is_container_id(container_id):
            return DestroyResponse(destroyed=True, diff_saved=False)  # not ours
        with self._destroy_lock:  # a second destroy waits, then finds it gone
            try:
                row = _row(container_id)
            except IncusError as e:
                raise BackendError("destroy_failed", str(e)) from e
            if not row:
                return DestroyResponse(destroyed=True, diff_saved=False)
            pool = row["config"].get(POOL_KEY)
            if pool not in ("allocated", "destroying"):
                raise BackendError("not_found", "not an allocated decoy")
            identity = row["config"].get(IDENTITY_KEY)
            try:
                # 1. refuse new injects, hide from list and allocate (survives a restart)
                with self._inject_lock:
                    _incus("config", "set", container_id, f"{POOL_KEY}=destroying")
            except IncusError as e:
                log.warning("failed to mark %s destroying: %s", container_id, e)
            diff_saved = self._save_diff(container_id, identity)  # 2. evidence first
            last_error = None
            for attempt in range(3):
                try:  # 3. delete, even if the diff failed
                    _incus("delete", "-f", container_id, timeout=60)
                    last_error = None
                    break
                except IncusError as e:
                    last_error = e
                    try:
                        still_there = bool(_row(container_id))
                    except IncusError:
                        still_there = True
                    if not still_there:
                        last_error = None
                        break
                    if attempt < 2:
                        time.sleep(1)
            if last_error is not None:
                emit_error(
                    "destroy",
                    f"container delete failed after 3 attempts ({type(last_error).__name__})",
                    container_id=container_id,
                    identity_id=identity,
                )
                raise BackendError("destroy_failed", str(last_error))
            emit(
                "container.destroyed",
                identity,
                {
                    "container_id": container_id,
                    "diff_saved": diff_saved,
                },
            )  # 4.
            return DestroyResponse(destroyed=True, diff_saved=diff_saved)

    def _save_diff(self, name: str, identity: str | None) -> bool:
        """Host-side `zfs diff` against the allocation snapshot. Runs outside the decoy."""
        tmp_path = None
        try:
            out = _zfs_diff(name)
            entries, truncated = _parse_zfs_diff(out)
            payload = {
                "method": "zfs_diff",
                "truncated": truncated,
                "entries": entries,
            }

            os.makedirs(self.evidence_dir, mode=0o700, exist_ok=True)
            target_path = os.path.join(self.evidence_dir, f"{name}.diff.json")
            with tempfile.NamedTemporaryFile(
                "w",
                dir=self.evidence_dir,
                prefix=f".{name}.",
                suffix=".tmp",
                delete=False,
            ) as f:
                tmp_path = f.name
                json.dump(payload, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, target_path)
            tmp_path = None

            emit(
                "container.diff_saved",
                identity,
                {"container_id": name, "location": self.evidence_dir},
            )
            return True
        except Exception as e:  # noqa: BLE001 - evidence must never block the delete
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            emit_error(
                "save_diff",
                f"diff save failed ({type(e).__name__})",
                container_id=name,
                identity_id=identity,
            )
            return False

    def list_containers(self) -> ListContainersResponse:
        try:
            rows = _list_decoys()
        except IncusError as e:
            raise BackendError("list_failed", str(e)) from e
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
