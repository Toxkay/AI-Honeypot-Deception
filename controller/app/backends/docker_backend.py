"""Development stand-in for the Incus backend.

It behaves the same from the caller's point of view, but it is NOT a real decoy:
no init system, no sshd, no real isolation. Never use it for cage tests.
"""

import base64
import io
import json
import logging
import os
import posixpath
import re
import secrets
import tarfile
import threading
import time
from datetime import UTC, datetime

import docker
from docker.errors import DockerException, NotFound

from ..errors import BackendError
from ..events import emit, emit_error
from ..models import (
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

LABEL_MANAGED = "honey.managed"
LABEL_IDENTITY = "honey.identity_id"
log = logging.getLogger("backend.docker")


def build_tar(
    path: str,
    data: bytes,
    mode: int,
    uid: int,
    gid: int,
    mtime: int,
    missing_dirs: list[str] | tuple[str, ...] = (),
) -> bytes:
    """Build a tar holding one file plus any missing parent folders.

    Same behavior as the Incus spike: created folders get the file's uid and gid
    and mode 0750.
    """
    buf = io.BytesIO()
    now = int(time.time())
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for d in missing_dirs:
            info = tarfile.TarInfo(name=d.lstrip("/"))
            info.type = tarfile.DIRTYPE
            info.mode = 0o750
            info.uid = uid
            info.gid = gid
            info.mtime = now
            tar.addfile(info)
        info = tarfile.TarInfo(name=path.lstrip("/"))
        info.size = len(data)
        info.mode = mode
        info.uid = uid
        info.gid = gid
        info.mtime = mtime
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _parse_docker_time(value: str) -> datetime:
    """Docker timestamps have nanoseconds and a trailing Z."""
    value = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
    return datetime.fromisoformat(value)


def _cpu_pct(stats: dict) -> float:
    try:
        cpu = stats["cpu_stats"]
        pre = stats["precpu_stats"]
        cpu_delta = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
        sys_delta = cpu["system_cpu_usage"] - pre["system_cpu_usage"]
        ncpu = cpu.get("online_cpus") or 1
        if sys_delta > 0 and cpu_delta >= 0:
            return round(cpu_delta / sys_delta * ncpu * 100.0, 2)
    except (KeyError, TypeError):
        pass
    return 0.0


def _max_containers() -> int:
    """MAX_CONTAINERS env var, default 2. Must be a whole number of at least 1."""
    raw = os.getenv("MAX_CONTAINERS", "2")
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"MAX_CONTAINERS must be a whole number, got {raw!r}")
    if value < 1:
        raise ValueError(f"MAX_CONTAINERS must be at least 1, got {value}")
    return value


class DockerBackend:
    def __init__(
        self, client=None, image: str | None = None, evidence_dir: str | None = None
    ):
        self.client = client or docker.from_env()
        self.image = image or os.getenv("DECOY_IMAGE", "debian:12")
        self.evidence_dir = evidence_dir or os.getenv(
            "EVIDENCE_DIR", "/tmp/honey-evidence"
        )
        # Optional: attach decoys to this Docker network (for example an internal one
        # created by docker compose). Unset means Docker's default bridge.
        self.network = os.getenv("DECOY_NETWORK") or None
        # Second check for A's limits.max_containers (Backend contract section 7).
        self.max_containers = _max_containers()
        self._lock = threading.Lock()  # allocate: one container per identity
        self._destroy_lock = threading.Lock()  # destroy: one at a time
        self._inject_lock = threading.Lock()  # inject: check and write as one step
        self._destroying: set[str] = set()

    # ---------------------------------------------------------------- allocate
    def allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse:
        # Holding the destroy lock too means we never hand out a container
        # that is in the middle of being destroyed.
        with self._lock, self._destroy_lock:
            try:
                return self._allocate(identity_id, credentials=credentials)
            except DockerException as e:
                raise BackendError("allocate_failed", str(e))

    def _allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse:
        existing = self._find_by_identity(identity_id)
        if existing is not None:
            existing.reload()
            if existing.status == "running":
                emit(
                    "container.allocated",
                    identity_id,
                    {"container_id": existing.name, "reused": True},
                )
                return AllocateResponse(
                    container_id=existing.name,
                    ip=self._ip(existing),
                    ssh_port=22,
                    reused=True,
                )
            try:  # stale container, replace it
                existing.remove(force=True)
            except NotFound:
                pass
            except DockerException as e:
                raise BackendError(
                    "allocate_failed", f"could not replace stale container: {e}"
                )

        live = self.client.containers.list(
            all=False, filters={"label": [f"{LABEL_MANAGED}=true"]}
        )
        if len(live) >= self.max_containers:
            raise BackendError(
                "pool_empty",
                f"already at the maximum of {self.max_containers} containers",
            )

        container_id = "decoy-" + secrets.token_hex(4)
        c = self.client.containers.run(
            self.image,
            command=["sleep", "infinity"],
            name=container_id,
            detach=True,
            labels={LABEL_MANAGED: "true", LABEL_IDENTITY: identity_id},
            mem_limit="1g",
            nano_cpus=2_000_000_000,
            pids_limit=512,
            network=self.network,
        )
        c.reload()
        log.info("skipping sync_status refresh on docker stand-in for %s", container_id)
        if credentials:
            log.info(
                "ignoring %d credential(s) on docker stand-in for %s",
                len(credentials),
                container_id,
            )
        emit(
            "container.allocated",
            identity_id,
            {"container_id": container_id, "reused": False},
        )
        return AllocateResponse(
            container_id=container_id, ip=self._ip(c), ssh_port=22, reused=False
        )

    # ------------------------------------------------------------------ inject
    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse:
        path = validate_path(req.path)
        with self._inject_lock:
            try:
                return self._inject(container_id, path, req)
            except NotFound:
                raise BackendError("not_found", f"unknown container {container_id}")
            except DockerException as e:
                raise BackendError("inject_failed", str(e))

    def _inject(
        self, container_id: str, path: str, req: InjectRequest
    ) -> InjectResponse:
        c = self._get(container_id)
        data = base64.b64decode(req.content_b64)
        mode = int(req.mode, 8)
        uid = self._resolve_id(c, "u", req.owner)
        gid = self._resolve_id(c, "g", req.group)

        # Incus does not refuse to overwrite either, so the backend checks itself.
        if self._exists(c, path):
            raise BackendError("path_exists", f"{path} already exists")

        parent = posixpath.dirname(path)
        missing = self._missing_dirs(c, parent)
        # The decoy filesystem is attacker-controlled. Refuse paths that reach an
        # allowed folder only through a symlink (for example /home/x -> /etc).
        self._check_no_symlink(c, posixpath.dirname(missing[0]) if missing else parent)
        if req.mtime is not None:
            m = req.mtime if req.mtime.tzinfo else req.mtime.replace(tzinfo=UTC)
            mtime = int(m.timestamp())
        else:
            mtime = int(time.time())

        archive = build_tar(path, data, mode, uid, gid, mtime, missing)
        if not c.put_archive("/", archive):
            raise BackendError("inject_failed", "docker refused the archive")

        # Do not rely on the daemon to apply the uid and gid from the tar headers
        # (put_archive in docker-py cannot ask for that). Set them explicitly.
        created = [*missing, path]
        r = c.exec_run(["chown", "-h", f"{uid}:{gid}", *created])
        if r.exit_code != 0:
            c.exec_run(["rm", "-rf", "--", created[0]])  # undo what we just added
            raise BackendError(
                "inject_failed", "could not set the owner of the new file"
            )

        identity = c.labels.get(LABEL_IDENTITY)
        emit(
            "container.injected",
            identity,
            {
                "container_id": container_id,
                "path": path,
                "mode": req.mode,
                "owner": req.owner,
            },
        )
        return InjectResponse(
            ok=True, path=path, mtime_set=True if req.mtime is not None else None
        )

    # ------------------------------------------------------------------ report
    def report(self, container_id: str) -> ReportResponse:
        c = self._get(container_id, allow_destroying=True)
        try:
            c.reload()
            stats = c.stats(stream=False)
            rows = self.client.api.containers(all=True, size=True, filters={"id": c.id})
            size = (rows[0].get("SizeRw") if rows else 0) or 0
        except DockerException as e:
            raise BackendError("not_found", str(e))

        if container_id in self._destroying or c.status == "removing":
            state = "destroying"
        elif c.status == "running":
            state = "running"
        elif c.status in ("created", "restarting"):
            state = "starting"
        else:
            state = "stopped"

        created = _parse_docker_time(c.attrs["Created"])
        started_raw = c.attrs.get("State", {}).get("StartedAt", "")
        uptime = 0
        if c.status == "running" and started_raw and not started_raw.startswith("0001"):
            uptime = max(
                0,
                int(
                    (
                        datetime.now(UTC) - _parse_docker_time(started_raw)
                    ).total_seconds()
                ),
            )

        return ReportResponse(
            container_id=container_id,
            identity_id=c.labels.get(LABEL_IDENTITY, ""),
            state=state,
            created_at=created.isoformat(),
            uptime_s=uptime,
            resources=Resources(
                cpu_pct=_cpu_pct(stats),
                mem_bytes=int(stats.get("memory_stats", {}).get("usage", 0) or 0),
                disk_bytes=int(size),
                processes=int(stats.get("pids_stats", {}).get("current", 0) or 0),
            ),
        )

    # ----------------------------------------------------------------- destroy
    def destroy(self, container_id: str) -> DestroyResponse:
        if not is_container_id(container_id):
            return DestroyResponse(destroyed=True, diff_saved=False)  # nothing of ours
        with self._destroy_lock:  # a second destroy waits, then finds it already gone
            try:
                c = self.client.containers.get(container_id)
            except NotFound:
                return DestroyResponse(destroyed=True, diff_saved=False)  # already gone
            except DockerException as e:
                raise BackendError("destroy_failed", str(e))
            if c.labels.get(LABEL_MANAGED) != "true":
                raise BackendError("not_found", "not a decoy container")

            identity = c.labels.get(LABEL_IDENTITY)
            self._destroying.add(container_id)  # 1. refuse new injects
            try:
                diff_saved = self._save_diff(c, identity)  # 2. evidence first
                try:  # 3. delete, even if the diff failed
                    c.remove(force=True)
                except NotFound:
                    pass
                except DockerException as e:
                    raise BackendError("destroy_failed", str(e))
            finally:
                self._destroying.discard(container_id)
            emit(
                "container.destroyed",
                identity,
                {"container_id": container_id, "diff_saved": diff_saved},
            )  # 4.
            return DestroyResponse(destroyed=True, diff_saved=diff_saved)

    # --------------------------------------------------------- list_containers
    def list_containers(self) -> ListContainersResponse:
        """Return currently running managed decoy containers."""
        try:
            containers = self.client.containers.list(
                all=False,
                filters={"label": [f"{LABEL_MANAGED}=true"]},
            )
        except DockerException as e:
            raise BackendError("list_failed", str(e))

        items: list[ContainerSummary] = []
        for c in containers:
            if c.name in self._destroying:
                continue
            try:
                ip = self._ip(c)
            except NotFound:
                continue
            except DockerException as e:
                raise BackendError("list_failed", str(e))
            if c.status != "running" or c.name in self._destroying:
                continue
            created = _parse_docker_time(c.attrs["Created"])
            items.append(
                ContainerSummary(
                    container_id=c.name,
                    identity_id=c.labels.get(LABEL_IDENTITY, ""),
                    ip=ip,
                    state="running",
                    created_at=created.isoformat(),
                )
            )
        return ListContainersResponse(containers=items)

    # ----------------------------------------------------------------- helpers
    def _get(self, container_id: str, allow_destroying: bool = False):
        if not is_container_id(container_id):
            raise BackendError("not_found", f"unknown container {container_id}")
        if container_id in self._destroying and not allow_destroying:
            raise BackendError(
                "not_found", f"container {container_id} is being destroyed"
            )
        try:
            c = self.client.containers.get(container_id)
        except NotFound:
            raise BackendError("not_found", f"unknown container {container_id}")
        except DockerException as e:
            raise BackendError("not_found", str(e))
        if c.labels.get(LABEL_MANAGED) != "true":
            raise BackendError("not_found", f"unknown container {container_id}")
        return c

    def _find_by_identity(self, identity_id: str):
        found = self.client.containers.list(
            all=True,
            filters={
                "label": [f"{LABEL_MANAGED}=true", f"{LABEL_IDENTITY}={identity_id}"]
            },
        )
        return found[0] if found else None

    @staticmethod
    def _ip(c) -> str:
        c.reload()
        for net in c.attrs.get("NetworkSettings", {}).get("Networks", {}).values():
            if net.get("IPAddress"):
                return net["IPAddress"]
        return ""

    @staticmethod
    def _exists(c, path: str) -> bool:
        r = c.exec_run(["sh", "-c", 'test -e "$1" || test -L "$1"', "sh", path])
        return r.exit_code == 0

    @staticmethod
    def _is_dir(c, path: str) -> bool:
        return c.exec_run(["test", "-d", path]).exit_code == 0

    def _missing_dirs(self, c, dirpath: str) -> list[str]:
        """Parent folders that do not exist yet, outermost first."""
        missing: list[str] = []
        current = ""
        for part in [p for p in dirpath.split("/") if p]:
            current += "/" + part
            if missing:
                missing.append(current)
            elif not self._is_dir(c, current):
                if self._exists(c, current):
                    raise BackendError(
                        "inject_failed", f"{current} exists and is not a folder"
                    )
                missing.append(current)
        return missing

    @staticmethod
    def _check_no_symlink(c, ancestor: str) -> None:
        r = c.exec_run(["readlink", "-f", "--", ancestor])
        if r.exit_code != 0 or r.output.decode().strip() != ancestor:
            raise BackendError("path_invalid", "path goes through a symlink")

    @staticmethod
    def _resolve_id(c, kind: str, value: str) -> int:
        """Turn a user or group name into a numeric id. kind is 'u' or 'g'."""
        if value.isdigit():
            return int(value)
        database, what = ("passwd", "user") if kind == "u" else ("group", "group")
        r = c.exec_run(["getent", database, value])
        if r.exit_code != 0:
            raise BackendError(
                "inject_failed", f"unknown {what} {value!r} in the container"
            )
        # passwd: name:x:uid:gid:...   group: name:x:gid:members
        return int(r.output.decode().strip().split(":")[2])

    def _save_diff(self, c, identity) -> bool:
        try:
            os.makedirs(self.evidence_dir, exist_ok=True)
            with open(os.path.join(self.evidence_dir, f"{c.name}.diff.json"), "w") as f:
                json.dump(c.diff() or [], f)
            emit(
                "container.diff_saved",
                identity,
                {"container_id": c.name, "location": self.evidence_dir},
            )
            return True
        except Exception as e:  # noqa: BLE001 - evidence must never block the delete
            emit_error(
                "save_diff",
                f"diff save failed ({type(e).__name__})",
                container_id=c.name,
                identity_id=identity,
            )
            return False
