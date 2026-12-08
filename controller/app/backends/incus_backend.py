"""Real decoys on Incus. Built in Phase 1.

Notes from the Phase 0 spike (see spike-results.md):
- always pass --uid, --gid and --mode to `incus file push`
- `incus file push` does not refuse to overwrite, so check the path first
- mtime is set afterwards with `incus exec ... touch -d`; ctime and Birth cannot be backdated
- store the identity with `incus config set <name> user.identity_id=<id>`
"""

import json
import os
import subprocess

from ..models import (
    AllocateResponse,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
)
from ..paths import is_container_id

INCUS_BIN = os.getenv("INCUS_BIN", "incus")
POOL_KEY = "user.pool"             # "warm" or "allocated"
IDENTITY_KEY = "user.identity_id"  # who owns this container


class IncusError(Exception):
    """An incus command failed, timed out, or could not be started."""


def _incus(*args: str, timeout: int = 30) -> str:
    """Run `incus <args>` and return stdout. Never uses a shell."""
    cmd = [INCUS_BIN, *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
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


class IncusBackend:
    def allocate(self, identity_id: str) -> AllocateResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def report(self, container_id: str) -> ReportResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def destroy(self, container_id: str) -> DestroyResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def list_containers(self) -> ListContainersResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")