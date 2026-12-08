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
import http.client
import secrets
import socket
import tempfile
import time
import urllib.request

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

GOLDEN_IMAGE = os.getenv("GOLDEN_IMAGE", "golden-base")
DECOY_PROFILE = os.getenv("DECOY_PROFILE", "decoy")
SSH_USERS = ("deploy", "admin", "backup")
KEY_TYPES = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")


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
            _incus("exec", name, "--", "install", "-d", "-m", "0700",
                   "-o", uid, "-g", gid, f"/home/{user}/.ssh")
            _incus("file", "push", f.name, f"{name}/home/{user}/.ssh/authorized_keys",
                   "--uid", uid, "--gid", gid, "--mode", "0600")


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
        _incus("init", GOLDEN_IMAGE, name, "-p", DECOY_PROFILE,
               "-c", f"{POOL_KEY}=creating")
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