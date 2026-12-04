"""Edge Gate decision module.

Evaluates login attempts against rate limits, policy rules (gate.yaml),
session/container caps, the Registry (/auth/check), and optional Controller
allocation (/allocate). Failed logins never trigger container allocation.
"""

import ipaddress
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
from pydantic import BaseModel

from registry.models import (
    AuthCheckRequest,
    AuthCheckResponse,
    CredentialKind,
    DoorName,
)
from registry.policy import GatePolicy, load_gate_policy


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AllocationResult(BaseModel):
    """Subset of POST /allocate response needed by Edge proxies."""

    container_id: str
    ip: str
    ssh_port: int = 22
    reused: bool = False


class GateDecision(BaseModel):
    """Result returned by Gate.evaluate / check_gate."""

    allowed: bool
    reason: str
    kind: CredentialKind | None = None
    links_identity: bool = False
    identity_id: str | None = None
    container: AllocationResult | None = None
    idle_timeout_s: int | None = None
    hard_cap_s: int | None = None


AuthCheckFn = Callable[[AuthCheckRequest], AuthCheckResponse]
AllocateFn = Callable[[str], AllocationResult]


class HttpRegistryAuthClient:
    """Calls the Registry's POST /auth/check endpoint over HTTP."""

    def __init__(self, base_url: str, timeout_s: float = 5.0) -> None:
        self._client = httpx.Client(base_url=base_url, timeout=timeout_s)

    def __call__(self, req: AuthCheckRequest) -> AuthCheckResponse:
        resp = self._client.post("/auth/check", json=req.model_dump())
        resp.raise_for_status()
        return AuthCheckResponse.model_validate(resp.json())

    def close(self) -> None:
        self._client.close()


class HttpControllerAllocator:
    """Calls the Controller's POST /allocate endpoint over HTTP."""

    def __init__(self, base_url: str, timeout_s: float = 15.0) -> None:
        self._client = httpx.Client(base_url=base_url, timeout=timeout_s)

    def __call__(self, identity_id: str) -> AllocationResult:
        resp = self._client.post("/allocate", json={"identity_id": identity_id})
        resp.raise_for_status()
        return AllocationResult.model_validate(resp.json())

    def close(self) -> None:
        self._client.close()


def _parse_exempt_entries(
    entries: list[str],
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in entries:
        networks.append(ipaddress.ip_network(entry, strict=False))
    return networks


class Gate:
    """Stateful Gate enforcing rate limits, credentials, and session/container caps."""

    def __init__(
        self,
        policy: GatePolicy,
        auth_check: AuthCheckFn,
        allocator: AllocateFn | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._policy = policy
        self._auth_check = auth_check
        self._allocator = allocator
        self._clock = clock
        self._lock = threading.Lock()
        self._exempt_networks = _parse_exempt_entries(policy.rate_limit.exempt_ips)
        self._failures: dict[str, deque[datetime]] = {}
        self._blocked_until: dict[str, datetime] = {}
        # session_id -> (source_ip, identity_id, container_id)
        self._active_sessions: dict[str, tuple[str, str, str]] = {}

    def is_exempt(self, source_ip: str) -> bool:
        """Return True if source_ip matches an exempt IP or CIDR in gate.yaml."""
        try:
            addr = ipaddress.ip_address(source_ip)
        except ValueError:
            return source_ip in self._policy.rate_limit.exempt_ips
        return any(addr in net for net in self._exempt_networks)

    def _is_blocked_locked(self, source_ip: str, now: datetime) -> bool:
        until = self._blocked_until.get(source_ip)
        if until is None:
            return False
        if now >= until:
            del self._blocked_until[source_ip]
            self._failures.pop(source_ip, None)
            return False
        return True

    def _record_failure_locked(self, source_ip: str, now: datetime) -> bool:
        """Record a failed login for source_ip. Returns True if it triggered a block."""
        if self.is_exempt(source_ip):
            return False

        window = timedelta(seconds=self._policy.rate_limit.window_s)
        cutoff = now - window
        bucket = self._failures.setdefault(source_ip, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        bucket.append(now)

        if len(bucket) > self._policy.rate_limit.max_failed_logins:
            self._blocked_until[source_ip] = now + timedelta(
                seconds=self._policy.rate_limit.block_duration_s
            )
            bucket.clear()
            return True
        return False

    def register_session(
        self,
        session_id: str,
        source_ip: str,
        identity_id: str,
        container_id: str,
    ) -> None:
        """Record an active session for per-IP and container ceiling enforcement."""
        with self._lock:
            self._active_sessions[session_id] = (source_ip, identity_id, container_id)

    def release_session(self, session_id: str) -> None:
        """Remove a closed session from active capacity tracking."""
        with self._lock:
            self._active_sessions.pop(session_id, None)

    def _check_caps_locked(self, source_ip: str, identity_id: str) -> str | None:
        ip_sessions = sum(
            1 for s_ip, _, _ in self._active_sessions.values() if s_ip == source_ip
        )
        if ip_sessions >= self._policy.limits.max_sessions_per_ip:
            return "ip_session_cap"

        identity_has_container = any(
            s_ident == identity_id for _, s_ident, _ in self._active_sessions.values()
        )
        if not identity_has_container:
            active_containers = {
                s_cid for _, _, s_cid in self._active_sessions.values()
            }
            if len(active_containers) >= self._policy.limits.max_containers:
                return "container_cap"

        return None

    def evaluate(
        self,
        username: str,
        password: str,
        door: DoorName,
        source_ip: str,
        visitor_key: str | None = None,
    ) -> GateDecision:
        """Evaluate an authentication attempt and allocate only when allowed."""
        now = self._clock()
        exempt = self.is_exempt(source_ip)

        with self._lock:
            if not exempt and self._is_blocked_locked(source_ip, now):
                return GateDecision(allowed=False, reason="rate_limited")

        if username in self._policy.denied_users:
            with self._lock:
                self._record_failure_locked(source_ip, now)
            return GateDecision(allowed=False, reason="denied_user")

        try:
            auth = self._auth_check(
                AuthCheckRequest(
                    username=username,
                    password=password,
                    door=door,
                    source_ip=source_ip,
                    visitor_key=visitor_key,
                )
            )
        except (httpx.HTTPError, OSError, RuntimeError, ValueError):
            # Fail-safe: auth backend errors never open the gate or allocate.
            return GateDecision(allowed=False, reason="auth_backend_error")

        if not auth.allowed or auth.identity_id is None:
            with self._lock:
                self._record_failure_locked(source_ip, now)
            return GateDecision(allowed=False, reason=auth.reason)

        with self._lock:
            cap_reason = self._check_caps_locked(source_ip, auth.identity_id)
            if cap_reason is not None:
                return GateDecision(
                    allowed=False,
                    reason=cap_reason,
                    kind=auth.kind,
                    links_identity=auth.links_identity,
                    identity_id=auth.identity_id,
                )

        container: AllocationResult | None = None
        if self._allocator is not None:
            try:
                container = self._allocator(auth.identity_id)
            except (httpx.HTTPError, OSError, RuntimeError, ValueError):
                # Fail-safe rule (backend.md §5): if allocate fails, gate never opens.
                return GateDecision(
                    allowed=False,
                    reason="allocate_failed",
                    kind=auth.kind,
                    links_identity=auth.links_identity,
                    identity_id=auth.identity_id,
                )

        hard_cap_s = (
            self._policy.limits.bait_fixed_hard_cap_s
            if auth.kind == "bait_fixed"
            else self._policy.limits.hard_cap_s
        )
        return GateDecision(
            allowed=True,
            reason=auth.reason,
            kind=auth.kind,
            links_identity=auth.links_identity,
            identity_id=auth.identity_id,
            container=container,
            idle_timeout_s=self._policy.limits.idle_timeout_s,
            hard_cap_s=hard_cap_s,
        )


def check_gate(
    gate: Gate,
    username: str,
    password: str,
    door: DoorName,
    source_ip: str,
    visitor_key: str | None = None,
) -> GateDecision:
    """Functional wrapper around Gate.evaluate."""
    return gate.evaluate(
        username=username,
        password=password,
        door=door,
        source_ip=source_ip,
        visitor_key=visitor_key,
    )


def build_default_gate(
    registry_url: str = "http://127.0.0.1:8001",
    controller_url: str | None = None,
) -> Gate:
    """Create a Gate wired to gate.yaml, Registry HTTP API, and optional Controller."""
    policy = load_gate_policy()
    auth_client = HttpRegistryAuthClient(registry_url)
    allocator = (
        HttpControllerAllocator(controller_url) if controller_url is not None else None
    )
    return Gate(policy=policy, auth_check=auth_client, allocator=allocator)
