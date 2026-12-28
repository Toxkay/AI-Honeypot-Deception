"""Edge Gate decision module.

Evaluates login attempts against rate limits, policy rules (gate.yaml),
session/container caps, the Registry (/auth/check), and optional Controller
allocation (/allocate). Failed logins never trigger container allocation.
"""

import inspect
import ipaddress
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
from pydantic import BaseModel, Field

from registry.models import (
    AuthCheckRequest,
    AuthCheckResponse,
    CredentialKind,
    DoorName,
    ExpireIdentityResponse,
    IssueCredentialRequest,
    IssueCredentialResponse,
    RecordSignalsRequest,
    RecordSignalsResponse,
)
from registry.policy import GatePolicy, load_gate_policy


def _utc_now() -> datetime:
    return datetime.now(UTC)


_CONTROLLER_SSH_USERS = frozenset({"deploy", "admin", "backup"})
_MAX_CONTROLLER_PASSWORD_LEN = 128


class AllocateCredential(BaseModel):
    """Per-session credential passed to Controller POST /allocate (B's Q1)."""

    username: str
    password: str = Field(
        min_length=1, max_length=_MAX_CONTROLLER_PASSWORD_LEN, repr=False
    )


class AllocationResult(BaseModel):
    """Subset of POST /allocate response needed by Edge proxies."""

    container_id: str
    ip: str
    ssh_port: int = 22
    reused: bool = False


class DestroyResult(BaseModel):
    """Response from DELETE /containers/{container_id}."""

    destroyed: bool
    diff_saved: bool


class TeardownResult(BaseModel):
    """Combined result of destroying a container and expiring its identity."""

    destroyed: bool
    diff_saved: bool
    expired_count: int | None = None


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
    ip_blocked: bool = False
    failures_in_window: int | None = None
    block_duration_s: int | None = None
    error_code: str | None = None
    is_returner: bool = False
    matched_strong_signals: list[str] = Field(default_factory=list)
    corroborating_signals: list[str] = Field(default_factory=list)


AuthCheckFn = Callable[[AuthCheckRequest], AuthCheckResponse]
IssueCredentialFn = Callable[[IssueCredentialRequest], IssueCredentialResponse]
RecordSignalsFn = Callable[[str, RecordSignalsRequest], RecordSignalsResponse]
AllocateFn = (
    Callable[[str], AllocationResult]
    | Callable[[str, list[AllocateCredential] | None], AllocationResult]
)
DestroyFn = Callable[[str], DestroyResult]
ExpireIdentityFn = Callable[[str], ExpireIdentityResponse]


class HttpRegistryAuthClient:
    """Calls the Registry HTTP API (/auth/check and /identities/{id}/expire)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8001",
        timeout_s: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self._owns_client = client is None
        self._client = client or httpx.Client(base_url=base_url, timeout=timeout_s)

    def __call__(self, req: AuthCheckRequest) -> AuthCheckResponse:
        resp = self._client.post("/auth/check", json=req.model_dump())
        resp.raise_for_status()
        return AuthCheckResponse.model_validate(resp.json())

    def issue_credential(self, req: IssueCredentialRequest) -> IssueCredentialResponse:
        """Issue or retrieve a linked credential via POST /credentials/issue."""
        resp = self._client.post("/credentials/issue", json=req.model_dump())
        resp.raise_for_status()
        return IssueCredentialResponse.model_validate(resp.json())

    def expire_identity(self, identity_id: str) -> ExpireIdentityResponse:
        """Expire all active credentials for identity_id after container destroy."""
        resp = self._client.post(f"/identities/{identity_id}/expire")
        resp.raise_for_status()
        return ExpireIdentityResponse.model_validate(resp.json())

    def record_signals(
        self, identity_id: str, req: RecordSignalsRequest
    ) -> RecordSignalsResponse:
        """Record Tier 0 signals for identity_id via POST /identities/{id}/signals."""
        resp = self._client.post(
            f"/identities/{identity_id}/signals", json=req.model_dump()
        )
        resp.raise_for_status()
        return RecordSignalsResponse.model_validate(resp.json())

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class HttpControllerAllocator:
    """Calls the Controller HTTP API (POST /allocate and DELETE /containers/{id})."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        timeout_s: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self._owns_client = client is None
        self._client = client or httpx.Client(base_url=base_url, timeout=timeout_s)

    def __call__(
        self,
        identity_id: str,
        credentials: list[AllocateCredential] | None = None,
    ) -> AllocationResult:
        body: dict[str, object] = {"identity_id": identity_id}
        if credentials:
            body["credentials"] = [c.model_dump() for c in credentials]
        resp = self._client.post("/allocate", json=body)
        resp.raise_for_status()
        return AllocationResult.model_validate(resp.json())

    def destroy(self, container_id: str) -> DestroyResult:
        """Destroy a container via DELETE /containers/{container_id}."""
        resp = self._client.delete(f"/containers/{container_id}")
        resp.raise_for_status()
        return DestroyResult.model_validate(resp.json())

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


def _build_allocate_credentials(
    username: str, password: str
) -> list[AllocateCredential] | None:
    """Build Controller Q1 credentials list for allowed SSH bait users."""
    if username not in _CONTROLLER_SSH_USERS:
        return None
    if not (1 <= len(password) <= _MAX_CONTROLLER_PASSWORD_LEN):
        return None
    if any(ch in password for ch in ("\n", "\r", "\x00")):
        return None
    return [AllocateCredential(username=username, password=password)]


def _invoke_allocator(
    allocator: AllocateFn,
    identity_id: str,
    credentials: list[AllocateCredential] | None,
) -> AllocationResult:
    """Call allocator with credentials when supported, else fall back to 1-arg."""
    params = inspect.signature(allocator).parameters
    if "credentials" in params:
        return allocator(identity_id, credentials=credentials)  # type: ignore[call-arg]
    param_list = list(params.values())
    if any(
        p.kind in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
        for p in param_list
    ):
        return allocator(identity_id, credentials)  # type: ignore[call-arg]
    positional = [
        p
        for p in param_list
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    ]
    if len(positional) >= 2:
        return allocator(identity_id, credentials)  # type: ignore[call-arg]
    return allocator(identity_id)  # type: ignore[call-arg]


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
        destroyer: DestroyFn | None = None,
        expire_identity: ExpireIdentityFn | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._policy = policy
        self._auth_check = auth_check
        self._allocator = allocator
        self._destroyer = destroyer
        self._expire_identity = expire_identity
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

    def _record_failure_locked(self, source_ip: str, now: datetime) -> int | None:
        """Record a failed login. Returns failure count if it triggered a block."""
        if self.is_exempt(source_ip):
            return None

        window = timedelta(seconds=self._policy.rate_limit.window_s)
        cutoff = now - window
        bucket = self._failures.setdefault(source_ip, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        bucket.append(now)

        if len(bucket) > self._policy.rate_limit.max_failed_logins:
            count = len(bucket)
            self._blocked_until[source_ip] = now + timedelta(
                seconds=self._policy.rate_limit.block_duration_s
            )
            bucket.clear()
            return count
        return None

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

    @property
    def has_destroyer(self) -> bool:
        """Return True when a container destroyer callback is configured."""
        return self._destroyer is not None

    def has_other_sessions_for_container(
        self, session_id: str, container_id: str
    ) -> bool:
        """Return True if another active session still uses container_id."""
        with self._lock:
            return any(
                sid != session_id and cid == container_id
                for sid, (_, _, cid) in self._active_sessions.items()
            )

    def end_session(
        self,
        session_id: str,
        container_id: str,
        identity_id: str,
    ) -> TeardownResult | None:
        """Release a session, tearing down container+identity if it was the last one."""
        if (
            self.has_other_sessions_for_container(session_id, container_id)
            or not self.has_destroyer
        ):
            self.release_session(session_id)
            return None
        return self.teardown_session(session_id, container_id, identity_id)

    def teardown_session(
        self,
        session_id: str,
        container_id: str,
        identity_id: str,
    ) -> TeardownResult:
        """Destroy the container via Controller, then expire identity in Registry (Q10)."""
        try:
            return destroy_and_expire(
                container_id=container_id,
                identity_id=identity_id,
                destroyer=self._destroyer,
                expire_identity=self._expire_identity,
            )
        finally:
            self.release_session(session_id)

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
        ssh_pubkey_fingerprints: list[str] | None = None,
        hassh: str | None = None,
        tls_fingerprint: str | None = None,
        user_agent: str | None = None,
        timing_bucket: str | None = None,
    ) -> GateDecision:
        """Evaluate an authentication attempt and allocate only when allowed."""
        now = self._clock()
        exempt = self.is_exempt(source_ip)

        with self._lock:
            if not exempt and self._is_blocked_locked(source_ip, now):
                return GateDecision(allowed=False, reason="rate_limited")

        if username in self._policy.denied_users:
            with self._lock:
                failures = self._record_failure_locked(source_ip, now)
            return GateDecision(
                allowed=False,
                reason="denied_user",
                ip_blocked=failures is not None,
                failures_in_window=failures,
                block_duration_s=(
                    self._policy.rate_limit.block_duration_s
                    if failures is not None
                    else None
                ),
            )

        try:
            auth = self._auth_check(
                AuthCheckRequest(
                    username=username,
                    password=password,
                    door=door,
                    source_ip=source_ip,
                    visitor_key=visitor_key,
                    ssh_pubkey_fingerprints=ssh_pubkey_fingerprints or [],
                    hassh=hassh,
                    tls_fingerprint=tls_fingerprint,
                    user_agent=user_agent,
                    timing_bucket=timing_bucket,
                )
            )
        except (httpx.HTTPError, OSError, RuntimeError, ValueError):
            # Fail-safe: auth backend errors never open the gate or allocate.
            return GateDecision(allowed=False, reason="auth_backend_error")

        if not auth.allowed or auth.identity_id is None:
            with self._lock:
                failures = self._record_failure_locked(source_ip, now)
            return GateDecision(
                allowed=False,
                reason=auth.reason,
                ip_blocked=failures is not None,
                failures_in_window=failures,
                block_duration_s=(
                    self._policy.rate_limit.block_duration_s
                    if failures is not None
                    else None
                ),
            )

        with self._lock:
            cap_reason = self._check_caps_locked(source_ip, auth.identity_id)
            if cap_reason is not None:
                return GateDecision(
                    allowed=False,
                    reason=cap_reason,
                    kind=auth.kind,
                    links_identity=auth.links_identity,
                    identity_id=auth.identity_id,
                    error_code=cap_reason,
                )

        container: AllocationResult | None = None
        if self._allocator is not None:
            try:
                creds = _build_allocate_credentials(username, password)
                container = _invoke_allocator(self._allocator, auth.identity_id, creds)
            except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
                # Fail-safe rule (backend.md §5): if allocate fails, gate never opens.
                error_code = "allocate_failed"
                if isinstance(exc, httpx.HTTPStatusError):
                    error_code = (
                        "pool_empty"
                        if exc.response.status_code == 503
                        else f"http_{exc.response.status_code}"
                    )
                return GateDecision(
                    allowed=False,
                    reason="allocate_failed",
                    kind=auth.kind,
                    links_identity=auth.links_identity,
                    identity_id=auth.identity_id,
                    error_code=error_code,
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
            is_returner=auth.is_returner,
            matched_strong_signals=auth.matched_strong_signals,
            corroborating_signals=auth.corroborating_signals,
        )


def check_gate(
    gate: Gate,
    username: str,
    password: str,
    door: DoorName,
    source_ip: str,
    visitor_key: str | None = None,
    ssh_pubkey_fingerprints: list[str] | None = None,
    hassh: str | None = None,
    tls_fingerprint: str | None = None,
    user_agent: str | None = None,
    timing_bucket: str | None = None,
) -> GateDecision:
    """Functional wrapper around Gate.evaluate."""
    return gate.evaluate(
        username=username,
        password=password,
        door=door,
        source_ip=source_ip,
        visitor_key=visitor_key,
        ssh_pubkey_fingerprints=ssh_pubkey_fingerprints,
        hassh=hassh,
        tls_fingerprint=tls_fingerprint,
        user_agent=user_agent,
        timing_bucket=timing_bucket,
    )


def destroy_and_expire(
    container_id: str,
    identity_id: str,
    destroyer: DestroyFn | None,
    expire_identity: ExpireIdentityFn | None = None,
) -> TeardownResult:
    """Call DELETE /containers/{id}, then POST /identities/{id}/expire on Registry."""
    if destroyer is None:
        raise RuntimeError("No controller destroyer configured on Gate")
    destroy_res = destroyer(container_id)
    expired_count: int | None = None
    if expire_identity is not None:
        expire_res = expire_identity(identity_id)
        expired_count = expire_res.expired_count
    return TeardownResult(
        destroyed=destroy_res.destroyed,
        diff_saved=destroy_res.diff_saved,
        expired_count=expired_count,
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
    return Gate(
        policy=policy,
        auth_check=auth_client,
        allocator=allocator,
        destroyer=allocator.destroy if allocator is not None else None,
        expire_identity=auth_client.expire_identity,
    )
