"""Unit tests for edge/gate.py."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from edge.gate import AllocationResult, Gate, check_gate
from registry.models import IssueCredentialRequest
from registry.policy import load_gate_policy
from registry.store import RegistryStore


class MutableClock:
    """Deterministic UTC clock for rate-limit window and block expiry tests."""

    def __init__(self, initial: datetime) -> None:
        self.now = initial

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> None:
        self.now += timedelta(**kwargs)


class SpyAllocator:
    """Records every container allocation call."""

    def __init__(self, fail: bool = False) -> None:
        self.calls: list[str] = []
        self.fail = fail

    def __call__(self, identity_id: str) -> AllocationResult:
        self.calls.append(identity_id)
        if self.fail:
            raise RuntimeError("controller unavailable")
        idx = len(self.calls)
        return AllocationResult(
            container_id=f"decoy-{idx:08x}",
            ip=f"10.77.0.{10 + idx}",
            ssh_port=22,
            reused=False,
        )


def _make_gate(
    tmp_path: Path,
    clock: MutableClock | None = None,
    allocator: SpyAllocator | None = None,
) -> tuple[Gate, RegistryStore, SpyAllocator, MutableClock]:
    clk = clock or MutableClock(datetime(2026, 12, 4, 8, 0, tzinfo=UTC))
    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy, clock=clk)
    alloc = allocator or SpyAllocator()
    gate = Gate(policy=policy, auth_check=store.check_auth, allocator=alloc, clock=clk)
    return gate, store, alloc, clk


def test_root_is_denied_and_allocates_nothing(tmp_path: Path) -> None:
    gate, store, alloc, _ = _make_gate(tmp_path)
    try:
        decision = check_gate(gate, "root", "root", "ssh", "203.0.113.10")
        assert decision.allowed is False
        assert decision.reason == "denied_user"
        assert decision.container is None
        assert alloc.calls == []
    finally:
        store.close()


def test_failed_login_allocates_nothing(tmp_path: Path) -> None:
    gate, store, alloc, _ = _make_gate(tmp_path)
    try:
        decision = check_gate(gate, "admin", "wrong-pass", "ssh", "203.0.113.11")
        assert decision.allowed is False
        assert decision.reason == "invalid_credentials"
        assert decision.container is None
        assert alloc.calls == []
    finally:
        store.close()


def test_rate_limit_blocks_after_20_failures_and_expires(tmp_path: Path) -> None:
    gate, store, alloc, clock = _make_gate(tmp_path)
    attacker_ip = "203.0.113.50"
    try:
        # 20 failed logins within 1 minute do not block yet
        for _ in range(20):
            res = check_gate(gate, "admin", "bad", "ssh", attacker_ip)
            assert res.allowed is False
            assert res.reason == "invalid_credentials"

        # 21st failure (>20) triggers the 15-minute block
        trigger = check_gate(gate, "admin", "bad", "ssh", attacker_ip)
        assert trigger.allowed is False
        assert trigger.reason == "invalid_credentials"

        # Even valid credentials are rejected while blocked
        blocked = check_gate(gate, "admin", "admin123", "ssh", attacker_ip)
        assert blocked.allowed is False
        assert blocked.reason == "rate_limited"
        assert alloc.calls == []

        # Still blocked just before 15 minutes (899s)
        clock.advance(seconds=899)
        still_blocked = check_gate(gate, "admin", "admin123", "ssh", attacker_ip)
        assert still_blocked.allowed is False
        assert still_blocked.reason == "rate_limited"
        assert alloc.calls == []

        # At 15 minutes (900s), block expires and valid login succeeds
        clock.advance(seconds=1)
        allowed = check_gate(gate, "admin", "admin123", "ssh", attacker_ip)
        assert allowed.allowed is True
        assert allowed.kind == "bait_fixed"
        assert allowed.reason == "matched_bait_fixed"
        assert allowed.container is not None
        assert len(alloc.calls) == 1
    finally:
        store.close()


def test_allowlisted_ip_is_exempt_from_rate_limit(tmp_path: Path) -> None:
    gate, store, alloc, _ = _make_gate(tmp_path)
    try:
        for _ in range(30):
            res = check_gate(gate, "admin", "bad", "ssh", "127.0.0.1")
            assert res.allowed is False
            assert res.reason == "invalid_credentials"

        allowed = check_gate(gate, "admin", "admin123", "ssh", "127.0.0.1")
        assert allowed.allowed is True
        assert allowed.kind == "bait_fixed"
        assert len(alloc.calls) == 1
    finally:
        store.close()


def test_generated_vs_bait_fixed_caps_and_fail_safe_allocate(tmp_path: Path) -> None:
    gate, store, alloc, _ = _make_gate(tmp_path)
    try:
        issued = store.issue_credential(
            IssueCredentialRequest(visitor_key="v-1", source_ip="198.51.100.10")
        )
        gen_decision = check_gate(
            gate, issued.username, issued.password, "ssh", "198.51.100.10"
        )
        assert gen_decision.allowed is True
        assert gen_decision.kind == "generated"
        assert gen_decision.links_identity is True
        assert gen_decision.hard_cap_s == 7200
        assert gen_decision.idle_timeout_s == 900
        assert gen_decision.container is not None

        gate.register_session(
            "sess-1",
            "198.51.100.10",
            gen_decision.identity_id,
            gen_decision.container.container_id,
        )

        # Second container from another IP succeeds (max_containers = 2)
        bait_decision = check_gate(gate, "deploy", "deploy2024", "ssh", "198.51.100.11")
        assert bait_decision.allowed is True
        assert bait_decision.kind == "bait_fixed"
        assert bait_decision.links_identity is False
        assert bait_decision.hard_cap_s == 1800
        assert bait_decision.container is not None
        gate.register_session(
            "sess-2",
            "198.51.100.11",
            bait_decision.identity_id,
            bait_decision.container.container_id,
        )

        # Third distinct container hits container_cap without calling allocate
        cap_denied = check_gate(gate, "backup", "backup", "ssh", "198.51.100.12")
        assert cap_denied.allowed is False
        assert cap_denied.reason == "container_cap"
        assert len(alloc.calls) == 2

        # Releasing a session frees capacity
        gate.release_session("sess-2")
        after_release = check_gate(gate, "backup", "backup", "ssh", "198.51.100.12")
        assert after_release.allowed is True
        assert len(alloc.calls) == 3
    finally:
        store.close()

    # Fail-safe: allocate error never opens gate
    failing_gate, failing_store, failing_alloc, _ = _make_gate(
        tmp_path / "fail", allocator=SpyAllocator(fail=True)
    )
    try:
        res = check_gate(failing_gate, "admin", "admin123", "ssh", "198.51.100.20")
        assert res.allowed is False
        assert res.reason == "allocate_failed"
        assert res.container is None
        assert len(failing_alloc.calls) == 1
    finally:
        failing_store.close()
