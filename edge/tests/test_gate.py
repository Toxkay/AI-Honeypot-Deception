"""Unit tests for edge/gate.py."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from controller.app.backends.docker_backend import DockerBackend
from controller.app.main import create_app as create_controller_app
from controller.tests.fakes import FakeClient
from edge.gate import (
    AllocateCredential,
    AllocationResult,
    Gate,
    HttpControllerAllocator,
    HttpRegistryAuthClient,
    check_gate,
)
from registry.main import create_app as create_registry_app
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


def test_http_allocate_destroy_and_registry_expire_end_to_end(tmp_path: Path) -> None:
    """Verify Gate + HttpControllerAllocator.destroy + HttpRegistryAuthClient.expire_identity."""
    registry_app = create_registry_app(db_path=tmp_path / "registry.db")
    controller_backend = DockerBackend(
        client=FakeClient(str(tmp_path / "fake-docker")),
        evidence_dir=str(tmp_path / "evidence"),
    )
    controller_app = create_controller_app(backend=controller_backend)
    policy = load_gate_policy()

    with (
        TestClient(registry_app) as reg_http,
        TestClient(controller_app) as ctrl_http,
    ):
        auth_client = HttpRegistryAuthClient(client=reg_http)
        controller_client = HttpControllerAllocator(client=ctrl_http)
        gate = Gate(
            policy=policy,
            auth_check=auth_client,
            allocator=controller_client,
            destroyer=controller_client.destroy,
            expire_identity=auth_client.expire_identity,
        )

        # 1. Issue a generated /.env credential in Registry
        issued = reg_http.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-e2e", "source_ip": "198.51.100.77"},
        ).json()

        # 2. Authenticate through Gate -> allocates a real controller container
        decision = check_gate(
            gate, issued["username"], issued["password"], "ssh", "198.51.100.77"
        )
        assert decision.allowed is True
        assert decision.identity_id == issued["identity_id"]
        assert decision.container is not None
        cid = decision.container.container_id

        gate.register_session("sess-e2e", "198.51.100.77", decision.identity_id, cid)
        listed = ctrl_http.get("/containers").json()["containers"]
        assert [c["container_id"] for c in listed] == [cid]

        # 3. Teardown calls DELETE /containers/{cid}, then POST /identities/{id}/expire (Q10)
        teardown = gate.teardown_session("sess-e2e", cid, decision.identity_id)
        assert teardown.destroyed is True
        assert teardown.diff_saved is True
        assert teardown.expired_count == 1

        # Container is gone and session slot is released
        assert ctrl_http.get("/containers").json()["containers"] == []

        # 4. Credential is now expired and rejected on subsequent login
        relogin = check_gate(
            gate, issued["username"], issued["password"], "ssh", "198.51.100.77"
        )
        assert relogin.allowed is False
        assert relogin.reason == "invalid_credentials"

        # 5. Teardown is idempotent on an already-destroyed container
        teardown_again = gate.teardown_session("sess-e2e", cid, decision.identity_id)
        assert teardown_again.destroyed is True
        assert teardown_again.diff_saved is False
        assert teardown_again.expired_count == 0


def test_http_controller_allocator_q1_credentials_payload() -> None:
    """Verify HttpControllerAllocator sends credentials when provided and omits when None."""
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "container_id": "decoy-00000001",
                "ip": "10.77.0.2",
                "ssh_port": 22,
                "reused": False,
            },
        )

    transport = httpx.MockTransport(handler)
    with httpx.Client(base_url="http://controller.test", transport=transport) as client:
        allocator = HttpControllerAllocator(client=client)
        allocator("id-no-creds")
        cred = AllocateCredential(username="deploy", password="secret-password-1")
        assert "secret-password-1" not in repr(cred)
        allocator("id-with-creds", credentials=[cred])

    assert seen == [
        {"identity_id": "id-no-creds"},
        {
            "identity_id": "id-with-creds",
            "credentials": [{"username": "deploy", "password": "secret-password-1"}],
        },
    ]


def test_gate_passes_q1_credentials_to_allocator_and_keeps_legacy_compat(
    tmp_path: Path,
) -> None:
    """Gate forwards generated and bait_fixed credentials to POST /allocate."""
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode("utf-8")))
        idx = len(seen)
        return httpx.Response(
            200,
            json={
                "container_id": f"decoy-{idx:08x}",
                "ip": f"10.77.0.{10 + idx}",
                "ssh_port": 22,
                "reused": False,
            },
        )

    policy = load_gate_policy()
    store = RegistryStore(tmp_path / "registry.db", policy)
    transport = httpx.MockTransport(handler)
    try:
        with httpx.Client(
            base_url="http://controller.test", transport=transport
        ) as client:
            allocator = HttpControllerAllocator(client=client)
            gate = Gate(
                policy=policy,
                auth_check=store.check_auth,
                allocator=allocator,
            )

            # Failed login never calls allocator
            bad = check_gate(gate, "admin", "wrong", "ssh", "198.51.100.30")
            assert bad.allowed is False
            assert seen == []

            # Generated /.env credential is passed to POST /allocate
            issued = store.issue_credential(
                IssueCredentialRequest(visitor_key="v-q1", source_ip="198.51.100.30")
            )
            gen = check_gate(
                gate, issued.username, issued.password, "ssh", "198.51.100.30"
            )
            assert gen.allowed is True
            assert gen.kind == "generated"

            # bait_fixed credential is also passed to POST /allocate
            bait = check_gate(gate, "backup", "backup", "ssh", "198.51.100.31")
            assert bait.allowed is True
            assert bait.kind == "bait_fixed"

        assert seen == [
            {
                "identity_id": issued.identity_id,
                "credentials": [
                    {"username": issued.username, "password": issued.password}
                ],
            },
            {
                "identity_id": bait.identity_id,
                "credentials": [{"username": "backup", "password": "backup"}],
            },
        ]

        # Legacy 1-arg allocator continues to work seamlessly
        legacy_spy = SpyAllocator()
        legacy_gate = Gate(
            policy=policy,
            auth_check=store.check_auth,
            allocator=legacy_spy,
        )
        legacy = check_gate(legacy_gate, "admin", "admin123", "ssh", "198.51.100.32")
        assert legacy.allowed is True
        assert legacy_spy.calls == [legacy.identity_id]
    finally:
        store.close()
