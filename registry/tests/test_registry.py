"""Tests for edge/gate.yaml policy loading and the Registry FastAPI service."""

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from common.events import Event, EventType
from registry.main import create_app
from registry.policy import load_gate_policy


class MutableClock:
    """Deterministic controllable UTC clock for TTL tests."""

    def __init__(self, initial: datetime) -> None:
        self.now = initial

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> None:
        self.now += timedelta(**kwargs)


def test_gate_yaml_matches_policy_contract() -> None:
    policy = load_gate_policy()
    assert "root" in policy.denied_users
    assert len(policy.bait_fixed) == 3
    assert all(not pair.links_identity for pair in policy.bait_fixed)
    assert policy.generated_credentials.password_length == 14
    assert policy.rate_limit.max_failed_logins == 20
    assert policy.rate_limit.block_duration_s == 900
    assert policy.limits.max_sessions_per_ip == 3
    assert policy.limits.idle_timeout_s == 900
    assert policy.limits.hard_cap_s == 7200


def test_health_endpoint(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "registry.db")
    with TestClient(app) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_issue_credential_is_persisted_and_idempotent(tmp_path: Path) -> None:
    events: list[Event] = []
    db_path = tmp_path / "registry.db"
    app = create_app(db_path=db_path, on_event=events.append)

    with TestClient(app) as client:
        first = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-abc", "source_ip": "203.0.113.10"},
        )
        assert first.status_code == 200
        data1 = first.json()
        assert data1["username"] == "deploy"
        assert len(data1["password"]) == 14
        assert data1["status"] == "active"
        assert data1["reused"] is False

        # Persisted to SQLite before returning
        with sqlite3.connect(db_path) as conn:
            row = conn.execute(
                "SELECT identity_id, status FROM credentials WHERE identity_id = ?",
                (data1["identity_id"],),
            ).fetchone()
        assert row == (data1["identity_id"], "active")

        second = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-abc", "source_ip": "203.0.113.10"},
        )
        assert second.status_code == 200
        data2 = second.json()
        assert data2["reused"] is True
        assert data2["identity_id"] == data1["identity_id"]
        assert data2["password"] == data1["password"]

        other = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-xyz", "source_ip": "203.0.113.10"},
        )
        assert other.status_code == 200
        assert other.json()["identity_id"] != data1["identity_id"]
        assert other.json()["password"] != data1["password"]

    assert len(events) == 2
    assert all(e.type == EventType.CREDENTIAL_ISSUED for e in events)


def test_generated_credential_links_web_and_ssh(tmp_path: Path) -> None:
    db_path = tmp_path / "registry.db"
    app = create_app(db_path=db_path)

    with TestClient(app) as client:
        issued = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-1", "source_ip": "198.51.100.5"},
        ).json()

        ssh_check = client.post(
            "/auth/check",
            json={
                "username": issued["username"],
                "password": issued["password"],
                "door": "ssh",
                "source_ip": "198.51.100.5",
            },
        )
        assert ssh_check.status_code == 200
        body = ssh_check.json()
        assert body["allowed"] is True
        assert body["kind"] == "generated"
        assert body["links_identity"] is True
        assert body["identity_id"] == issued["identity_id"]

        web_check = client.post(
            "/auth/check",
            json={
                "username": issued["username"],
                "password": issued["password"],
                "door": "web",
                "source_ip": "198.51.100.5",
            },
        )
        assert web_check.status_code == 200
        assert web_check.json()["allowed"] is False


def test_root_is_always_denied_and_bait_fixed_never_merges(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "registry.db")

    with TestClient(app) as client:
        root_resp = client.post(
            "/auth/check",
            json={
                "username": "root",
                "password": "any",
                "door": "ssh",
                "source_ip": "203.0.113.20",
            },
        )
        assert root_resp.status_code == 200
        assert root_resp.json()["allowed"] is False
        assert root_resp.json()["reason"] == "denied_user"

        # Fixed bait pair works on allowed door and never merges across logins
        login1 = client.post(
            "/auth/check",
            json={
                "username": "admin",
                "password": "admin123",
                "door": "web",
                "source_ip": "203.0.113.20",
            },
        ).json()
        login2 = client.post(
            "/auth/check",
            json={
                "username": "admin",
                "password": "admin123",
                "door": "ssh",
                "source_ip": "203.0.113.20",
            },
        ).json()
        assert login1["allowed"] is True
        assert login1["kind"] == "bait_fixed"
        assert login1["links_identity"] is False
        assert login2["allowed"] is True
        assert login2["links_identity"] is False
        assert login1["identity_id"] != login2["identity_id"]

        # backup is SSH-only, not web
        backup_web = client.post(
            "/auth/check",
            json={
                "username": "backup",
                "password": "backup",
                "door": "web",
                "source_ip": "203.0.113.20",
            },
        ).json()
        assert backup_web["allowed"] is False


def test_expire_on_destroy_and_24h_unused_ttl(tmp_path: Path) -> None:
    clock = MutableClock(datetime(2026, 12, 4, 8, 0, tzinfo=UTC))
    db_path = tmp_path / "registry.db"
    app = create_app(db_path=db_path, clock=clock)

    with TestClient(app) as client:
        issued = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-exp", "source_ip": "203.0.113.30"},
        ).json()

        exp = client.post(f"/identities/{issued['identity_id']}/expire")
        assert exp.status_code == 200
        assert exp.json()["expired_count"] == 1

        # Idempotent expire and metadata still retained
        exp_again = client.post(f"/identities/{issued['identity_id']}/expire")
        assert exp_again.status_code == 200
        assert exp_again.json()["expired_count"] == 0

        ident = client.get(f"/identities/{issued['identity_id']}").json()
        assert ident["credentials"][0]["status"] == "expired"
        assert "password" not in ident["credentials"][0]

        denied = client.post(
            "/auth/check",
            json={
                "username": issued["username"],
                "password": issued["password"],
                "door": "ssh",
                "source_ip": "203.0.113.30",
            },
        ).json()
        assert denied["allowed"] is False

        # Unused credential expires after 24 hours
        fresh = client.post(
            "/credentials/issue",
            json={"visitor_key": "cookie-ttl", "source_ip": "203.0.113.31"},
        ).json()
        clock.advance(hours=24)

        ttl_denied = client.post(
            "/auth/check",
            json={
                "username": fresh["username"],
                "password": fresh["password"],
                "door": "ssh",
                "source_ip": "203.0.113.31",
            },
        ).json()
        assert ttl_denied["allowed"] is False

        # Persistence across app restart
    app2 = create_app(db_path=db_path, clock=clock)
    with TestClient(app2) as client2:
        persisted = client2.get(f"/identities/{issued['identity_id']}")
        assert persisted.status_code == 200
        assert persisted.json()["credentials"][0]["status"] == "expired"
        assert client2.get("/identities/id-doesnotexist").status_code == 404


def test_registry_signals_and_identity_matching_invariants(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "registry.db")
    with TestClient(app) as client:
        # 1. /.env records source_ip + web_cookie; POST /identities/{id}/signals records TLS/UA
        issued = client.post(
            "/credentials/issue",
            json={"visitor_key": "vid-sig-1", "source_ip": "198.51.100.10"},
        ).json()
        sig_res = client.post(
            f"/identities/{issued['identity_id']}/signals",
            json={
                "door": "web",
                "source_ip": "198.51.100.10",
                "visitor_key": "vid-sig-1",
                "tls_fingerprint": "ja3-1",
                "user_agent": "curl/8.5",
            },
        )
        assert sig_res.status_code == 200
        assert sig_res.json()["recorded_count"] == 4

        ident = client.get(f"/identities/{issued['identity_id']}").json()
        kinds = {s["signal_kind"]: s["signal_strength"] for s in ident["signals"]}
        assert kinds == {
            "web_cookie": "medium",
            "tls_fingerprint": "medium",
            "source_ip": "weak",
            "user_agent": "weak",
        }

        # Unknown identity returns 404
        assert (
            client.post(
                "/identities/id-missing/signals",
                json={"door": "web", "source_ip": "1.2.3.4"},
            ).status_code
            == 404
        )

        # 2. SSH login with generated credential from same IP corroborates -> is_returner=True
        ssh_auth = client.post(
            "/auth/check",
            json={
                "username": issued["username"],
                "password": issued["password"],
                "door": "ssh",
                "source_ip": "198.51.100.10",
                "hassh": "c" * 32,
            },
        ).json()
        assert ssh_auth["allowed"] is True
        assert ssh_auth["identity_id"] == issued["identity_id"]
        assert ssh_auth["is_returner"] is True
        assert ssh_auth["matched_strong_signals"] == ["generated_credential"]
        assert ssh_auth["corroborating_signals"] == ["source_ip"]

        # 3. Two bait_fixed logins sharing IP + HASSH + UA stay unmerged (distinct identities)
        bait1 = client.post(
            "/auth/check",
            json={
                "username": "admin",
                "password": "admin123",
                "door": "ssh",
                "source_ip": "203.0.113.99",
                "hassh": "d" * 32,
                "user_agent": "UA-1",
                "ssh_pubkey_fingerprints": ["SHA256:attackerKeyA"],
            },
        ).json()
        bait2 = client.post(
            "/auth/check",
            json={
                "username": "admin",
                "password": "admin123",
                "door": "ssh",
                "source_ip": "203.0.113.99",
                "hassh": "d" * 32,
                "user_agent": "UA-1",
            },
        ).json()
        assert bait1["identity_id"] != bait2["identity_id"]
        assert bait2["links_identity"] is False
        assert bait2["is_returner"] is False

        # 4. Offering the same SSH pubkey + HASSH merges into bait1 as a returner
        bait3 = client.post(
            "/auth/check",
            json={
                "username": "deploy",
                "password": "deploy2024",
                "door": "ssh",
                "source_ip": "192.0.2.77",
                "hassh": "d" * 32,
                "ssh_pubkey_fingerprints": ["SHA256:attackerKeyA"],
            },
        ).json()
        assert bait3["identity_id"] == bait1["identity_id"]
        assert bait3["links_identity"] is True
        assert bait3["is_returner"] is True
        assert bait3["matched_strong_signals"] == ["ssh_pubkey"]
        assert bait3["corroborating_signals"] == ["hassh"]
