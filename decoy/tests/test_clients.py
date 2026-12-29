"""Unit tests for Phase 3 Milestone 1: fast seed manifest, resilient ledger reader,
web-404 /var/www freeze guard, and Brain/Controller/Redis transport clients.
"""

from __future__ import annotations

import base64
import importlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from decoy.image.build_seed import build_seed, build_seed_manifest
from decoy.injector import (
    BrainArtifactClient,
    BrainClientError,
    ControllerInjectError,
    FileArtifactProposal,
    HttpControllerInjectorClient,
    InMemorySeenLedgerReader,
    RedisEventPublisher,
    SeenLedgerEntry,
    SqliteSeenLedgerReader,
    build_honeytoken_planted_event,
    evaluate_freeze_state,
    is_file_path_frozen,
    parse_brain_v02_artifact,
    validate_file_proposal,
)
from decoy.state import DEFAULT_ROOTFS_MANIFEST_PATH, WorldStateStore
from decoy.universe.context import build_universe_slice

IDENTITY_ID = "id-4a91f20c3b8e1104"
SESSION_ID = "sess-20261204-0001"
TEST_ADMIN_PASSWORD = "test-admin-bait-pw"


# ---------------------------------------------------------------------------
# 1. Fast in-memory deterministic seed manifest
# ---------------------------------------------------------------------------


def test_build_seed_manifest_exact_parity_and_speed(tmp_path: Path) -> None:
    disk_manifest = build_seed(
        db_path=tmp_path / "default" / "portal.db",
        sync_status_path=tmp_path / "default" / "sync_status.json",
        manifest_path=tmp_path / "default" / "manifest.json",
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
    )

    t0 = time.perf_counter()
    mem_manifest = build_seed_manifest()
    elapsed = time.perf_counter() - t0

    assert mem_manifest == disk_manifest
    assert elapsed < 0.5, f"build_seed_manifest took {elapsed:.3f}s (expected < 0.5s)"

    # Custom last_sync_at also matches build_seed 100%.
    custom_sync = "2026-12-10T14:30:00Z"
    disk_custom = build_seed(
        db_path=tmp_path / "custom" / "portal.db",
        sync_status_path=tmp_path / "custom" / "sync_status.json",
        manifest_path=tmp_path / "custom" / "manifest.json",
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
        last_sync_at=custom_sync,
    )
    mem_custom = build_seed_manifest(last_sync_at=custom_sync)
    assert mem_custom == disk_custom


# ---------------------------------------------------------------------------
# 2. Resilient SqliteSeenLedgerReader & InMemorySeenLedgerReader parity
# ---------------------------------------------------------------------------


def _sample_profile(
    *,
    goal: str = "credential_hunting",
    events_seen: int = 4,
    confidence: float = 0.82,
) -> dict[str, Any]:
    return {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": goal,
        "target_keywords": ["aws", ".env"],
        "skill_level": "medium",
        "domain": "both",
        "environment": "linux_server",
        "confidence": confidence,
        "events_seen": events_seen,
    }


def _sample_profile_message(
    *,
    identity_id: str = IDENTITY_ID,
    session_id: str = SESSION_ID,
    ts: str = "2026-12-04T09:10:00Z",
    profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "0.2",
        "session_id": session_id,
        "identity_id": identity_id,
        "ts": ts,
        "profile": profile or _sample_profile(),
    }


def test_sqlite_seen_ledger_reader_lazy_open_and_new_queries(tmp_path: Path) -> None:
    obs_db = importlib.import_module("observability.db")
    db_path = tmp_path / "sessions.db"
    assert not db_path.exists()

    # Does not crash when sessions.db does not exist yet.
    with SqliteSeenLedgerReader(db_path) as reader:
        assert reader.list_seen(IDENTITY_ID) == []
        assert reader.get_session_info(IDENTITY_ID) is None
        assert reader.get_latest_profile(IDENTITY_ID) is None
        assert reader.get_allocated_container(IDENTITY_ID) is None

        # Even if an empty DB file appears before tables are created, queries stay clean.
        raw_conn = sqlite3.connect(str(db_path))
        raw_conn.close()
        assert reader.list_seen(IDENTITY_ID) == []
        assert reader.get_session_info(IDENTITY_ID) is None
        assert reader.get_latest_profile(IDENTITY_ID) is None
        assert reader.get_allocated_container(IDENTITY_ID) is None

        # Ingest initializes the real observability/db.py schema in WAL mode and writes rows.
        writer = sqlite3.connect(str(db_path))
        try:
            writer.execute("PRAGMA journal_mode=WAL;")
            writer.executescript(obs_db.SCHEMA)
            writer.execute(
                """
                INSERT INTO sessions (
                    session_id, identity_id, door, src_ip, username,
                    credential_kind, container_id, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    SESSION_ID,
                    IDENTITY_ID,
                    "ssh",
                    "203.0.113.10",
                    "deploy",
                    "generated",
                    "decoy-a1b2c3d4",
                    "2026-12-04T09:00:00Z",
                ),
            )
            writer.execute(
                """
                INSERT INTO seen_ledger (
                    event_id, identity_id, session_id, ts, kind,
                    method, path, abs_path, query, status_code, redirect_location
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "evt-seen-1",
                    IDENTITY_ID,
                    SESSION_ID,
                    "2026-12-04T09:01:00Z",
                    "ssh_read",
                    None,
                    "~/.aws/credentials",
                    None,
                    None,
                    None,
                    None,
                ),
            )

            older_profile = _sample_profile(goal="reconnaissance", events_seen=2)
            newer_profile = _sample_profile(goal="credential_hunting", events_seen=5)
            other_sess_profile = _sample_profile(goal="data_theft", events_seen=7)

            for raw_hash, sid, ts, prof in (
                (
                    "hash-1",
                    SESSION_ID,
                    "2026-12-04T09:02:00Z",
                    older_profile,
                ),
                (
                    "hash-2",
                    SESSION_ID,
                    "2026-12-04T09:05:00Z",
                    newer_profile,
                ),
                (
                    "hash-3",
                    "sess-20261204-0002",
                    "2026-12-04T09:08:00Z",
                    other_sess_profile,
                ),
            ):
                msg = _sample_profile_message(session_id=sid, ts=ts, profile=prof)
                writer.execute(
                    """
                    INSERT INTO profiles (
                        raw_hash, session_id, identity_id, ts, goal, actor_type,
                        skill_level, domain, environment, confidence, events_seen,
                        target_keywords, raw
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        raw_hash,
                        sid,
                        IDENTITY_ID,
                        ts,
                        prof["goal"],
                        prof["actor_type"],
                        prof["skill_level"],
                        prof["domain"],
                        prof["environment"],
                        prof["confidence"],
                        prof["events_seen"],
                        json.dumps(prof["target_keywords"]),
                        json.dumps(msg),
                    ),
                )

            writer.execute(
                """
                INSERT INTO events (
                    event_id, ts, session_id, identity_id, door, type, payload, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "evt-alloc-1",
                    "2026-12-04T08:59:00+00:00",
                    None,
                    IDENTITY_ID,
                    "internal",
                    "container_allocated",
                    json.dumps(
                        {
                            "container_id": "decoy-00000001",
                            "reused": False,
                            "last_sync_at": "2026-12-04T08:59:00Z",
                        }
                    ),
                    "1.0",
                ),
            )
            writer.execute(
                """
                INSERT INTO events (
                    event_id, ts, session_id, identity_id, door, type, payload, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    "evt-alloc-2",
                    "2026-12-04T09:00:00+00:00",
                    None,
                    IDENTITY_ID,
                    "internal",
                    "container_allocated",
                    json.dumps(
                        {
                            "container_id": "decoy-a1b2c3d4",
                            "reused": True,
                        }
                    ),
                    "1.0",
                ),
            )
            writer.commit()
        finally:
            writer.close()

        # Lazy connection picks up all tables cleanly.
        seen = reader.list_seen(IDENTITY_ID)
        assert len(seen) == 1
        assert seen[0].path == "~/.aws/credentials"

        session = reader.get_session_info(IDENTITY_ID, session_id=SESSION_ID)
        assert session is not None
        assert session["login_user"] == "deploy"
        assert session["container_id"] == "decoy-a1b2c3d4"

        # Exact session_id match returns latest profile for that session (unwrapped).
        prof_for_sess = reader.get_latest_profile(IDENTITY_ID, session_id=SESSION_ID)
        assert prof_for_sess == newer_profile

        # Missing session_id falls back to latest profile for identity_id overall.
        prof_fallback = reader.get_latest_profile(
            IDENTITY_ID, session_id="sess-unknown"
        )
        assert prof_fallback == other_sess_profile

        # No session_id returns latest profile for identity_id overall.
        assert reader.get_latest_profile(IDENTITY_ID) == other_sess_profile
        assert reader.get_latest_profile("id-missing") is None

        # Latest container_allocated event parsed cleanly.
        alloc = reader.get_allocated_container(IDENTITY_ID)
        assert alloc == {
            "container_id": "decoy-a1b2c3d4",
            "reused": True,
            "last_sync_at": None,
        }
        assert reader.get_allocated_container("id-missing") is None

    # Closing an unopened reader is safe and idempotent.
    unopened = SqliteSeenLedgerReader(tmp_path / "never_created.db")
    unopened.close()
    unopened.close()


def test_in_memory_seen_ledger_reader_profile_and_allocation_parity() -> None:
    prof_sess = _sample_profile(goal="credential_hunting", events_seen=4)
    prof_latest = _sample_profile(goal="data_theft", events_seen=6)

    reader = InMemorySeenLedgerReader()
    reader.set_profile(
        IDENTITY_ID,
        _sample_profile_message(session_id=SESSION_ID, profile=prof_sess),
        session_id=SESSION_ID,
    )
    reader.set_profile(IDENTITY_ID, prof_latest)
    reader.set_allocated_container(
        IDENTITY_ID,
        {
            "container_id": "decoy-a1b2c3d4",
            "reused": False,
            "last_sync_at": "2026-12-04T09:00:00Z",
        },
    )

    assert reader.get_latest_profile(IDENTITY_ID, session_id=SESSION_ID) == prof_sess
    assert (
        reader.get_latest_profile(IDENTITY_ID, session_id="sess-other") == prof_latest
    )
    assert reader.get_latest_profile(IDENTITY_ID) == prof_latest
    assert reader.get_latest_profile("id-missing") is None

    assert reader.get_allocated_container(IDENTITY_ID) == {
        "container_id": "decoy-a1b2c3d4",
        "reused": False,
        "last_sync_at": "2026-12-04T09:00:00Z",
    }
    assert reader.get_allocated_container("id-missing") is None


# ---------------------------------------------------------------------------
# 3. Web-404 /var/www freeze guard
# ---------------------------------------------------------------------------


def test_web_404_blocks_var_www_and_var_www_html_injections(tmp_path: Path) -> None:
    freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/secret.bak",
                status_code=404,
            ),
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/backups/old.env",
                status_code=404,
            ),
        ]
    )

    for blocked in (
        "/var/www/secret.bak",
        "/var/www/html/secret.bak",
        "/var/www/backups/old.env",
        "/var/www/html/backups/old.env",
    ):
        frozen, reason = is_file_path_frozen(freeze, blocked)
        assert frozen is True, f"expected {blocked} to be frozen"
        assert reason is not None
        assert "web path already observed as 404" in reason

    for allowed in (
        "/home/deploy/.aws/credentials",
        "/var/www/html/other.bak",
        "/var/www/other.bak",
        "/opt/backups/secret.bak",
    ):
        assert is_file_path_frozen(freeze, allowed) == (False, None)

    # End-to-end verification through validate_file_proposal.
    seed_manifest = build_seed_manifest()
    universe = build_universe_slice()
    with WorldStateStore(tmp_path / "world_state.db") as store:
        store.init_world(
            IDENTITY_ID,
            container_id="decoy-a1b2c3d4",
            login_user="deploy",
            last_sync_at=seed_manifest["last_sync_at"],
            source_host=seed_manifest["source_host"],
            seed_manifest=seed_manifest,
            rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
        )
        for target_path in ("/var/www/secret.bak", "/var/www/html/secret.bak"):
            proposal = FileArtifactProposal(
                target_path=target_path,
                content="HOST=alex-app01.corp.vessara.com\nSYNC_MODE=mirror\n",
                owner="deploy",
                group="deploy",
                mode="0640",
                mtime="2026-11-20T08:00:00Z",
            )
            res = validate_file_proposal(
                proposal,
                world_state=store,
                identity_id=IDENTITY_ID,
                universe=universe,
                freeze_state=freeze,
            )
            assert res.ok is False
            assert any(i.code == "path_frozen" for i in res.issues)

        unseen_www = FileArtifactProposal(
            target_path="/var/www/html/other.bak",
            content="HOST=alex-app01.corp.vessara.com\nSYNC_MODE=mirror\n",
            owner="deploy",
            group="deploy",
            mode="0640",
            mtime="2026-11-20T08:00:00Z",
        )
        ok_res = validate_file_proposal(
            unseen_www,
            world_state=store,
            identity_id=IDENTITY_ID,
            universe=universe,
            freeze_state=freeze,
        )
        assert ok_res.ok is True


# ---------------------------------------------------------------------------
# 4. BrainArtifactClient (httpx.MockTransport)
# ---------------------------------------------------------------------------


def test_brain_artifact_client_ok_skipped_errors_and_health() -> None:
    captured_requests: list[dict[str, Any]] = []
    brain_artifact_payload = {
        "schema_version": "0.2",
        "artifact_type": "aws_credentials",
        "target_path": "/home/deploy/.aws/credentials",
        "content": (
            "[default]\n"
            "# nightly backup upload (alex-app01 -> vessara-backups-alex)\n"
            "aws_access_key_id = {{HONEYTOKEN}}\n"
            "region = eu-central-1\n"
        ),
        "honeytoken_kind": "aws_key",
        "owner": "deploy",
        "group": "deploy",
        "mode": "0600",
        "mtime": "2026-11-21T08:14:00+00:00",
        "referenced_entities": {
            "staff_usernames": ["yadel"],
            "customer_codes": ["CUS-0001"],
            "project_codes": ["VSP-2026-01"],
            "hosts": ["alex-app01.corp.vessara.com"],
        },
    }

    mode = {"case": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            if mode["case"] == "health_ok":
                return httpx.Response(
                    200,
                    json={"status": "ok", "provider": "stub", "model_id": "stub"},
                )
            if mode["case"] == "health_down":
                return httpx.Response(503, json={"status": "unhealthy"})
            raise httpx.ConnectError("connection refused", request=request)

        assert request.url.path == "/generate-artifact"
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append(body)

        if mode["case"] == "ok":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "artifact": brain_artifact_payload,
                    "used_fallback": False,
                    "source": "ollama",
                    "error": None,
                },
            )
        if mode["case"] == "skipped":
            return httpx.Response(
                200,
                json={
                    "status": "skipped",
                    "artifact": None,
                    "used_fallback": True,
                    "source": "stub",
                    "error": "circuit_open",
                },
            )
        if mode["case"] == "422":
            return httpx.Response(422, json={"detail": "validation error"})
        if mode["case"] == "500":
            return httpx.Response(500, json={"detail": "internal error"})
        if mode["case"] == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if mode["case"] == "bad_json":
            return httpx.Response(200, content=b"not-json")
        raise AssertionError(f"unexpected mode: {mode['case']}")

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    profile = _sample_profile()
    proposal = {
        "schema_version": "0.2",
        "action": "plant_honeytoken",
        "rationale": "Attacker probed AWS credential paths.",
        "severity": None,
        "artifact_type": "aws_credentials",
    }

    with BrainArtifactClient("http://brain.local:8100", client=http_client) as client:
        # 1. status="ok" -> feeds parse_brain_v02_artifact cleanly.
        res = client.generate_artifact(
            session_id=SESSION_ID,
            identity_id=IDENTITY_ID,
            login_user="deploy",
            profile=profile,
            proposal=proposal,
            universe_slice={"identity": {"short_name": "Vessara"}},
            world_state_slice={"last_sync_at": "2026-12-03T06:00:00Z"},
            attacker_data="cat ~/.aws/credentials",
            honeytoken_kind="aws_key",
        )
        assert res.status == "ok"
        assert res.used_fallback is False
        assert res.source == "ollama"
        assert res.error is None
        assert res.artifact is not None

        # Exact allowed GenerateArtifactRequest keys (extra="forbid").
        assert set(captured_requests[0].keys()) == {
            "session_id",
            "identity_id",
            "login_user",
            "profile",
            "proposal",
            "universe_slice",
            "world_state_slice",
            "attacker_data",
            "honeytoken_kind",
        }
        parsed = parse_brain_v02_artifact(res.artifact)
        assert parsed.target_path == "/home/deploy/.aws/credentials"
        assert parsed.honeytoken_kind == "aws_key"
        assert parsed.mtime == "2026-11-21T08:14:00Z"

        # 2. status="skipped".
        mode["case"] = "skipped"
        skipped = client.generate_artifact(
            profile=profile,
            proposal=proposal,
            login_user="admin",
        )
        assert skipped.status == "skipped"
        assert skipped.artifact is None
        assert skipped.used_fallback is True
        assert skipped.error == "circuit_open"

        # 3. 422 -> non-retryable BrainClientError.
        mode["case"] = "422"
        with pytest.raises(BrainClientError) as exc_422:
            client.generate_artifact(profile=profile, proposal=proposal)
        assert exc_422.value.status_code == 422
        assert exc_422.value.retryable is False

        # 4. 500 -> retryable BrainClientError.
        mode["case"] = "500"
        with pytest.raises(BrainClientError) as exc_500:
            client.generate_artifact(profile=profile, proposal=proposal)
        assert exc_500.value.status_code == 500
        assert exc_500.value.retryable is True

        # 5. Timeout -> retryable BrainClientError with status_code=None.
        mode["case"] = "timeout"
        with pytest.raises(BrainClientError) as exc_to:
            client.generate_artifact(profile=profile, proposal=proposal)
        assert exc_to.value.status_code is None
        assert exc_to.value.retryable is True

        # 6. Invalid JSON -> retryable BrainClientError.
        mode["case"] = "bad_json"
        with pytest.raises(BrainClientError) as exc_bad:
            client.generate_artifact(profile=profile, proposal=proposal)
        assert exc_bad.value.retryable is True

        # 7. Invalid login_user rejected client-side before sending.
        with pytest.raises(ValueError, match="login_user"):
            client.generate_artifact(
                profile=profile, proposal=proposal, login_user="root"
            )

        # 8. health() checks.
        mode["case"] = "health_ok"
        assert client.health() is True
        mode["case"] = "health_down"
        assert client.health() is False
        mode["case"] = "health_err"
        assert client.health() is False

    http_client.close()


# ---------------------------------------------------------------------------
# 5. HttpControllerInjectorClient (httpx.MockTransport)
# ---------------------------------------------------------------------------


def test_http_controller_injector_client_inject_errors_and_find_container() -> None:
    mode = {"case": "ok"}
    captured: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/containers":
            if mode["case"] == "list_err":
                raise httpx.ConnectError("refused", request=request)
            return httpx.Response(
                200,
                json={
                    "containers": [
                        {
                            "container_id": "decoy-stopped1",
                            "identity_id": IDENTITY_ID,
                            "ip": "10.99.0.10",
                            "state": "stopped",
                            "created_at": "2026-12-04T09:30:00Z",
                        },
                        {
                            "container_id": "decoy-run-old",
                            "identity_id": IDENTITY_ID,
                            "ip": "10.99.0.11",
                            "state": "running",
                            "created_at": "2026-12-04T09:00:00Z",
                        },
                        {
                            "container_id": "decoy-run-new",
                            "identity_id": IDENTITY_ID,
                            "ip": "10.99.0.12",
                            "state": "running",
                            "created_at": "2026-12-04T09:15:00Z",
                        },
                        {
                            "container_id": "decoy-other",
                            "identity_id": "id-other",
                            "ip": "10.99.0.20",
                            "state": "running",
                            "created_at": "2026-12-04T09:20:00Z",
                        },
                    ]
                },
            )

        body = json.loads(request.content.decode("utf-8"))
        captured.append((request.url.raw_path.decode("ascii"), body))

        if mode["case"] == "ok":
            return httpx.Response(
                200,
                json={"ok": True, "path": body["path"], "mtime_set": True},
            )
        if mode["case"] == "409":
            return httpx.Response(
                409,
                json={
                    "error": {
                        "code": "path_exists",
                        "message": "file already exists",
                        "retryable": False,
                    }
                },
            )
        if mode["case"] == "404":
            return httpx.Response(
                404,
                json={
                    "error": {
                        "code": "not_found",
                        "message": "container not found",
                        "retryable": False,
                    }
                },
            )
        if mode["case"] == "422":
            return httpx.Response(
                422,
                json={
                    "error": {
                        "code": "path_invalid",
                        "message": "path outside allowlist",
                        "retryable": False,
                    }
                },
            )
        if mode["case"] == "503":
            return httpx.Response(
                503,
                json={
                    "error": {
                        "code": "backend_unavailable",
                        "message": "docker unreachable",
                        "retryable": True,
                    }
                },
            )
        if mode["case"] == "network":
            raise httpx.ConnectError("network unreachable", request=request)
        raise AssertionError(f"unexpected mode: {mode['case']}")

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proposal = FileArtifactProposal(
        target_path="/home/deploy/.aws/credentials",
        content="[default]\naws_access_key_id = VSLK7QXM2LDN4VPR8TJC\n",
        owner="deploy",
        group="deploy",
        mode="0600",
        mtime="2026-11-21T08:14:00Z",
    )

    with HttpControllerInjectorClient(
        "http://controller.local:8000", client=http_client
    ) as client:
        # 1. 200 OK inject_file (also confirms URL-encoding of container_id).
        res = client.inject_file("decoy/a1b2 c3", proposal)
        assert res.ok is True
        assert res.path == "/home/deploy/.aws/credentials"
        assert res.mtime_set is True
        path, sent_body = captured[0]
        assert path == "/containers/decoy%2Fa1b2%20c3/inject"
        assert (
            base64.b64decode(sent_body["content_b64"]).decode("utf-8")
            == proposal.content
        )
        assert sent_body["owner"] == "deploy"
        assert sent_body["group"] == "deploy"
        assert sent_body["mode"] == "0600"
        assert sent_body["mtime"] == "2026-11-21T08:14:00Z"

        # 2. Structured controller error envelopes.
        for case, status, code, retryable in (
            ("409", 409, "path_exists", False),
            ("404", 404, "not_found", False),
            ("422", 422, "path_invalid", False),
            ("503", 503, "backend_unavailable", True),
        ):
            mode["case"] = case
            with pytest.raises(ControllerInjectError) as exc_info:
                client.inject_file("decoy-a1b2c3d4", proposal)
            assert exc_info.value.status_code == status
            assert exc_info.value.code == code
            assert exc_info.value.retryable is retryable

        # 3. Network error -> retryable backend_unavailable.
        mode["case"] = "network"
        with pytest.raises(ControllerInjectError) as exc_net:
            client.inject_file("decoy-a1b2c3d4", proposal)
        assert exc_net.value.status_code is None
        assert exc_net.value.code == "backend_unavailable"
        assert exc_net.value.retryable is True

        # 4. find_container_for_identity prefers running & newest created_at.
        mode["case"] = "ok"
        found = client.find_container_for_identity(IDENTITY_ID)
        assert found is not None
        assert found["container_id"] == "decoy-run-new"
        assert found["state"] == "running"
        assert client.find_container_for_identity("id-nonexistent") is None

        # 5. Network failure on GET /containers raises retryable ControllerInjectError.
        mode["case"] = "list_err"
        with pytest.raises(ControllerInjectError) as exc_list:
            client.find_container_for_identity(IDENTITY_ID)
        assert exc_list.value.code == "backend_unavailable"
        assert exc_list.value.retryable is True

    http_client.close()


# ---------------------------------------------------------------------------
# 6. RedisEventPublisher (fake Redis double + common.events.Event validation)
# ---------------------------------------------------------------------------


class _FakeRedis:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.closed = False

    def xadd(self, stream: str, fields: dict[str, str]) -> str:
        self.calls.append((stream, dict(fields)))
        return f"1700000000000-{len(self.calls)}"

    def close(self) -> None:
        self.closed = True


def test_redis_event_publisher_xadd_and_common_event_parity() -> None:
    common_events = importlib.import_module("common.events")
    fake_redis = _FakeRedis()
    publisher = RedisEventPublisher(fake_redis, stream="events")

    event = build_honeytoken_planted_event(
        identity_id=IDENTITY_ID,
        session_id=SESSION_ID,
        token_id="awskey-1a2b3c4d",
        kind="aws_key",
        path="/home/deploy/.aws/credentials",
        ts="2026-12-04T09:15:00Z",
    )
    publisher.publish_event(event)

    assert len(fake_redis.calls) == 1
    stream, fields = fake_redis.calls[0]
    assert stream == "events"
    assert set(fields.keys()) == {"data"}
    # Compact JSON (no spaces after ':' or ',').
    assert ": " not in fields["data"]
    assert ", " not in fields["data"]

    validated = common_events.Event.model_validate_json(fields["data"])
    assert validated.door.value == "internal"
    assert validated.type.value == "honeytoken_planted"
    assert validated.identity_id == IDENTITY_ID
    assert validated.session_id == SESSION_ID
    assert validated.payload == {
        "token_id": "awskey-1a2b3c4d",
        "kind": "aws_key",
        "path": "/home/deploy/.aws/credentials",
    }

    # Missing or extra envelope keys are rejected before xadd.
    bad_extra = {**event, "extra_field": 1}
    with pytest.raises(ValueError, match="extra"):
        publisher.publish_event(bad_extra)

    bad_missing = {k: v for k, v in event.items() if k != "schema_version"}
    with pytest.raises(ValueError, match="missing"):
        publisher.publish_event(bad_missing)

    assert len(fake_redis.calls) == 1
