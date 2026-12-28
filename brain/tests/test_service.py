import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from brain import llm
from brain.api import create_app
from brain.contracts import GeneratedArtifact
from brain.service import (
    GROUP,
    STREAM_ACTIONS,
    STREAM_EVENTS,
    STREAM_PROFILES,
    run_consumer,
)
from brain.state import BrainEngine
from common.events import Door, Event, EventType
from observability.fakes import FakeRedis
from observability.labeller import label_message
from observability.messages import ActionMessage as ObsActionMessage
from observability.messages import ProfileMessage as ObsProfileMessage

COMPANY_JSON = (
    Path(__file__).resolve().parents[2] / "decoy" / "universe" / "company.json"
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    llm.reset_runtime_state()
    yield
    llm.reset_runtime_state()


def _sample_generate_request(**overrides) -> dict:
    company = json.loads(COMPANY_JSON.read_text(encoding="utf-8"))
    base = {
        "session_id": "sess-1",
        "identity_id": "id-1",
        "login_user": "deploy",
        "profile": {
            "schema_version": "0.2",
            "actor_type": "human",
            "goal": "credential_hunting",
            "target_keywords": ["aws", ".env"],
            "skill_level": "medium",
            "domain": "both",
            "environment": "linux_server",
            "confidence": 0.85,
            "events_seen": 3,
        },
        "proposal": {
            "schema_version": "0.2",
            "action": "plant_honeytoken",
            "artifact_type": "aws_credentials",
            "rationale": "Plant AWS key in unseen path.",
        },
        "universe_slice": company,
        "world_state_slice": {
            "identity_id": "SECRET_HOST_ID",
            "container_id": "decoy-secret-container",
            "last_sync_at": "2026-12-03T06:00:00Z",
            "source_host": "alex-app01.corp.vessara.com",
            "login_user": "deploy",
            "existing_paths": [],
            "frozen_paths": [],
        },
    }
    base.update(overrides)
    return base


# ------------------------------------------------------------------ HTTP API
def test_health_endpoint_returns_200_and_provider_info():
    client = TestClient(create_app())
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["provider"] == "stub"
    assert body["model_id"] == "stub"


def test_generate_artifact_endpoint_strips_host_ids_and_returns_valid_artifact(
    monkeypatch,
):
    seen_prompt = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_prompt["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "target_path": "/home/deploy/.aws/credentials",
                            "content": (
                                "[default]\n"
                                "aws_access_key_id = {{HONEYTOKEN}}\n"
                                "region = eu-central-1\n"
                            ),
                            "owner": "deploy",
                            "group": "deploy",
                            "mode": "0600",
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    client = TestClient(create_app())
    resp = client.post("/generate-artifact", json=_sample_generate_request())
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["used_fallback"] is False
    art = GeneratedArtifact.model_validate(body["artifact"])
    assert "{{HONEYTOKEN}}" in art.content

    # Host-side identity_id and container_id must never reach the LLM prompt.
    prompt_text = json.dumps(seen_prompt["body"])
    assert "SECRET_HOST_ID" not in prompt_text
    assert "decoy-secret-container" not in prompt_text


def test_generate_artifact_endpoint_returns_skipped_when_all_dirs_frozen(monkeypatch):
    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ollama down", request=request)

    transport = httpx.MockTransport(fail_connect)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    req = _sample_generate_request()
    req["world_state_slice"]["frozen_paths"] = ["/home/deploy", "/tmp", "/srv"]
    client = TestClient(create_app())
    resp = client.post("/generate-artifact", json=req)
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "skipped"
    assert body["artifact"] is None
    assert body["used_fallback"] is True


# --------------------------------------------------------- Redis consumer E2E
def _run_until_drained(r: FakeRedis, engine: BrainEngine | None = None) -> None:
    calls = 0

    def stop() -> bool:
        nonlocal calls
        if r.drained(GROUP, [STREAM_EVENTS]):
            calls += 1
            return calls > 1
        return False

    run_consumer(r, engine or BrainEngine(), stop=stop, block_ms=10)


def test_consumer_end_to_end_with_observability_labeller_and_messages():
    r = FakeRedis()
    raw_events = [
        Event(
            door=Door.WEB,
            type=EventType.WEB_REQUEST,
            session_id="sess-e2e",
            identity_id="id-e2e",
            payload={"method": "GET", "path": "/.env"},
        ),
        Event(
            door=Door.SSH,
            type=EventType.SSH_COMMAND,
            session_id="sess-e2e",
            identity_id="id-e2e",
            payload={"command": "cat ~/.aws/credentials"},
        ),
        Event(
            door=Door.SSH,
            type=EventType.SSH_COMMAND,
            session_id="sess-e2e",
            identity_id="id-e2e",
            payload={"command": "ls -la ~/.ssh"},
        ),
    ]
    # Push malformed message + labelled events produced by D's real labeller.
    r.xadd(STREAM_EVENTS, {"data": "not valid json"})
    for ev in raw_events:
        labelled = label_message({"data": ev.model_dump_json()})
        assert labelled is not None
        r.xadd(STREAM_EVENTS, {"data": labelled.model_dump_json()})

    _run_until_drained(r)
    assert r.drained(GROUP, [STREAM_EVENTS])

    profiles = r.streams.get(STREAM_PROFILES, [])
    actions = r.streams.get(STREAM_ACTIONS, [])
    assert len(profiles) >= 1
    assert len(actions) >= 1

    # Validate every output against D's observability ingest models.
    for _msg_id, fields in profiles:
        p = ObsProfileMessage.model_validate_json(fields["data"])
        assert p.session_id == "sess-e2e"
        assert p.identity_id == "id-e2e"
        assert p.profile.goal == "credential_hunting"
    for _msg_id, fields in actions:
        a = ObsActionMessage.model_validate_json(fields["data"])
        assert a.session_id == "sess-e2e"
        assert a.identity_id == "id-e2e"


def test_consumer_recovers_pending_messages_and_falls_back_to_rule_only_when_llm_down(
    monkeypatch,
):
    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ollama stopped", request=request)

    transport = httpx.MockTransport(fail_connect)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    r = FakeRedis()
    r.xgroup_create(STREAM_EVENTS, GROUP, id="0", mkstream=True)
    ev = label_message(
        {
            "data": Event(
                door=Door.WEB,
                type=EventType.WEB_REQUEST,
                session_id="sess-pend",
                identity_id="id-pend",
                payload={"method": "GET", "path": "/.env"},
            ).model_dump_json()
        }
    )
    assert ev is not None
    # Simulate an unacknowledged pending message left over from a prior crash.
    msg_id = r.xadd(STREAM_EVENTS, {"data": ev.model_dump_json()})
    r.xreadgroup(GROUP, "brain-1", {STREAM_EVENTS: ">"}, count=10)
    assert msg_id in r.pending[(STREAM_EVENTS, GROUP)]

    _run_until_drained(r)
    assert r.drained(GROUP, [STREAM_EVENTS])
    profiles = r.streams.get(STREAM_PROFILES, [])
    assert len(profiles) == 1
    p = ObsProfileMessage.model_validate_json(profiles[0][1]["data"])
    assert p.profile.goal == "credential_hunting"
    assert p.profile.events_seen == 1
    assert r.streams.get(STREAM_ACTIONS, []) == []


def test_deliver_skips_xack_on_empty_batch():
    from brain.service import _deliver

    class StrictAckRedis:
        def xack(self, stream, group, *ids):
            assert ids, "real Redis rejects XACK with zero message IDs"

    _deliver(
        StrictAckRedis(),
        BrainEngine(),
        STREAM_EVENTS,
        GROUP,
        [],
        profiles_stream=STREAM_PROFILES,
        actions_stream=STREAM_ACTIONS,
    )


def test_health_endpoint_returns_503_when_unhealthy():
    unhealthy = TestClient(create_app(health_check=lambda: False))
    resp = unhealthy.get("/health")
    assert resp.status_code == 503
    assert resp.json()["status"] == "unhealthy"

    healthy = TestClient(create_app(health_check=lambda: True))
    ok_resp = healthy.get("/health")
    assert ok_resp.status_code == 200
    assert ok_resp.json()["status"] == "ok"


def test_deliver_acks_each_message_and_honors_stop(monkeypatch):
    from brain import service

    acked: list[str] = []
    processed = 0

    class RecordingRedis:
        def xack(self, stream, group, *ids):
            acked.extend(ids)

    def fake_handle(*args, **kwargs):
        nonlocal processed
        processed += 1
        if processed == 2:
            raise RuntimeError("boom on second message")

    monkeypatch.setattr(service, "handle_message", fake_handle)

    with pytest.raises(RuntimeError, match="boom on second message"):
        service._deliver(
            RecordingRedis(),
            BrainEngine(),
            STREAM_EVENTS,
            GROUP,
            [("1-0", {"data": "{}"}), ("2-0", {"data": "{}"}), ("3-0", {"data": "{}"})],
            profiles_stream=STREAM_PROFILES,
            actions_stream=STREAM_ACTIONS,
        )
    assert acked == ["1-0"]

    acked.clear()
    processed = 0
    service._deliver(
        RecordingRedis(),
        BrainEngine(),
        STREAM_EVENTS,
        GROUP,
        [("1-0", {"data": "{}"}), ("2-0", {"data": "{}"})],
        profiles_stream=STREAM_PROFILES,
        actions_stream=STREAM_ACTIONS,
        stop=lambda: processed >= 1,
    )
    assert acked == ["1-0"]


def test_generate_artifact_validates_login_user_and_strips_table_max_pks(monkeypatch):
    client = TestClient(create_app())
    bad = client.post(
        "/generate-artifact", json=_sample_generate_request(login_user="depl0y")
    )
    assert bad.status_code == 422

    seen_prompt = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_prompt["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "target_path": "/home/deploy/.aws/credentials",
                            "content": "[default]\naws_access_key_id = {{HONEYTOKEN}}\n",
                            "owner": "deploy",
                            "group": "deploy",
                            "mode": "0600",
                        }
                    )
                }
            },
        )

    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    req = _sample_generate_request()
    req["world_state_slice"]["table_max_pks"] = {"customers": 150}
    resp = client.post("/generate-artifact", json=req)
    assert resp.status_code == 200
    assert "table_max_pks" not in json.dumps(seen_prompt["body"])


def test_create_service_app_wires_and_resets_default_redis_url(monkeypatch):
    from brain import events, service

    monkeypatch.setattr(service, "_consumer_worker", lambda *args, **kwargs: None)
    app = service.create_service_app(redis_url="redis://example:6379/0")
    events.reset_redis()
    assert events._default_redis_url is None

    with TestClient(app):
        assert events._default_redis_url == "redis://example:6379/0"

    assert events._default_redis_url is None
