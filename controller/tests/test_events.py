"""Events must pass D's validator and must never break a request."""

import json

import pytest

from app import events
from common.events import Door, Event, EventType


@pytest.fixture
def sent():
    box: list[str] = []
    events.set_sink(box.append)
    yield box
    events.set_sink(None)


def test_allocated_follows_d_envelope(sent):
    events.emit(
        "container.allocated",
        "id-1",
        {"container_id": "decoy-aabbccdd", "reused": False},
    )
    assert len(sent) == 1
    e = Event.model_validate_json(sent[0])  # D's own validator
    assert e.door == Door.INTERNAL
    assert e.type == EventType.CONTAINER_ALLOCATED
    assert e.session_id is None
    assert e.identity_id == "id-1"
    assert e.schema_version == "1.0"
    assert e.ts.tzinfo is not None


def test_destroyed_is_published(sent):
    events.emit(
        "container.destroyed",
        "id-1",
        {"container_id": "decoy-aabbccdd", "diff_saved": True},
    )
    assert json.loads(sent[0])["type"] == "container_destroyed"


@pytest.mark.parametrize("name", ["container.injected", "container.diff_saved"])
def test_types_d_does_not_know_are_not_published(sent, name):
    events.emit(name, "id-1", {"container_id": "decoy-aabbccdd"})
    assert sent == []


def test_container_error_follows_d_envelope(sent):
    events.emit_error(
        "save_diff",
        "diff save failed (IncusError)",
        container_id="decoy-aabbccdd",
        identity_id="id-1",
    )
    assert len(sent) == 1
    e = Event.model_validate_json(sent[0])
    assert e.door == Door.INTERNAL
    assert e.type == EventType.CONTAINER_ERROR
    assert e.session_id is None
    assert e.identity_id == "id-1"
    assert e.schema_version == "1.0"
    assert e.payload == {
        "container_id": "decoy-aabbccdd",
        "operation": "save_diff",
        "message": "diff save failed (IncusError)",
    }


def test_container_error_rejects_unknown_operation(sent):
    with pytest.raises(ValueError):
        events.emit_error("unknown_op", "boom", container_id="decoy-aabbccdd")
    assert sent == []


def test_container_error_truncates_and_normalizes_message(sent):
    long_msg = "err\n  " + ("x" * 300)
    events.emit_error("refill", long_msg)
    e = Event.model_validate_json(sent[0])
    assert e.payload["container_id"] is None
    assert e.payload["operation"] == "refill"
    assert len(e.payload["message"]) == events.MAX_ERROR_MESSAGE
    assert e.payload["message"].endswith("...")
    assert "\n" not in e.payload["message"]


def test_container_resources_follows_d_envelope(sent):
    events.emit(
        "container.resources",
        "id-1",
        {
            "container_id": "decoy-aabbccdd",
            "cpu_pct": 12.5,
            "mem_bytes": 1024,
            "disk_bytes": 2048,
            "processes": 9,
        },
    )
    assert len(sent) == 1
    e = Event.model_validate_json(sent[0])
    assert e.door == Door.INTERNAL
    assert e.type == EventType.CONTAINER_RESOURCES
    assert e.session_id is None
    assert e.identity_id == "id-1"
    assert e.payload == {
        "container_id": "decoy-aabbccdd",
        "cpu_pct": 12.5,
        "mem_bytes": 1024,
        "disk_bytes": 2048,
        "processes": 9,
    }


def test_publish_failure_does_not_raise():
    def broken(_):
        raise ConnectionError("redis is down")

    events.set_sink(broken)
    try:
        out = events.emit(
            "container.allocated",
            "id-1",
            {"container_id": "decoy-aabbccdd", "reused": False},
        )
    finally:
        events.set_sink(None)
    assert out["type"] == "container_allocated"


def test_no_redis_url_means_log_only(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    events.set_sink(None)
    events.emit(
        "container.allocated", None, {"container_id": "decoy-aabbccdd", "reused": False}
    )
