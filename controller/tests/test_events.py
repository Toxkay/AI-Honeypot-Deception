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


@pytest.mark.parametrize(
    "name", ["container.injected", "container.diff_saved", "container.error"]
)
def test_types_d_does_not_know_are_not_published(sent, name):
    events.emit(name, "id-1", {"container_id": "decoy-aabbccdd"})
    assert sent == []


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
