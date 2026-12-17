"""The labeller: events in, label events out, nothing lost, nothing doubled."""

import os
import threading
import time
import uuid

import pytest
import redis

from common.events import Door, Event, EventType
from observability.fakes import FakeRedis
from observability.labeller import GROUP, STREAM, label_message, label_to_event, run
from observability.rules import label_event


def command(text: str, session="s-1", identity="id-1") -> Event:
    return Event(
        door=Door.SSH,
        type=EventType.SSH_COMMAND,
        session_id=session,
        identity_id=identity,
        payload={"command": text},
    )


def fields(event: Event) -> dict:
    return {"data": event.model_dump_json()}


# ------------------------------------------------------------ one message
def test_a_label_event_follows_the_contract():
    source = command("cat ~/.aws/credentials")
    out = label_message(fields(source))
    assert out.type == EventType.EVENT_LABELLED
    assert out.door == Door.INTERNAL
    assert (out.session_id, out.identity_id) == ("s-1", "id-1")
    assert set(out.payload) == {
        "source_event_id", "source_type", "text", "labelled",
        "technique_id", "goal_hint", "rule_confidence", "rules",
    }  # fmt: skip
    assert out.payload["source_event_id"] == source.event_id
    assert out.payload["source_type"] == "ssh_command"
    assert out.payload["text"] == "cat ~/.aws/credentials"
    assert out.payload["labelled"] is True
    assert out.payload["technique_id"] == "T1552.001"
    assert out.payload["goal_hint"] == "credential_hunting"
    assert out.payload["rule_confidence"] == pytest.approx(0.85)
    assert out.payload["rules"] == ["SSH-CRED-AWS"]


def test_an_unlabelled_event_is_marked_as_such():
    out = label_message(fields(command("echo hello")))
    assert out.payload["labelled"] is False
    assert out.payload["technique_id"] is None
    assert out.payload["goal_hint"] == "unknown"
    assert out.payload["rule_confidence"] == 0
    assert out.payload["rules"] == []


def test_the_label_id_depends_only_on_the_source_event():
    source = command("whoami")
    first = label_to_event(label_event(source), source)
    second = label_to_event(label_event(source), source)
    other = label_to_event(label_event(command("whoami")), command("whoami"))
    assert first.event_id == second.event_id
    assert first.event_id != other.event_id


@pytest.mark.parametrize(
    "message",
    [
        None,
        {},
        {"other": "x"},
        {"data": "not json"},
        {"data": '{"door": "ssh"}'},
        fields(Event(door=Door.SSH, type=EventType.GATE_DECISION)),
        fields(Event(door=Door.INTERNAL, type=EventType.EVENT_LABELLED)),
    ],
)
def test_messages_with_nothing_to_label_give_nothing(message):
    assert label_message(message) is None


# --------------------------------------------------------------- the loop
def test_run_publishes_one_label_per_labelled_event_and_acknowledges_all():
    r = FakeRedis()
    r.xadd(STREAM, fields(command("ls")))
    r.xadd(STREAM, fields(Event(door=Door.SSH, type=EventType.GATE_DECISION)))
    r.xadd(STREAM, {"data": "garbage"})
    r.xadd(STREAM, fields(command("cat /etc/shadow")))
    run(r, stop=lambda: r.drained(GROUP, [STREAM]), block_ms=1)

    labels = [
        Event.model_validate_json(f["data"])
        for _id, f in r.streams[STREAM]
        if '"event_labelled"' in f["data"]
    ]
    assert len(labels) == 2  # the gate decision and the garbage get no label
    assert [lb.payload["goal_hint"] for lb in labels] == [
        "reconnaissance",
        "credential_hunting",
    ]
    assert (
        r.pending[(STREAM, GROUP)] == {}
    )  # everything, labels included, is acknowledged


def test_labels_are_not_labelled_again():
    r = FakeRedis()
    r.xadd(STREAM, fields(command("whoami")))
    run(r, stop=lambda: r.drained(GROUP, [STREAM]), block_ms=1)
    # one source event plus exactly one label, no chain reaction
    assert len(r.streams[STREAM]) == 2


def test_run_finishes_messages_left_unacknowledged_by_a_crash():
    r = FakeRedis()
    r.xadd(STREAM, fields(command("id")))
    r.xgroup_create(STREAM, GROUP)
    r.xreadgroup(
        GROUP, "rules-1", {STREAM: ">"}, count=10
    )  # handed out, never acknowledged
    run(r, stop=lambda: r.drained(GROUP, [STREAM]), block_ms=1)
    assert len(r.streams[STREAM]) == 2


# ----------------------------------------------------- against a real Redis
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")


@pytest.fixture
def real_redis():
    try:
        r = redis.Redis.from_url(REDIS_URL, decode_responses=True)
        r.ping()
    except redis.RedisError as exc:
        pytest.skip(f"Redis is not available: {exc}")
    return r


def test_real_redis_end_to_end(real_redis):
    r = real_redis
    stream = f"events-test-{uuid.uuid4().hex[:8]}"
    sources = [command("cat ~/.aws/credentials"), command("ls"), command("echo hi")]
    try:
        for e in sources:
            r.xadd(stream, fields(e))
        done = threading.Event()
        t = threading.Thread(
            target=lambda: run(r, stream=stream, stop=done.is_set, block_ms=50)
        )
        t.start()
        deadline = time.time() + 5
        while time.time() < deadline and r.xlen(stream) < 6:
            time.sleep(0.05)
        done.set()
        t.join(timeout=5)

        assert r.xlen(stream) == 6  # 3 sources + 3 labels
        labels = [
            Event.model_validate_json(f["data"])
            for _id, f in r.xrange(stream)
            if '"event_labelled"' in f["data"]
        ]
        by_source = {lb.payload["source_event_id"]: lb for lb in labels}
        assert set(by_source) == {e.event_id for e in sources}
        assert by_source[sources[0].event_id].payload["technique_id"] == "T1552.001"
        assert r.xpending(stream, GROUP)["pending"] == 0
    finally:
        r.delete(stream)
