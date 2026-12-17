"""Ingest: valid messages are saved, bad ones are kept aside, nothing is lost."""

import json
import os
import threading
import time
import uuid

import pytest
import redis

from common.events import Door, Event, EventType
from observability import db
from observability.fakes import FakeRedis
from observability.ingest import GROUP, STREAMS, handle_message, run

NOW = "2026-12-15T10:00:00+00:00"


def command_event(text="ls /var/backups", identity="id-1") -> Event:
    return Event(
        door=Door.SSH,
        type=EventType.SSH_COMMAND,
        identity_id=identity,
        session_id="s-1",
        payload={"command": text},
    )


def fields(event: Event) -> dict:
    return {"data": event.model_dump_json()}


def profile_json(**changes) -> str:
    profile = {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws", ".ssh"],
        "skill_level": "medium",
        "domain": "both",
        "environment": "ubuntu",
        "confidence": 0.62,
        "events_seen": 4,
        **changes,
    }
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": "s-1",
            "identity_id": "id-1",
            "ts": NOW,
            "profile": profile,
        }
    )


def action_json(**changes) -> str:
    proposal = {
        "schema_version": "0.2",
        "action": "add_file",
        "rationale": "x",
        **changes,
    }
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": "s-1",
            "identity_id": "id-1",
            "ts": NOW,
            "proposal": proposal,
        }
    )


def count(conn, table: str) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


@pytest.fixture
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


# ------------------------------------------------------------------ events
def test_a_valid_event_is_stored_with_its_ledger_rows(conn):
    assert handle_message(conn, fields(command_event())) == "stored"
    conn.commit()
    assert count(conn, "events") == 1
    assert count(conn, "seen_ledger") == 1


def test_the_same_event_twice_is_stored_once(conn):
    e = command_event()
    assert handle_message(conn, fields(e)) == "stored"
    assert handle_message(conn, fields(e)) == "duplicate"
    conn.commit()
    assert count(conn, "events") == 1
    assert count(conn, "seen_ledger") == 1  # the ledger is not doubled either


@pytest.mark.parametrize(
    "bad",
    [
        {"data": "not json"},
        {"data": '{"door": "ssh"}'},  # a required field is missing
        {"data": '{"door":"nope","type":"ssh_command"}'},  # not an allowed door
        {"other": "x"},  # no 'data' field
        None,
    ],
)
def test_a_bad_event_goes_to_dead_letters(conn, bad):
    assert handle_message(conn, bad) == "dead"
    conn.commit()
    assert count(conn, "events") == 0
    [row] = db.query(conn, "SELECT stream FROM dead_letters")
    assert row["stream"] == "events"


# ---------------------------------------------------------------- profiles
def test_a_valid_profile_is_stored_with_its_columns(conn):
    assert handle_message(conn, {"data": profile_json()}, "profiles") == "stored"
    conn.commit()
    [p] = db.query(conn, "SELECT * FROM profiles")
    assert (p["session_id"], p["identity_id"], p["goal"]) == (
        "s-1",
        "id-1",
        "credential_hunting",
    )
    assert (p["confidence"], p["events_seen"], p["actor_type"]) == (0.62, 4, "human")
    assert json.loads(p["target_keywords"]) == ["aws", ".ssh"]
    assert p["ts"] == NOW


def test_the_same_profile_twice_is_stored_once(conn):
    assert handle_message(conn, {"data": profile_json()}, "profiles") == "stored"
    assert handle_message(conn, {"data": profile_json()}, "profiles") == "duplicate"
    conn.commit()
    assert count(conn, "profiles") == 1


def test_a_newer_profile_is_a_new_row(conn):
    handle_message(conn, {"data": profile_json()}, "profiles")
    handle_message(
        conn, {"data": profile_json(confidence=0.8, events_seen=9)}, "profiles"
    )
    conn.commit()
    assert count(conn, "profiles") == 2


def test_extra_fields_from_the_brain_are_allowed(conn):
    raw = json.loads(profile_json())
    raw["profile"]["something_new"] = 1
    raw["another_new_field"] = "x"
    assert handle_message(conn, {"data": json.dumps(raw)}, "profiles") == "stored"


@pytest.mark.parametrize(
    "bad",
    [
        profile_json(confidence=5),  # not between 0 and 1
        profile_json(events_seen=-1),
        profile_json(goal=None),
        json.dumps({"session_id": "s-1"}),
        json.dumps(
            {**json.loads(profile_json()), "ts": "2026-12-15T10:00:00"}
        ),  # no timezone
        json.dumps({**json.loads(profile_json()), "identity_id": ""}),
        "not json",
    ],
)
def test_a_bad_profile_goes_to_dead_letters_with_its_stream(conn, bad):
    assert handle_message(conn, {"data": bad}, "profiles") == "dead"
    conn.commit()
    assert count(conn, "profiles") == 0
    [row] = db.query(conn, "SELECT stream FROM dead_letters")
    assert row["stream"] == "profiles"


# ----------------------------------------------------------------- actions
def test_a_valid_action_is_stored(conn):
    assert handle_message(conn, {"data": action_json()}, "actions") == "stored"
    conn.commit()
    [a] = db.query(conn, "SELECT * FROM actions")
    assert (a["action"], a["severity"], a["rationale"]) == ("add_file", None, "x")


def test_an_action_with_an_unknown_severity_is_dead(conn):
    bad = action_json(action="flag_for_soc", severity="critical")
    assert handle_message(conn, {"data": bad}, "actions") == "dead"


# --------------------------------------------------------------- run() loop
def test_run_saves_and_acknowledges_every_stream():
    r = FakeRedis()
    conn = db.connect(":memory:")
    r.xadd("events", fields(command_event("ls /a")))
    r.xadd("events", {"data": "garbage"})
    r.xadd("events", fields(command_event("cat /b")))
    r.xadd("profiles", {"data": profile_json()})
    r.xadd("actions", {"data": action_json()})
    run(r, conn, stop=lambda: r.drained(GROUP, list(STREAMS)), block_ms=1)
    assert count(conn, "events") == 2
    assert count(conn, "profiles") == 1
    assert count(conn, "actions") == 1
    assert count(conn, "dead_letters") == 1
    assert len(r.acked) == 5  # the bad one is acknowledged too, so it is not retried


def test_run_finishes_messages_left_unacknowledged_by_a_crash():
    r = FakeRedis()
    conn = db.connect(":memory:")
    r.xadd("events", fields(command_event("cat /left/behind")))
    r.xgroup_create("events", GROUP)
    r.xreadgroup(
        GROUP, "ingest-1", {"events": ">"}, count=10
    )  # handed out, never acked
    run(
        r,
        conn,
        stop=lambda: r.drained(GROUP, ["events"]),
        block_ms=1,
        streams=["events"],
    )
    assert count(conn, "events") == 1
    assert r.acked == [("events", "1-0")]


def test_a_message_delivered_twice_is_saved_once():
    r = FakeRedis()
    conn = db.connect(":memory:")
    e = command_event()
    r.xadd("events", fields(e))
    r.xadd("events", fields(e))  # the same event_id again
    r.xadd("profiles", {"data": profile_json()})
    r.xadd("profiles", {"data": profile_json()})
    run(r, conn, stop=lambda: r.drained(GROUP, list(STREAMS)), block_ms=1)
    assert count(conn, "events") == 1
    assert count(conn, "profiles") == 1


# ------------------------------------------------- against a real Redis
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")


@pytest.fixture
def real_redis():
    try:
        r = redis.Redis.from_url(REDIS_URL, decode_responses=True)
        r.ping()
    except redis.RedisError as exc:
        pytest.skip(f"Redis is not available: {exc}")
    return r


def test_real_redis_end_to_end(real_redis, tmp_path):
    r = real_redis
    tag = uuid.uuid4().hex[:8]
    names = [f"{s}-test-{tag}" for s in STREAMS]
    path = str(tmp_path / "sessions.db")
    try:
        for e in [command_event(f"ls /dir{i}") for i in range(3)]:
            r.xadd(names[0], fields(e))
        r.xadd(names[1], {"data": profile_json()})
        r.xadd(names[2], {"data": action_json()})
        # Hand one message out without acknowledging it: a crash in the middle.
        r.xgroup_create(names[0], GROUP, id="0", mkstream=True)
        r.xreadgroup(GROUP, "ingest-1", {names[0]: ">"}, count=1)

        done = threading.Event()

        def worker():
            c = db.connect(
                path
            )  # opened in this thread: SQLite connections are per-thread
            run(r, c, streams=names, stop=done.is_set, block_ms=50)
            c.close()

        t = threading.Thread(target=worker)
        t.start()
        reader = db.connect(path)
        deadline = time.time() + 5
        while time.time() < deadline and (
            count(reader, "events") < 3 or count(reader, "actions") < 1
        ):
            time.sleep(0.05)
        done.set()
        t.join(timeout=5)

        assert count(reader, "events") == 3
        assert count(reader, "profiles") == 1
        assert count(reader, "actions") == 1
        for name in names:
            assert r.xpending(name, GROUP)["pending"] == 0
        reader.close()
    finally:
        r.delete(*names)
