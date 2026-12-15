"""Ingest: valid events are saved, bad messages are kept aside, nothing is lost."""

import os
import threading
import time
import uuid

import pytest
import redis

from common.events import Door, Event, EventType
from observability import db
from observability.ingest import GROUP, handle_message, run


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


def count(conn, table: str) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


@pytest.fixture
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


# ---------------------------------------------------------- handle_message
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
def test_a_bad_message_goes_to_dead_letters(conn, bad):
    assert handle_message(conn, bad) == "dead"
    conn.commit()
    assert count(conn, "events") == 0
    assert count(conn, "dead_letters") == 1


# ------------------------------------------------------------- run() loop
class FakeRedis:
    """Just enough of Redis Streams to test the loop without a server."""

    def __init__(self):
        self.messages: list[tuple[str, dict]] = []
        self.cursor = 0  # how many messages were handed out already
        self.pending: dict[str, dict] = {}  # handed out, not yet acknowledged
        self.acked: list[str] = []

    def add(self, f: dict) -> None:
        self.messages.append((f"{len(self.messages) + 1}-0", f))

    def xgroup_create(self, stream, group, id="0", mkstream=False):
        return True

    def xreadgroup(self, group, consumer, streams, count=None, block=None):
        ((stream, start),) = streams.items()
        if start == ">":
            new = self.messages[self.cursor : self.cursor + count]
            self.cursor += len(new)
            self.pending.update(dict(new))
            return [[stream, new]] if new else []
        return [[stream, list(self.pending.items())[:count]]]

    def xack(self, stream, group, *ids):
        for i in ids:
            self.pending.pop(i, None)
            self.acked.append(i)

    def drained(self) -> bool:
        return self.cursor >= len(self.messages) and not self.pending


def test_run_saves_and_acknowledges_everything(conn):
    r = FakeRedis()
    r.add(fields(command_event("ls /a")))
    r.add({"data": "garbage"})
    r.add(fields(command_event("cat /b")))
    run(r, conn, stop=r.drained, block_ms=1)
    assert count(conn, "events") == 2
    assert count(conn, "dead_letters") == 1
    assert len(r.acked) == 3  # the bad one is acknowledged too, so it is not retried


def test_run_finishes_messages_left_unacknowledged_by_a_crash(conn):
    r = FakeRedis()
    r.add(fields(command_event("cat /left/behind")))
    r.cursor = 1  # it was handed out before the crash ...
    r.pending = dict(r.messages)  # ... and never acknowledged
    run(r, conn, stop=r.drained, block_ms=1)
    assert count(conn, "events") == 1
    assert r.acked == ["1-0"]


def test_a_message_delivered_twice_is_saved_once(conn):
    r = FakeRedis()
    e = command_event()
    r.add(fields(e))
    r.add(fields(e))  # the same event_id again
    run(r, conn, stop=r.drained, block_ms=1)
    assert count(conn, "events") == 1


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
    stream = f"events-test-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "sessions.db")
    events = [command_event(f"ls /dir{i}") for i in range(3)]
    try:
        r.xgroup_create(stream, GROUP, id="0", mkstream=True)
        for e in events:
            r.xadd(stream, fields(e))
        # Hand one message out without acknowledging it: a crash in the middle.
        r.xreadgroup(GROUP, "ingest-1", {stream: ">"}, count=1)

        done = threading.Event()

        def worker():
            c = db.connect(path)  # opened in this thread: SQLite is per-thread
            run(r, c, stream=stream, stop=done.is_set, block_ms=50)
            c.close()

        t = threading.Thread(target=worker)
        t.start()
        reader = db.connect(path)
        deadline = time.time() + 5
        while time.time() < deadline and count(reader, "events") < 3:
            time.sleep(0.05)
        done.set()
        t.join(timeout=5)

        assert count(reader, "events") == 3
        assert r.xpending(stream, GROUP)["pending"] == 0  # everything acknowledged
        reader.close()
    finally:
        r.delete(stream)
