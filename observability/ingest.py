"""Ingest: reads events from the Redis stream and saves them in sessions.db.

Run it with:  uv run python -m observability.ingest

How it behaves:
- It joins a Redis "consumer group", so Redis remembers what it has already read.
- A message is acknowledged (XACK) only after it is saved. If ingest crashes first,
  Redis hands the message out again, and the duplicate check in the database
  makes that harmless.
- A message that is not a valid event goes to the dead_letters table.
"""

import logging
import os
import signal
import sqlite3
import time
from collections.abc import Callable

import redis
from pydantic import ValidationError

from common.events import Event

from . import db
from .seen import extract_seen

log = logging.getLogger("observability.ingest")

STREAM = "events"
GROUP = "ingest"


def handle_message(conn: sqlite3.Connection, fields: dict | None) -> str:
    """Save one stream message. Returns "stored", "duplicate" or "dead". No commit."""
    raw = (fields or {}).get("data")
    if not isinstance(raw, str):
        db.store_dead_letter(conn, repr(fields), "message has no 'data' field")
        return "dead"
    try:
        event = Event.model_validate_json(raw)
    except ValidationError as exc:
        db.store_dead_letter(conn, raw, str(exc))
        return "dead"
    return db.store_event(conn, event, extract_seen(event))


def process_batch(
    r, conn: sqlite3.Connection, stream: str, group: str, messages: list
) -> dict[str, int]:
    """Save a batch in one transaction, then acknowledge it."""
    counts = {"stored": 0, "duplicate": 0, "dead": 0}
    for _msg_id, fields in messages:
        counts[handle_message(conn, fields)] += 1
    conn.commit()  # saved first ...
    if messages:
        r.xack(
            stream, group, *[msg_id for msg_id, _ in messages]
        )  # ... then acknowledged
    return counts


def run(
    r,
    conn: sqlite3.Connection,
    consumer: str = "ingest-1",
    stream: str = STREAM,
    group: str = GROUP,
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    try:
        r.xgroup_create(stream, group, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):  # the group already exists: fine
            raise

    # First finish anything we read before but never acknowledged (a crash).
    start_id = "0"
    while not stop():
        resp = r.xreadgroup(group, consumer, {stream: start_id}, count=batch)
        messages = resp[0][1] if resp else []
        if not messages:
            break
        process_batch(r, conn, stream, group, messages)

    # Then wait for new messages.
    while not stop():
        resp = r.xreadgroup(group, consumer, {stream: ">"}, count=batch, block=block_ms)
        if not resp:
            continue
        counts = process_batch(r, conn, stream, group, resp[0][1])
        log.info("batch: %s", counts)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    db_path = os.getenv("SESSIONS_DB", "sessions.db")

    stopping = False

    def _stop(*_args) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    conn = db.connect(db_path)
    log.info("ingest started: redis=%s db=%s", redis_url, db_path)
    while not stopping:
        try:
            r = redis.Redis.from_url(redis_url, decode_responses=True)
            run(r, conn, stop=lambda: stopping)
        except redis.RedisError as exc:  # Redis not up yet, or it restarted
            log.warning("redis problem: %s. Retrying in 2 seconds.", exc)
            time.sleep(2)
    log.info("ingest stopped")


if __name__ == "__main__":
    main()
