"""Ingest: reads events, profiles and actions from Redis and saves them in sessions.db.

Run it with:  uv run python -m observability.ingest

How it behaves:
- It joins a Redis "consumer group", so Redis remembers what it has already read.
- A message is acknowledged (XACK) only after it is saved. If ingest crashes first,
  Redis hands the message out again, and the duplicate checks in the database
  make that harmless.
- A message that is not valid goes to the dead_letters table, with the stream it
  came from and the error.
- It is the only program that writes sessions.db. The labeller and the callback
  service publish events to Redis, and ingest saves them here. The dashboard only
  reads the file.

Three streams:
  events    every event, including the labels and the honeytoken events
  profiles  the Brain's attacker profiles (Fares's wrapper, see brain/BRAIN.md)
  actions   the Brain's proposed actions; a flag_for_soc becomes an alert
"""

import logging
import os
import sqlite3
import time
from collections import Counter
from collections.abc import Callable

import redis
from pydantic import ValidationError

from common.events import Event

from . import alerts, db
from .messages import ActionMessage, ProfileMessage
from .seen import extract_seen
from .streams import Stopper, consume

log = logging.getLogger("observability.ingest")

STREAM_EVENTS = "events"
STREAM_PROFILES = "profiles"
STREAM_ACTIONS = "actions"
STREAMS = (STREAM_EVENTS, STREAM_PROFILES, STREAM_ACTIONS)
STREAM = STREAM_EVENTS  # the older name, kept so older imports still work
GROUP = "ingest"


def _save_event(conn: sqlite3.Connection, raw: str) -> str:
    event = Event.model_validate_json(raw)
    seen = extract_seen(event)
    result = db.store_event(conn, event, seen)
    if result == "stored":  # a duplicate must not raise the same alert again
        alerts.process_event(conn, event, seen)
    return result


def _save_profile(conn: sqlite3.Connection, raw: str) -> str:
    return db.store_profile(conn, ProfileMessage.model_validate_json(raw), raw)


def _save_action(conn: sqlite3.Connection, raw: str) -> str:
    msg = ActionMessage.model_validate_json(raw)
    result = db.store_action(conn, msg, raw)
    if result == "stored":
        alerts.process_action(conn, msg, raw)
    return result


_SAVERS = {
    STREAM_EVENTS: _save_event,
    STREAM_PROFILES: _save_profile,
    STREAM_ACTIONS: _save_action,
}


def handle_message(
    conn: sqlite3.Connection, fields: dict | None, stream: str = STREAM_EVENTS
) -> str:
    """Save one stream message. Returns "stored", "duplicate" or "dead". No commit."""
    raw = (fields or {}).get("data")
    if not isinstance(raw, str):
        db.store_dead_letter(conn, repr(fields), "message has no 'data' field", stream)
        return "dead"
    try:
        return _SAVERS[stream](conn, raw)
    except ValidationError as exc:
        db.store_dead_letter(conn, raw, str(exc), stream)
        return "dead"


def make_handler(
    conn: sqlite3.Connection, streams: tuple[str, ...] | list[str] = STREAMS
):
    """Build the handler for the given stream names.

    The names are given in the order events, profiles, actions. Normally they are
    exactly those words, but tests and staging setups may use other names.
    """
    roles = dict(zip(streams, STREAMS, strict=False))

    def handle(stream: str, messages: list) -> None:
        counts: Counter = Counter()
        for _msg_id, fields in messages:
            counts[handle_message(conn, fields, roles[stream])] += 1
        conn.commit()  # saved first; the caller acknowledges afterwards
        log.info("%s: %s", stream, dict(counts))

    return handle


def run(
    r,
    conn: sqlite3.Connection,
    consumer: str = "ingest-1",
    streams: tuple[str, ...] | list[str] = STREAMS,
    group: str = GROUP,
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    consume(
        r, streams, group, consumer, make_handler(conn, streams), stop, block_ms, batch
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    db_path = os.getenv("SESSIONS_DB", "sessions.db")
    stop = Stopper()
    conn = db.connect(db_path)
    log.info("ingest started: redis=%s db=%s", redis_url, db_path)
    while not stop():
        try:
            r = redis.Redis.from_url(redis_url, decode_responses=True)
            run(r, conn, stop=stop)
        except redis.RedisError as exc:  # Redis not up yet, or it restarted
            log.warning("redis problem: %s. Retrying in 2 seconds.", exc)
            time.sleep(2)
    conn.close()  # a clean close folds the write-ahead log into sessions.db
    log.info("ingest stopped")


if __name__ == "__main__":
    main()
