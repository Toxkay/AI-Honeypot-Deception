"""The labeller: reads events, labels them with the rules, publishes the labels.

Run it with:  uv run python -m observability.labeller

For every event the rules care about (see rules.py), it publishes one
`event_labelled` event on the same `events` stream. The Brain reads those to build
the attacker profile, ingest stores them, and the dashboard shows them.

- It has its own consumer group, `rules`, so it never steals messages from ingest.
- It ignores its own `event_labelled` events (they are not labelled again).
- The label's event_id is derived from the source event's id. If the labeller
  crashes after publishing but before acknowledging, the re-sent label has the
  same event_id, so ingest stores it only once.
"""

import logging
import os
import time
import uuid
from collections.abc import Callable

import redis
from pydantic import ValidationError

from common.events import Door, Event, EventType

from .rules import Label, label_event
from .streams import Stopper, consume

log = logging.getLogger("observability.labeller")

STREAM = "events"
GROUP = "rules"


def label_to_event(label: Label, source: Event) -> Event:
    m = label.match
    return Event(
        event_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"label:{source.event_id}")),
        door=Door.INTERNAL,
        type=EventType.EVENT_LABELLED,
        session_id=source.session_id,
        identity_id=source.identity_id,
        payload={
            "source_event_id": label.source_event_id,
            "source_type": label.source_type,
            "text": label.text,
            "labelled": m.labelled,
            "technique_id": m.technique_id,
            "goal_hint": m.goal,
            "rule_confidence": m.confidence,
            "rules": list(m.rule_ids),
        },
    )


def label_message(fields: dict | None) -> Event | None:
    """Turn one stream message into a label event, or None if there is nothing to label."""
    raw = (fields or {}).get("data")
    if not isinstance(raw, str):
        return None
    try:
        source = Event.model_validate_json(raw)
    except ValidationError:
        return None  # ingest keeps invalid messages as dead letters; nothing to label
    label = label_event(source)
    return None if label is None else label_to_event(label, source)


def make_handler(r, out_stream: str = STREAM) -> Callable[[str, list], None]:
    def handle(_stream: str, messages: list) -> None:
        published = 0
        for _msg_id, fields in messages:
            event = label_message(fields)
            if event is not None:
                r.xadd(out_stream, {"data": event.model_dump_json()})
                published += 1
        if published:
            log.info("published %d labels", published)

    return handle


def run(
    r,
    consumer: str = "rules-1",
    stream: str = STREAM,
    group: str = GROUP,
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    consume(
        r, [stream], group, consumer, make_handler(r, stream), stop, block_ms, batch
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    stop = Stopper()
    log.info("labeller started: redis=%s", redis_url)
    while not stop():
        try:
            r = redis.Redis.from_url(redis_url, decode_responses=True)
            run(r, stop=stop)
        except redis.RedisError as exc:  # Redis not up yet, or it restarted
            log.warning("redis problem: %s. Retrying in 2 seconds.", exc)
            time.sleep(2)
    log.info("labeller stopped")


if __name__ == "__main__":
    main()
