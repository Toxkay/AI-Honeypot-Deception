"""Brain service entrypoint: Redis Streams consumer + FastAPI HTTP server.

Run with:  uv run python -m brain.service

- Consumes `events` on its own Redis consumer group (`brain`) with pending
  recovery on startup and XACK only after publishing outputs.
- Publishes `ProfileMessage` JSON to `profiles` and `ActionMessage` JSON to
  `actions` (both under field `"data"`).
- Serves `GET /health` (for Edge `brain_guard`) and `POST /generate-artifact`
  (for Decoy injector) via Uvicorn on `BRAIN_HOST:BRAIN_PORT`.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager

import redis
import uvicorn
from pydantic import ValidationError

from brain.api import create_app
from brain.state import BrainEngine, BrainOutputs
from common.events import Event

log = logging.getLogger("brain.service")

STREAM_EVENTS = "events"
STREAM_PROFILES = "profiles"
STREAM_ACTIONS = "actions"
GROUP = "brain"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8100


def ensure_group(r, stream: str = STREAM_EVENTS, group: str = GROUP) -> None:
    try:
        r.xgroup_create(stream, group, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def handle_message(
    r,
    engine: BrainEngine,
    fields: dict | None,
    *,
    profiles_stream: str = STREAM_PROFILES,
    actions_stream: str = STREAM_ACTIONS,
) -> BrainOutputs:
    """Process one stream message and publish any resulting profile/action."""
    raw = (fields or {}).get("data")
    if not isinstance(raw, str):
        return BrainOutputs()
    try:
        event = Event.model_validate_json(raw)
    except ValidationError:
        return BrainOutputs()

    outputs = engine.process_event(event)
    if outputs.profile_message is not None:
        r.xadd(profiles_stream, {"data": outputs.profile_message.model_dump_json()})
    if outputs.action_message is not None:
        r.xadd(actions_stream, {"data": outputs.action_message.model_dump_json()})
    return outputs


def _deliver(
    r,
    engine: BrainEngine,
    stream: str,
    group: str,
    messages: list,
    *,
    profiles_stream: str,
    actions_stream: str,
) -> None:
    for _msg_id, fields in messages:
        handle_message(
            r,
            engine,
            fields,
            profiles_stream=profiles_stream,
            actions_stream=actions_stream,
        )
    r.xack(stream, group, *[msg_id for msg_id, _ in messages])


def run_consumer(
    r,
    engine: BrainEngine | None = None,
    *,
    consumer: str = "brain-1",
    events_stream: str = STREAM_EVENTS,
    profiles_stream: str = STREAM_PROFILES,
    actions_stream: str = STREAM_ACTIONS,
    group: str = GROUP,
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    """Drain pending messages, then consume new `events` until `stop()` is True."""
    active_engine = engine if engine is not None else BrainEngine()
    ensure_group(r, events_stream, group)

    # 1. Recover messages delivered before a crash but never acknowledged.
    while not stop():
        resp = r.xreadgroup(group, consumer, {events_stream: "0"}, count=batch)
        messages = resp[0][1] if resp else []
        if not messages:
            break
        _deliver(
            r,
            active_engine,
            events_stream,
            group,
            messages,
            profiles_stream=profiles_stream,
            actions_stream=actions_stream,
        )

    # 2. Wait for new messages.
    while not stop():
        resp = r.xreadgroup(
            group,
            consumer,
            {events_stream: ">"},
            count=batch,
            block=block_ms,
        )
        for stream, messages in resp or []:
            _deliver(
                r,
                active_engine,
                stream,
                group,
                messages,
                profiles_stream=profiles_stream,
                actions_stream=actions_stream,
            )


def _consumer_worker(redis_url: str, stop_event: threading.Event) -> None:
    engine = BrainEngine()
    log.info("brain consumer started: redis=%s", redis_url)
    while not stop_event.is_set():
        try:
            r = redis.Redis.from_url(redis_url, decode_responses=True)
            run_consumer(r, engine, stop=stop_event.is_set)
        except redis.RedisError as exc:
            log.warning("redis problem: %s. Retrying in 2 seconds.", exc)
            stop_event.wait(2.0)
    log.info("brain consumer stopped")


def create_service_app(redis_url: str | None = None):
    """Build the FastAPI app with the background Redis consumer lifespan attached."""
    # shortcut: single-process daemon thread consumer + uvicorn; split into two
    # processes if artifact generation ever starves event polling.
    url = redis_url or os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    stop_event = threading.Event()

    @asynccontextmanager
    async def lifespan(_app):
        worker = threading.Thread(
            target=_consumer_worker,
            args=(url, stop_event),
            name="brain-consumer",
            daemon=True,
        )
        worker.start()
        try:
            yield
        finally:
            stop_event.set()
            worker.join(timeout=5.0)

    return create_app(lifespan=lifespan)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    host = os.getenv("BRAIN_HOST", DEFAULT_HOST)
    port = int(os.getenv("BRAIN_PORT", str(DEFAULT_PORT)))
    uvicorn.run(create_service_app(), host=host, port=port)


if __name__ == "__main__":
    main()
