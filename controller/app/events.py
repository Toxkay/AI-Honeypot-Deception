"""Lifecycle events in D's envelope (common/EVENTS.md, schema_version 1.0).

Only the event types that D's contract allows are published. Today those are
`container_allocated`, `container_destroyed`, `container_error` and
`container_resources`. Everything else the backend reports (injected,
diff_saved) is written to the log only, until D adds those types through a
reviewed PR.

Published events are validated with `common.events.Event`, so a bad envelope
fails here instead of in D's ingest. They go to the Redis stream `events` (one
field, `data`, holding the event as JSON) when REDIS_URL is set. Without
REDIS_URL they are logged only, so development needs no Redis.

Publishing never breaks a request: if Redis is down, the problem is logged and
the container operation still succeeds.
"""

import json
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path

try:
    from common.events import Door, Event, EventType
except ModuleNotFoundError:  # started from controller/ instead of the repo root
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from common.events import Door, Event, EventType

log = logging.getLogger("backend.events")

STREAM = "events"

# Internal name -> D's type. Names not listed here are log-only.
PUBLISHED = {
    "container.allocated": EventType.CONTAINER_ALLOCATED,
    "container.destroyed": EventType.CONTAINER_DESTROYED,
    "container.error": EventType.CONTAINER_ERROR,
    "container.resources": EventType.CONTAINER_RESOURCES,
}

ERROR_OPERATIONS = frozenset(
    {"destroy", "save_diff", "refill", "inject", "credentials", "sync_status"}
)
MAX_ERROR_MESSAGE = 200

_sink: Callable[[str], None] | None = None
_redis = None


def set_sink(sink: Callable[[str], None] | None) -> None:
    """Replace the publisher (tests). `None` restores the default."""
    global _sink
    _sink = sink


def _publish_redis(data: str) -> None:
    global _redis
    url = os.getenv("REDIS_URL")
    if not url:
        return
    if _redis is None:
        import redis  # imported late: only needed when REDIS_URL is set

        _redis = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
    _redis.xadd(STREAM, {"data": data})


def emit(event_type: str, identity_id: str | None, payload: dict) -> dict:
    """Log an event and, if D's contract allows its type, publish it."""
    d_type = PUBLISHED.get(event_type)
    if d_type is None:
        record = {"local_event": event_type, "identity_id": identity_id, **payload}
        log.info(json.dumps(record, default=str))
        return record

    event = Event(
        door=Door.INTERNAL,
        type=d_type,
        session_id=None,
        identity_id=identity_id,
        payload=payload,
    )
    data = event.model_dump_json()
    log.info(data)
    try:
        (_sink or _publish_redis)(data)
    except Exception as exc:  # noqa: BLE001 - events must never break a request
        log.warning("could not publish %s: %s", d_type.value, exc)
    return json.loads(data)


def _sanitize_message(message: str) -> str:
    cleaned = " ".join(str(message).split())
    if len(cleaned) > MAX_ERROR_MESSAGE:
        return cleaned[: MAX_ERROR_MESSAGE - 3] + "..."
    return cleaned


def emit_error(
    operation: str,
    message: str,
    container_id: str | None = None,
    identity_id: str | None = None,
) -> dict:
    """Emit a sanitized `container_error` event with a fixed operation name."""
    if operation not in ERROR_OPERATIONS:
        raise ValueError(f"unknown error operation: {operation!r}")
    return emit(
        "container.error",
        identity_id,
        {
            "container_id": container_id,
            "operation": operation,
            "message": _sanitize_message(message),
        },
    )
