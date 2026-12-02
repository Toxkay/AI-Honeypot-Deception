"""Lifecycle events in D's envelope.

Phase 0: events are written to stdout as JSON lines. Later they go to Redis Streams.
session_id and door are null (contract question Q5, proposal).
"""

import json
import logging
import uuid
from datetime import UTC, datetime

log = logging.getLogger("backend.events")


def emit(event_type: str, identity_id: str | None, payload: dict) -> dict:
    event = {
        "event_id": uuid.uuid4().hex,
        "ts": datetime.now(UTC).isoformat(),
        "session_id": None,
        "identity_id": identity_id,
        "door": None,
        "type": event_type,
        "payload": payload,
        "schema_version": 1,
    }
    log.info(json.dumps(event))
    return event
