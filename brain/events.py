"""Emit `llm_call` events onto the Redis `events` stream (common/EVENTS.md v1.0).

All LLM observability emission lives in this single module so payload keys can
be updated in one place. Events are validated with `common.events.Event` and
never include prompt text, model output, raw error messages, or attacker text.
"""

import contextlib
import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any

from common.events import Door, Event, EventType

log = logging.getLogger("brain.events")

STREAM = "events"

VALID_SOURCES = frozenset({"stub", "ollama", "api", "cache"})

ERROR_KINDS = frozenset(
    {
        "timeout",
        "schema_invalid",
        "provider_error",
        "circuit_open",
        "unknown_task",
    }
)

_REDIS_LOCK = threading.Lock()
_sink: Callable[[str], None] | None = None
_redis = None
_redis_url: str | None = None
_default_redis_url: str | None = None
REDIS_BACKOFF_S = 30.0
_redis_backoff_until: float = 0.0


def set_sink(sink: Callable[[str], None] | None) -> None:
    """Replace the event publisher (used in tests). Pass None to restore Redis."""
    global _sink
    _sink = sink


def set_default_redis_url(url: str | None) -> None:
    """Set a fallback Redis URL used when REDIS_URL env var is unset."""
    global _default_redis_url
    with _REDIS_LOCK:
        _default_redis_url = (url or "").strip() or None


def reset_redis() -> None:
    """Clear the cached Redis client and backoff state (used in tests)."""
    global _redis, _redis_url, _default_redis_url, _redis_backoff_until
    with _REDIS_LOCK:
        old = _redis
        _redis = None
        _redis_url = None
        _default_redis_url = None
        _redis_backoff_until = 0.0
    if old is not None:
        with contextlib.suppress(Exception):
            old.close()


def classify_error_kind(error: str | None) -> str | None:
    """Map an internal error string to an agreed error_kind enum value.

    Never returns raw error text, prompt text, or attacker text.
    """
    if not error:
        return None
    lower = error.strip().lower()
    if lower.startswith("timeout"):
        return "timeout"
    if (
        lower.startswith("schema_invalid")
        or "invalid json" in lower
        or "validation error" in lower
    ):
        return "schema_invalid"
    if lower.startswith("circuit_open"):
        return "circuit_open"
    if lower.startswith(("unknown task", "unknown_task")):
        return "unknown_task"
    return "provider_error"


def build_llm_call_event(
    task: str,
    result: dict[str, Any],
    *,
    session_id: str | None = None,
    identity_id: str | None = None,
) -> Event:
    """Build a validated `common.events.Event` for one LLM access-layer call."""
    # Strict allowlist of payload keys per common/EVENTS.md and brain/docs/BRAIN.md.
    raw_source = str(result.get("source") or "")
    source = raw_source if raw_source in VALID_SOURCES else "stub"
    payload: dict[str, Any] = {
        "task": task,
        "status": result["status"],
        "source": source,
        "model_id": result["model_id"],
        "prompt_version": result["prompt_version"],
        "latency_ms": result["latency_ms"],
    }
    error_kind = classify_error_kind(result.get("error"))
    if error_kind is not None:
        payload["error_kind"] = error_kind

    return Event(
        door=Door.INTERNAL,
        type=EventType.LLM_CALL,
        session_id=session_id,
        identity_id=identity_id,
        payload=payload,
    )


def _publish_redis(data: str) -> None:
    global _redis, _redis_url, _redis_backoff_until
    with _REDIS_LOCK:
        url = os.getenv("REDIS_URL", "").strip() or (_default_redis_url or "")
        if not url:
            return
        if time.monotonic() < _redis_backoff_until:
            return
        try:
            if _redis is None or _redis_url != url:
                import redis  # lazy import: only needed when REDIS_URL is set

                if _redis is not None:
                    with contextlib.suppress(Exception):
                        _redis.close()
                _redis = redis.Redis.from_url(
                    url,
                    decode_responses=True,
                    socket_timeout=2,
                    socket_connect_timeout=2,
                )
                _redis_url = url
            _redis.xadd(STREAM, {"data": data})
            _redis_backoff_until = 0.0
        except Exception:
            _redis_backoff_until = time.monotonic() + REDIS_BACKOFF_S
            raise


def emit_llm_call(
    task: str,
    result: dict[str, Any],
    *,
    session_id: str | None = None,
    identity_id: str | None = None,
) -> Event | None:
    """Validate and emit one `llm_call` event to the `events` stream. Never raises."""
    try:
        event = build_llm_call_event(
            task,
            result,
            session_id=session_id,
            identity_id=identity_id,
        )
        serialized = event.model_dump_json()
        (_sink or _publish_redis)(serialized)
        return event
    except Exception as exc:  # noqa: BLE001 - observability must never break LLM calls
        log.warning("could not publish llm_call event: %s", exc)
        return None
