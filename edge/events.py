"""Event publishing helpers for Edge proxies and Registry.

Publishes validated common.events.Event envelopes to Redis Stream `events`
under the single field `data`, matching common/EVENTS.md.
"""

import logging
import os
from typing import Protocol

import redis
import redis.asyncio as aioredis

from common.events import Event

logger = logging.getLogger(__name__)

EVENTS_STREAM = "events"


class EventPublisher(Protocol):
    """Synchronous event sink interface."""

    def publish(self, event: Event) -> None:
        """Emit one event."""


class AsyncEventPublisher(Protocol):
    """Asynchronous event sink interface for AsyncSSH and aiohttp proxies."""

    async def publish(self, event: Event) -> None:
        """Emit one event asynchronously."""


class InMemoryEventPublisher:
    """In-memory sink for synchronous tests."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def publish(self, event: Event) -> None:
        self.events.append(event)


class AsyncInMemoryEventPublisher:
    """In-memory sink for async proxy tests."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    async def publish(self, event: Event) -> None:
        self.events.append(event)


class RedisEventPublisher:
    """Synchronous Redis Streams publisher for FastAPI/sync services."""

    def __init__(
        self,
        redis_url: str = "redis://127.0.0.1:6379/0",
        stream: str = EVENTS_STREAM,
    ) -> None:
        self._client = redis.from_url(redis_url, decode_responses=True)
        self._stream = stream

    def publish(self, event: Event) -> None:
        self._client.xadd(self._stream, {"data": event.model_dump_json()})

    def close(self) -> None:
        self._client.close()


class AsyncRedisEventPublisher:
    """Async Redis Streams publisher for AsyncSSH and aiohttp proxies."""

    def __init__(
        self,
        redis_url: str = "redis://127.0.0.1:6379/0",
        stream: str = EVENTS_STREAM,
    ) -> None:
        self._client = aioredis.from_url(redis_url, decode_responses=True)
        self._stream = stream

    async def publish(self, event: Event) -> None:
        await self._client.xadd(self._stream, {"data": event.model_dump_json()})

    async def close(self) -> None:
        await self._client.aclose()


def build_sync_publisher_from_env() -> EventPublisher | None:
    """Return a RedisEventPublisher if REDIS_URL is set, otherwise None."""
    redis_url = os.getenv("REDIS_URL")
    if not redis_url:
        return None
    logger.info("Using Redis event stream publisher at %s", redis_url)
    return RedisEventPublisher(redis_url=redis_url)


def build_async_publisher_from_env() -> AsyncEventPublisher | None:
    """Return an AsyncRedisEventPublisher if REDIS_URL is set, otherwise None."""
    redis_url = os.getenv("REDIS_URL")
    if not redis_url:
        return None
    logger.info("Using async Redis event stream publisher at %s", redis_url)
    return AsyncRedisEventPublisher(redis_url=redis_url)


async def safe_publish(publisher: AsyncEventPublisher | None, event: Event) -> None:
    """Publish an event asynchronously without crashing proxies on Redis errors."""
    if publisher is None:
        return
    try:
        await publisher.publish(event)
    except (OSError, redis.RedisError) as exc:
        logger.warning("Failed to publish %s event: %s", event.type.value, exc)
