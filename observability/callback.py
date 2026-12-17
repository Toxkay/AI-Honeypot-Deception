"""The honeytoken callback service: the one door a planted token can knock on.

    uv run uvicorn observability.callback:app --host 0.0.0.0 --port 8000

A planted honeytoken can carry a URL ending in /t/<token_id>. When an attacker uses
the stolen token outside the decoy, something requests that URL. This service turns
the request into a `honeytoken_used` event on the Redis `events` stream and answers
with an empty 204. Ingest then looks the token up and raises the alert.

This service may face the internet, so it is deliberately tiny:
- it never reads sessions.db and never answers with any information;
- it only accepts token ids of the documented shape, everything else is a plain 404;
- it limits how many requests one address can make per minute;
- it has no docs page, and it answers 204 even if Redis is down (the attacker learns
  nothing, and the failure is logged);
- an unknown token raises no alert (ingest checks), so scanners cannot flood the SOC.

Behind a reverse proxy, the client address is the proxy's. Set
TRUST_FORWARDED_FOR=1 only when a proxy you control sets X-Forwarded-For, because
anyone can send that header themselves.
"""

import logging
import os
import time
from collections import deque
from collections.abc import Callable

import redis
from fastapi import FastAPI, Request, Response

from common.events import Door, Event, EventType

from .alerts import TOKEN_ID_RE

log = logging.getLogger("observability.callback")

STREAM = "events"
MAX_TRACKED_ADDRESSES = 10_000


class RateLimiter:
    """Allow at most `limit` requests per `window` seconds for each key (an address)."""

    def __init__(
        self,
        limit: int = 20,
        window: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit, self.window, self.clock = limit, window, clock
        self.hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self.clock()
        if (
            len(self.hits) > MAX_TRACKED_ADDRESSES
        ):  # never let the table grow without limit
            self.hits = {
                k: v for k, v in self.hits.items() if v and now - v[-1] < self.window
            }
        recent = self.hits.setdefault(key, deque())
        while recent and now - recent[0] >= self.window:
            recent.popleft()
        if len(recent) >= self.limit:
            return False
        recent.append(now)
        return True


def redis_publisher(redis_url: str) -> Callable[[Event], None]:
    client = redis.Redis.from_url(redis_url, decode_responses=True)

    def publish(event: Event) -> None:
        client.xadd(STREAM, {"data": event.model_dump_json()})

    return publish


def client_address(request: Request, trust_forwarded: bool) -> str:
    if trust_forwarded:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",")[0].strip()
        if first:
            return first[:45]
    return (request.client.host if request.client else "unknown")[:45]


def create_app(
    publish: Callable[[Event], None] | None = None,
    limiter: RateLimiter | None = None,
    trust_forwarded: bool | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    limiter = limiter or RateLimiter()
    if trust_forwarded is None:
        trust_forwarded = os.getenv("TRUST_FORWARDED_FOR") == "1"
    state = {"publish": publish}

    def publisher() -> Callable[[Event], None]:
        if (
            state["publish"] is None
        ):  # connect on first use, so the service can start first
            state["publish"] = redis_publisher(
                os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
            )
        return state["publish"]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.api_route("/t/{token_id}", methods=["GET", "POST", "HEAD"])
    def hit(token_id: str, request: Request) -> Response:
        if not TOKEN_ID_RE.match(token_id):
            return Response(status_code=404)
        address = client_address(request, trust_forwarded)
        if not limiter.allow(address):
            return Response(status_code=429)
        event = Event(
            door=Door.WEB,
            type=EventType.HONEYTOKEN_USED,
            payload={
                "token_id": token_id,
                "source": "callback",
                "src_ip": address,
                "user_agent": request.headers.get("user-agent", "")[:200],
                "method": request.method,
            },
        )
        try:
            publisher()(event)
        except redis.RedisError as exc:
            log.error("could not publish honeytoken_used for %s: %s", token_id, exc)
        return Response(status_code=204)

    return app


app = create_app()
