"""Shared reader for Redis Streams consumer groups.

Used by ingest and by the labeller, so the careful part is written once:

- A consumer group makes Redis remember what this reader has already read.
- A message is acknowledged (XACK) only after the handler has finished with it,
  so a crash never loses a message. Redis hands it out again after a restart.
- On start, the reader first finishes anything it read before but never
  acknowledged, then it waits for new messages.
"""

import logging
import signal
from collections.abc import Callable, Iterable

import redis

log = logging.getLogger("observability.streams")

# A handler gets (stream name, list of (message id, fields)). It must finish its
# work (and commit any database changes) before it returns.
Handler = Callable[[str, list], None]


def ensure_groups(r, streams: Iterable[str], group: str) -> None:
    for stream in streams:
        try:
            r.xgroup_create(stream, group, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):  # the group already exists: fine
                raise


def _deliver(r, stream: str, group: str, messages: list, handler: Handler) -> None:
    handler(stream, messages)
    r.xack(stream, group, *[msg_id for msg_id, _ in messages])


def consume(
    r,
    streams: Iterable[str],
    group: str,
    consumer: str,
    handler: Handler,
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    streams = list(streams)
    ensure_groups(r, streams, group)

    # 1. Finish anything we read before but never acknowledged (a crash).
    for stream in streams:
        while not stop():
            resp = r.xreadgroup(group, consumer, {stream: "0"}, count=batch)
            messages = resp[0][1] if resp else []
            if not messages:
                break
            _deliver(r, stream, group, messages, handler)

    # 2. Wait for new messages.
    while not stop():
        resp = r.xreadgroup(
            group, consumer, {s: ">" for s in streams}, count=batch, block=block_ms
        )
        for stream, messages in resp or []:
            _deliver(r, stream, group, messages, handler)


class Stopper:
    """Becomes true when the process gets SIGTERM or SIGINT (docker stop, Ctrl+C)."""

    def __init__(self) -> None:
        self.stopping = False
        signal.signal(signal.SIGTERM, self._set)
        signal.signal(signal.SIGINT, self._set)

    def _set(self, *_args) -> None:
        self.stopping = True

    def __call__(self) -> bool:
        return self.stopping
