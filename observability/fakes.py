"""A tiny pretend Redis, just enough of Streams to test the readers without a server.

It is only used by tests. It keeps messages in lists, remembers which ones were
handed out but not acknowledged, and supports several streams and groups.
"""


class FakeRedis:
    def __init__(self) -> None:
        self.streams: dict[str, list[tuple[str, dict]]] = {}
        self.cursor: dict[
            tuple[str, str], int
        ] = {}  # (stream, group) -> messages handed out
        self.pending: dict[
            tuple[str, str], dict[str, dict]
        ] = {}  # handed out, not acknowledged
        self.acked: list[tuple[str, str]] = []  # (stream, message id)

    def xadd(self, stream, fields, **_kw):
        messages = self.streams.setdefault(stream, [])
        msg_id = f"{len(messages) + 1}-0"
        messages.append((msg_id, dict(fields)))
        return msg_id

    def xgroup_create(self, stream, group, id="0", mkstream=False):
        self.streams.setdefault(stream, [])
        self.cursor.setdefault((stream, group), 0)
        self.pending.setdefault((stream, group), {})
        return True

    def xreadgroup(self, group, consumer, streams, count=None, block=None):
        out = []
        for stream, start in streams.items():
            key = (stream, group)
            if start == ">":
                messages = self.streams[stream]
                new = messages[self.cursor[key] : self.cursor[key] + count]
                self.cursor[key] += len(new)
                self.pending[key].update(dict(new))
                if new:
                    out.append([stream, new])
            else:
                out.append([stream, list(self.pending[key].items())[:count]])
        return out

    def xack(self, stream, group, *ids):
        for msg_id in ids:
            self.pending[(stream, group)].pop(msg_id, None)
            self.acked.append((stream, msg_id))

    def drained(self, group: str, streams: list[str]) -> bool:
        """True when this group has read and acknowledged everything."""
        return all(
            self.cursor.get((s, group), 0) >= len(self.streams.get(s, []))
            and not self.pending.get((s, group))
            for s in streams
        )
