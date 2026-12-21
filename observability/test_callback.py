"""The callback service: strict about what it accepts, silent about what it knows."""

import os
import uuid

import pytest
import redis
from fastapi.testclient import TestClient

from common.events import Door, Event, EventType
from observability import db, ingest
from observability.callback import RateLimiter, create_app

TOKEN = "awskey-1a2b3c4d"


class Box:
    """Collects what the service publishes."""

    def __init__(self):
        self.events: list[Event] = []

    def __call__(self, event: Event) -> None:
        self.events.append(event)


@pytest.fixture
def box():
    return Box()


@pytest.fixture
def client(box):
    return TestClient(create_app(publish=box))


def test_a_valid_token_publishes_one_honeytoken_used_event_and_answers_204(client, box):
    r = client.get(f"/t/{TOKEN}", headers={"user-agent": "aws-cli/2.15"})
    assert r.status_code == 204 and r.content == b""
    [e] = box.events
    assert e.type == EventType.HONEYTOKEN_USED and e.door == Door.WEB
    assert (e.session_id, e.identity_id) == (None, None)  # ingest looks them up
    assert e.payload["token_id"] == TOKEN
    assert e.payload["source"] == "callback"
    assert e.payload["user_agent"] == "aws-cli/2.15"
    assert e.payload["method"] == "GET"
    assert e.payload["src_ip"]


@pytest.mark.parametrize("method", ["post", "head"])
def test_post_and_head_also_count(client, box, method):
    assert getattr(client, method)(f"/t/{TOKEN}").status_code == 204
    assert len(box.events) == 1


@pytest.mark.parametrize(
    "token",
    ["short", "has space", "a" * 65, "bad!char", "x;y;z;1", "dot.dot.dot"],
)
def test_a_token_of_the_wrong_shape_is_a_plain_404(client, box, token):
    assert client.get(f"/t/{token}").status_code == 404
    assert box.events == []


def test_other_paths_do_not_exist(client, box):
    for path in ("/", "/admin", "/t/", "/docs", "/openapi.json", "/redoc"):
        assert client.get(path).status_code == 404, path
    assert box.events == []


def test_one_address_is_limited_per_minute(box):
    clock = [0.0]
    limiter = RateLimiter(limit=3, window=60, clock=lambda: clock[0])
    client = TestClient(create_app(publish=box, limiter=limiter))
    assert [client.get(f"/t/{TOKEN}").status_code for _ in range(5)] == [
        204,
        204,
        204,
        429,
        429,
    ]
    assert len(box.events) == 3
    clock[0] = 61  # a minute later it works again
    assert client.get(f"/t/{TOKEN}").status_code == 204


def test_the_rate_limiter_tracks_each_key_and_forgets_old_ones():
    clock = [0.0]
    limiter = RateLimiter(limit=1, window=10, clock=lambda: clock[0])
    assert limiter.allow("a") and not limiter.allow("a")
    assert limiter.allow("b")  # another address has its own allowance
    clock[0] = 11
    assert limiter.allow("a")


def test_x_forwarded_for_is_ignored_unless_trusted(box):
    plain = TestClient(create_app(publish=box))
    plain.get(f"/t/{TOKEN}", headers={"x-forwarded-for": "198.51.100.7"})
    assert box.events[-1].payload["src_ip"] != "198.51.100.7"

    trusting = TestClient(create_app(publish=box, trust_forwarded=True))
    trusting.get(f"/t/{TOKEN}", headers={"x-forwarded-for": "198.51.100.7, 10.0.0.1"})
    assert box.events[-1].payload["src_ip"] == "198.51.100.7"


def test_a_very_long_user_agent_is_cut(client, box):
    client.get(f"/t/{TOKEN}", headers={"user-agent": "x" * 5000})
    assert len(box.events[0].payload["user_agent"]) == 200


def test_the_service_answers_204_even_when_redis_is_down(caplog):
    def broken(_event):
        raise redis.ConnectionError("down")

    client = TestClient(create_app(publish=broken))
    assert client.get(f"/t/{TOKEN}").status_code == 204  # the attacker learns nothing
    assert "could not publish" in caplog.text


def test_a_callback_for_a_planted_token_becomes_a_high_alert_through_ingest(
    client, box
):
    conn = db.connect(":memory:")
    plant = Event(
        door=Door.INTERNAL,
        type=EventType.HONEYTOKEN_PLANTED,
        session_id="s-1",
        identity_id="id-1",
        payload={
            "token_id": TOKEN,
            "kind": "aws_key",
            "path": "/home/deploy/.aws/credentials",
        },
    )
    ingest.handle_message(conn, {"data": plant.model_dump_json()})
    client.get(f"/t/{TOKEN}")
    ingest.handle_message(conn, {"data": box.events[0].model_dump_json()})
    conn.commit()
    [a] = db.query(conn, "SELECT severity, kind, session_id, identity_id FROM alerts")
    assert a == {
        "severity": "high", "kind": "honeytoken_used", "session_id": "s-1", "identity_id": "id-1",
    }  # fmt: skip


def test_a_callback_for_a_guessed_token_is_stored_but_raises_no_alert(client, box):
    conn = db.connect(":memory:")
    client.get("/t/guessed-token-1")
    ingest.handle_message(conn, {"data": box.events[0].model_dump_json()})
    conn.commit()
    assert db.query(conn, "SELECT * FROM alerts") == []
    assert db.query(conn, "SELECT COUNT(*) AS n FROM events")[0]["n"] == 1


REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")


def test_the_real_publisher_writes_to_redis(monkeypatch):
    try:
        r = redis.Redis.from_url(REDIS_URL, decode_responses=True)
        r.ping()
    except redis.RedisError as exc:
        pytest.skip(f"Redis is not available: {exc}")
    stream = f"events-callback-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr("observability.callback.STREAM", stream)
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    try:
        client = TestClient(create_app())
        assert client.get(f"/t/{TOKEN}").status_code == 204
        [(_id, fields)] = r.xrange(stream)
        assert Event.model_validate_json(fields["data"]).payload["token_id"] == TOKEN
    finally:
        r.delete(stream)
