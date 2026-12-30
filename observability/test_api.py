"""The two read APIs: session details for the Brain, the seen-ledger for the injector."""

import json

import pytest
from fastapi.testclient import TestClient

from common.events import Door, Event, EventType
from observability import db
from observability.dashboard import MAX_LEDGER, create_app
from observability.gen_events import SCENARIOS
from observability.test_dashboard import feed, load_attack, summary_event


@pytest.fixture
def world(tmp_path):
    path = str(tmp_path / "sessions.db")
    conn = db.connect(path)
    scenario = load_attack(conn)
    session_id = next(e.session_id for e in scenario.events if e.session_id)
    identity_id = next(e.identity_id for e in scenario.events if e.identity_id)
    yield TestClient(create_app(path)), conn, session_id, identity_id
    conn.close()


# ----------------------------------------------------- session details
def test_the_details_have_everything_the_brain_needs_for_a_summary(world):
    client, _, session_id, _ = world
    r = client.get(f"/api/sessions/{session_id}/details")
    assert r.status_code == 200
    d = r.json()
    assert set(d) == {
        "api_version", "session", "profile", "actions", "alerts", "honeytokens",
        "llm_calls", "summary", "timeline_truncated", "timeline",
    }  # fmt: skip
    assert d["api_version"] == "1.0"
    assert d["session"]["session_id"] == session_id and d["session"]["case"] == "closed"
    assert d["profile"]["goal"] == "credential_hunting"
    assert d["profile"]["target_keywords"] == ["aws", ".ssh", "backups"]
    assert d["actions"][0]["action"] == "flag_for_soc"
    assert {t["kind"] for t in d["honeytokens"]} == {"generated_credential", "aws_key"}
    assert d["summary"]["headline"].startswith("Credential hunter moved")
    assert d["summary"]["key_events"][0] == "GET /.env"
    assert d["summary"]["source"] is None  # the Brain does not have to state it
    assert "T1552.001" in d["summary"]["techniques"]  # worked out from the labels
    assert d["timeline_truncated"] is False


def test_the_timeline_carries_the_labels_and_the_alerts(world):
    client, _, session_id, _ = world
    timeline = client.get(f"/api/sessions/{session_id}/details").json()["timeline"]
    aws = next(e for e in timeline if e["text"] == "cat ~/.aws/credentials")
    assert aws["label"]["technique_id"] == "T1552.001"
    assert aws["label"]["goal_hint"] == "credential_hunting"
    assert aws["label"]["labelled"] is True
    assert "honeytoken_access" in aws["alerts"]
    assert "soc_summary" not in {
        e["type"] for e in timeline
    }  # shown as the summary, not an event


def test_internal_columns_are_not_in_the_details(world):
    client, _, session_id, _ = world
    text = client.get(f"/api/sessions/{session_id}/details").text
    for hidden in ("raw_hash", "dedupe_key", '"raw"'):
        assert hidden not in text


def test_a_password_is_never_in_the_details(world):
    client, conn, session_id, identity_id = world
    feed(conn, Event(
        door=Door.SSH, type=EventType.SSH_AUTH_ATTEMPT, session_id=session_id, identity_id=identity_id,
        payload={"username": "deploy", "allowed": False, "reason": "bad", "password": "hunter2-SECRET"},
    ))  # fmt: skip
    feed(conn, Event(
        door=Door.WEB, type=EventType.WEB_POST_BODY, session_id=session_id, identity_id=identity_id,
        payload={"path": "/login", "body": "username=a&password=hunter3-SECRET"},
    ))  # fmt: skip
    conn.commit()
    text = client.get(f"/api/sessions/{session_id}/details").text
    assert "hunter2-SECRET" not in text and "hunter3-SECRET" not in text


def test_an_unknown_session_is_a_404_json(world):
    client, _, _, _ = world
    r = client.get("/api/sessions/nope/details")
    assert r.status_code == 404 and r.json() == {"detail": "No such session."}


def test_details_before_the_summary_exists_say_so(tmp_path):
    path = str(tmp_path / "s.db")
    conn = db.connect(path)
    feed(conn, Event(
        door=Door.SSH, type=EventType.SESSION_STARTED, session_id="s-1", identity_id="i-1",
        payload={"src_ip": "1.2.3.4", "username": "u", "credential_kind": "generated", "container_id": "c"},
    ))  # fmt: skip
    conn.commit()
    d = TestClient(create_app(path)).get("/api/sessions/s-1/details").json()
    assert (
        d["summary"] is None and d["profile"] is None and d["session"]["case"] == "live"
    )
    feed(conn, summary_event("s-1", "i-1"))
    conn.commit()
    assert (
        TestClient(create_app(path))
        .get("/api/sessions/s-1/details")
        .json()["summary"]["headline"]
    )


# ---------------------------------------------------------- the ledger
def test_the_ledger_lists_what_this_attacker_was_shown(world):
    client, _, _, identity_id = world
    d = client.get(f"/api/ledger/{identity_id}").json()
    assert d["identity_id"] == identity_id and d["api_version"] == "1.0"
    pairs = {(i["kind"], i["path"]) for i in d["items"]}
    assert ("web_page", "/.env") in pairs and ("web_page", "/admin") in pairs
    assert ("ssh_read", "~/.aws/credentials") in pairs
    admin = next(i for i in d["items"] if i["path"] == "/admin")
    assert (admin["method"], admin["status_code"]) == ("GET", 404)
    assert d["next_since_id"] == d["items"][-1]["id"]


def test_asking_only_for_new_rows(world):
    client, conn, _, identity_id = world
    first = client.get(f"/api/ledger/{identity_id}").json()
    again = client.get(
        f"/api/ledger/{identity_id}?since_id={first['next_since_id']}"
    ).json()
    assert again["items"] == [] and again["next_since_id"] == first["next_since_id"]
    feed(conn, Event(
        door=Door.WEB, type=EventType.WEB_REQUEST, identity_id=identity_id,
        payload={"method": "GET", "path": "/customers", "status_code": 200},
    ))  # fmt: skip
    conn.commit()
    new = client.get(
        f"/api/ledger/{identity_id}?since_id={first['next_since_id']}"
    ).json()
    assert [i["path"] for i in new["items"]] == ["/customers"]


def test_the_ledger_of_one_attacker_never_shows_another(world):
    client, _, _, _ = world
    assert client.get("/api/ledger/someone-else").json()["items"] == []
    assert (
        client.get("/api/ledger/id-with-odd-chars%27%20OR%201%3D1").json()["items"]
        == []
    )


@pytest.mark.parametrize(
    "query", ["since_id=-1", "limit=0", f"limit={MAX_LEDGER + 1}", "since_id=x"]
)
def test_bad_ledger_parameters_are_rejected(world, query):
    client, _, _, identity_id = world
    assert client.get(f"/api/ledger/{identity_id}?{query}").status_code == 422


def test_the_limit_is_respected(world):
    client, _, _, identity_id = world
    d = client.get(f"/api/ledger/{identity_id}?limit=2").json()
    assert len(d["items"]) == 2


def test_the_ledger_rows_feed_mahmouds_freeze_function_directly(tmp_path):
    """The fields are exactly those of decoy.app.observables.resolve_observation."""
    observables = pytest.importorskip("decoy.app.observables")
    path = str(tmp_path / "s.db")
    conn = db.connect(path)

    def page(path_, status, query=None, redirect=None):
        payload = {"method": "GET", "path": path_, "status_code": status}
        if query:
            payload["query"] = query
        if redirect:
            payload["redirect_location"] = redirect
        feed(
            conn,
            Event(
                door=Door.WEB,
                type=EventType.WEB_REQUEST,
                identity_id="i-1",
                payload=payload,
            ),
        )

    page("/customers", 200, query="q=smith")
    page("/customers", 302, redirect="/login")
    page("/nothing-here", 404)
    conn.commit()
    items = TestClient(create_app(path)).get("/api/ledger/i-1").json()["items"]
    freezes = [
        observables.resolve_observation(
            i["method"], i["path"], query=i["query"], status_code=i["status_code"],
            redirect_location=i["redirect_location"],
        )
        for i in items
        if i["kind"] == "web_page"
    ]  # fmt: skip
    assert [len(f.freeze_units) for f in freezes] == [
        1,
        0,
        0,
    ]  # only the served page freezes a table
    assert freezes[0].freeze_units[0].kind == "table"


# ----------------------------------------------------------- safety
def test_the_apis_cannot_change_anything_and_are_never_cached(world):
    client, _, session_id, identity_id = world
    for path in (f"/api/sessions/{session_id}/details", f"/api/ledger/{identity_id}"):
        assert client.post(path).status_code == 405
        assert client.delete(path).status_code == 405
        assert client.get(path).headers["cache-control"] == "no-store"


def test_the_whole_attack_story_is_json_serialisable_and_stable(world):
    client, _, session_id, _ = world
    first = client.get(f"/api/sessions/{session_id}/details").text
    assert json.loads(first)["session"]["session_id"] == session_id
    assert (
        client.get(f"/api/sessions/{session_id}/details").text == first
    )  # reading changes nothing
    assert SCENARIOS["attack"]  # (the generator is the source of the data)
