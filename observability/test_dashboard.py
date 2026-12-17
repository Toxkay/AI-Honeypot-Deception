"""The dashboard: shows the story, never writes, never shows a password, never runs attacker text."""

import html
import json
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from common.events import Door, Event, EventType
from observability import db, ingest
from observability.dashboard import (
    SEVERITIES,
    create_app,
    mask,
    open_readonly,
    summarize,
)
from observability.gen_events import SCENARIOS
from observability.labeller import label_message

SCRIPT = "<script>alert(1)</script>"
ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;"


def feed(conn, event: Event) -> None:
    ingest.handle_message(conn, {"data": event.model_dump_json()})
    label = label_message({"data": event.model_dump_json()})
    if label is not None:
        ingest.handle_message(conn, {"data": label.model_dump_json()})


def load_attack(conn):
    scenario = SCENARIOS["attack"]()
    for e in scenario.events:
        feed(conn, e)
    for stream, body in scenario.messages:
        ingest.handle_message(conn, {"data": json.dumps(body)}, stream)
    conn.commit()
    return scenario


@pytest.fixture
def world(tmp_path):
    """A real database file with the demo attack in it. `conn` plays the part of ingest:
    it stays open and can keep writing while the dashboard reads."""
    path = str(tmp_path / "sessions.db")
    conn = db.connect(path)
    scenario = load_attack(conn)
    client = TestClient(create_app(path))
    session_id = next(e.session_id for e in scenario.events if e.session_id)
    yield client, conn, session_id
    conn.close()


def text_of(page: str) -> str:
    """The page as a person reads it: no tags, entities turned back into characters."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


# --------------------------------------------------------------- the pages
def test_the_overview_shows_counts_sessions_and_alerts(world):
    client, _, session_id = world
    r = client.get("/")
    assert r.status_code == 200
    body = text_of(r.text)
    assert session_id in body
    assert "live sessions" in body and "high alerts" in body
    assert "Generated credential used across doors" in body
    assert 'hx-get="/partials/overview"' in r.text


def test_the_session_page_shows_profile_alerts_and_a_labelled_timeline(world):
    client, _, session_id = world
    r = client.get(f"/sessions/{session_id}")
    assert r.status_code == 200
    body = text_of(r.text)
    assert "credential_hunting (confidence 0.62, from 4 events)" in body
    assert "aws" in body and "backups" in body  # the target keywords
    assert "Honeytoken file read: /home/deploy/.aws/credentials" in body
    assert (
        "flag_for_soc" in body and "The attacker is reading credential files." in body
    )
    # the timeline: a command with its label, including events from before the session
    assert "cat ~/.aws/credentials" in body
    assert (
        "T1552.001 &middot; credential_hunting &middot; 0.85".replace("&middot;", "·")
        in body
    )
    assert "GET /.env -> 200" in body  # before the session, found through the identity
    assert "T1083" in body  # whoami/ls labels


def test_an_event_nothing_matched_shows_as_unlabelled(world):
    client, conn, session_id = world
    feed(
        conn,
        Event(
            door=Door.SSH, type=EventType.SSH_COMMAND, session_id=session_id,
            identity_id=db.query(conn, "SELECT identity_id FROM sessions")[0]["identity_id"],
            payload={"command": "echo hello"},
        ),
    )  # fmt: skip
    conn.commit()
    assert "unlabelled" in client.get(f"/sessions/{session_id}").text


def test_the_alerts_page_can_be_filtered_by_severity(world):
    client, _, _ = world
    everything = text_of(client.get("/alerts").text)
    high = text_of(client.get("/alerts?severity=high").text)
    assert "Session started" in everything and "Session started" not in high
    assert "Generated credential used across doors" in high
    assert client.get("/alerts?severity=critical").status_code == 422
    assert set(SEVERITIES) == {"low", "medium", "high"}


def test_the_page_parts_that_refresh_are_served(world):
    client, _, session_id = world
    for path in (
        "/partials/overview",
        f"/partials/sessions/{session_id}",
        "/partials/alerts",
    ):
        r = client.get(path)
        assert r.status_code == 200 and "<html" not in r.text, path


def test_a_session_that_does_not_exist_is_a_404_whatever_its_name(world):
    client, _, _ = world
    for name in (
        "nope",
        "..%2f..%2fetc%2fpasswd",
        "a%22%3E%3Cscript%3E",
        "a" * 5000,
        "%27%20OR%201%3D1",
    ):
        assert client.get(f"/sessions/{name}").status_code == 404, name


def test_new_rows_written_by_ingest_appear_without_restarting_the_dashboard(world):
    client, conn, _ = world
    before = text_of(client.get("/partials/overview").text)
    feed(
        conn,
        Event(
            door=Door.SSH, type=EventType.IP_BLOCKED,
            payload={"src_ip": "198.51.100.77", "failures_in_window": 21, "block_duration_s": 900},
        ),
    )  # fmt: skip
    conn.commit()
    after = text_of(client.get("/partials/overview").text)
    assert "198.51.100.77" not in before and "198.51.100.77" in after


def test_the_static_files_are_served(world):
    client, _, _ = world
    assert client.get("/static/htmx.min.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/../dashboard.py").status_code in (404, 400)


# ------------------------------------------------------- it never writes
def test_the_database_connection_cannot_write(world):
    _, conn, _ = world
    path = conn.execute("PRAGMA database_list").fetchone()[2]
    ro = open_readonly(path)
    with pytest.raises(sqlite3.OperationalError):
        ro.execute("DELETE FROM alerts")
    with pytest.raises(sqlite3.OperationalError):
        ro.execute(
            "INSERT INTO alerts (ts, severity, kind, title, dedupe_key) VALUES ('t','low','k','t','x')"
        )
    ro.close()


def test_there_are_no_routes_that_change_anything(world):
    client, _, _ = world
    for method in ("post", "put", "delete", "patch"):
        for path in ("/", "/alerts", "/partials/overview"):
            assert getattr(client, method)(path).status_code == 405, (method, path)


def test_a_missing_database_is_a_503_not_a_crash(tmp_path):
    client = TestClient(create_app(str(tmp_path / "missing.db")))
    assert client.get("/").status_code == 503
    assert client.get("/health").status_code == 200


# ---------------------------------------------- passwords are never shown
def test_a_password_in_a_login_event_is_never_shown(world):
    client, conn, session_id = world
    identity = db.query(conn, "SELECT identity_id FROM sessions")[0]["identity_id"]
    feed(
        conn,
        Event(
            door=Door.SSH, type=EventType.SSH_AUTH_ATTEMPT, session_id=session_id, identity_id=identity,
            payload={"username": "deploy", "allowed": False, "reason": "bad", "password": "hunter2-SECRET"},
        ),
    )  # fmt: skip
    feed(
        conn,
        Event(
            door=Door.WEB, type=EventType.WEB_POST_BODY, session_id=session_id, identity_id=identity,
            payload={"path": "/login", "body": "username=admin&password=hunter3-SECRET&x=1"},
        ),
    )  # fmt: skip
    conn.commit()
    page = client.get(f"/sessions/{session_id}").text + client.get("/").text
    assert "hunter2-SECRET" not in page and "hunter3-SECRET" not in page
    assert "password=***" in page


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("username=a&password=x1&y=2", "username=a&password=***&y=2"),
        ("PASSWORD=x1", "PASSWORD=***"),
        ('{"user":"a","password":"x1"}', '{"user":"a","password":"***"}'),
        ("pwd=abc&token=def&api_key=ghi", "pwd=***&token=***&api_key=***"),
        ("nothing=secret-looking", "nothing=secret-looking"),
    ],
)
def test_mask(raw, shown):
    assert mask(raw) == shown


def test_summaries_drop_password_like_keys():
    assert "hunter2" not in summarize("something_new", {"password": "hunter2", "ok": 1})
    assert summarize("ssh_command", {"command": "ls"}) == "ls"
    assert (
        summarize(
            "web_request",
            {"method": "GET", "path": "/a", "query": "q=1", "status_code": 404},
        )
        == "GET /a?q=1 -> 404"
    )


# ---------------------------------------- attacker text is only ever text
def test_attacker_text_is_escaped_on_every_page(tmp_path):
    path = str(tmp_path / "sessions.db")
    conn = db.connect(path)
    sid, iid = (
        f"s-{SCRIPT}",
        "id-evil",
    )  # a session id with markup, to test attributes too
    feed(conn, Event(door=Door.SSH, type=EventType.SESSION_STARTED, session_id=sid, identity_id=iid,
                     payload={"src_ip": SCRIPT, "username": SCRIPT, "credential_kind": SCRIPT, "container_id": SCRIPT}))  # fmt: skip
    feed(conn, Event(door=Door.SSH, type=EventType.SSH_COMMAND, session_id=sid, identity_id=iid,
                     payload={"command": f"cat {SCRIPT}"}))  # fmt: skip
    feed(conn, Event(door=Door.WEB, type=EventType.WEB_REQUEST, session_id=sid, identity_id=iid,
                     payload={"method": "GET", "path": f"/{SCRIPT}", "query": SCRIPT, "status_code": 200}))  # fmt: skip
    feed(conn, Event(door=Door.SSH, type=EventType.GATE_DECISION, session_id=sid, identity_id=iid,
                     payload={"decision": "allow", "reason": SCRIPT, "username": SCRIPT,
                              "credential_kind": "generated", "src_ip": SCRIPT}))  # fmt: skip
    body = {
        "schema_version": "0.2",
        "session_id": sid,
        "identity_id": iid,
        "ts": "2026-12-15T10:00:00+00:00",
    }
    ingest.handle_message(conn, {"data": json.dumps({**body, "profile": {
        "actor_type": SCRIPT, "goal": SCRIPT, "confidence": 0.5, "events_seen": 1,
        "target_keywords": [SCRIPT], "skill_level": SCRIPT, "domain": SCRIPT, "environment": SCRIPT}})}, "profiles")  # fmt: skip
    ingest.handle_message(conn, {"data": json.dumps({**body, "proposal": {
        "action": "flag_for_soc", "rationale": SCRIPT, "severity": "high"}})}, "actions")  # fmt: skip
    conn.commit()
    client = TestClient(create_app(path))

    link = re.search(r'href="/sessions/([^"]+)"', client.get("/").text).group(1)
    assert "<" not in link  # the id is URL-encoded inside the link
    pages = [
        client.get("/").text,
        client.get("/partials/overview").text,
        client.get("/alerts").text,
        client.get(f"/sessions/{link}").text,
        client.get(f"/partials/sessions/{link}").text,
    ]
    for page in pages:
        assert SCRIPT not in page
    assert ESCAPED in pages[3]  # the text itself is still there, as text


def test_the_page_forbids_inline_scripts_and_framing(world):
    client, _, _ = world
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert (
        "script-src 'self'" in csp
        and "default-src 'none'" in csp
        and "frame-ancestors 'none'" in csp
    )
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "<script>" not in r.text.replace(
        '<script src="/static/htmx.min.js"></script>', ""
    )
    assert " onclick=" not in r.text and " style=" not in r.text


def test_htmx_is_told_not_to_run_scripts_or_eval(world):
    client, _, _ = world
    assert '"allowEval":false' in client.get("/").text
    assert '"allowScriptTags":false' in client.get("/").text
