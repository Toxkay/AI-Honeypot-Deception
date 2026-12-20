"""Alerts and honeytokens, tested through the same path ingest uses."""

from datetime import UTC, datetime, timedelta

import pytest

from common.events import Door, Event, EventType
from observability import db, ingest
from observability.alerts import path_matches
from observability.seen import SeenItem

T0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


@pytest.fixture
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


def ev(kind, door, payload=None, session="s-1", identity="id-1", ts=T0) -> Event:
    return Event(
        type=kind,
        door=door,
        payload=payload or {},
        session_id=session,
        identity_id=identity,
        ts=ts,
    )


def feed(conn, *events):
    for e in events:
        ingest.handle_message(conn, {"data": e.model_dump_json()})
    conn.commit()


def alerts(conn):
    rows = db.query(conn, "SELECT * FROM alerts ORDER BY id")
    return [(r["severity"], r["kind"]) for r in rows]


def issued(identity="id-1") -> Event:
    return ev(
        EventType.CREDENTIAL_ISSUED,
        Door.WEB,
        {"username": "deploy", "source_ip": "203.0.113.9"},
        session=None,
        identity=identity,
    )


def gate(door, kind="generated", decision="allow", identity="id-1") -> Event:
    return ev(
        EventType.GATE_DECISION,
        door,
        {
            "decision": decision,
            "reason": "x",
            "username": "deploy",
            "credential_kind": kind,
            "src_ip": "203.0.113.9",
        },
        identity=identity,
    )


def planted(
    token="awskey-1a2b3c4d", path="/home/deploy/.aws/credentials", identity="id-1"
):
    return ev(
        EventType.HONEYTOKEN_PLANTED,
        Door.INTERNAL,
        {"token_id": token, "kind": "aws_key", "path": path},
        identity=identity,
    )


def read(command, identity="id-1", cwd=None) -> Event:
    payload = {"command": command}
    if cwd:
        payload["cwd"] = cwd
    return ev(EventType.SSH_COMMAND, Door.SSH, payload, identity=identity)


# ------------------------------------------------------------- low alerts
def test_session_start_and_end_are_low_alerts_and_fill_the_sessions_table(conn):
    feed(
        conn,
        ev(
            EventType.SESSION_STARTED,
            Door.SSH,
            {
                "src_ip": "203.0.113.9",
                "username": "deploy",
                "credential_kind": "generated",
                "container_id": "decoy-aabbccdd",
            },
        ),
        ev(
            EventType.SESSION_ENDED,
            Door.SSH,
            {"reason": "idle_timeout", "duration_s": 900},
        ),
    )
    assert alerts(conn) == [("low", "session_started"), ("low", "session_ended")]
    [s] = db.query(conn, "SELECT * FROM sessions")
    assert (s["session_id"], s["identity_id"], s["door"], s["src_ip"]) == (
        "s-1", "id-1", "ssh", "203.0.113.9",
    )  # fmt: skip
    assert (s["container_id"], s["end_reason"], s["duration_s"]) == (
        "decoy-aabbccdd",
        "idle_timeout",
        900,
    )
    assert s["started_at"] and s["ended_at"]


def test_a_session_end_without_a_start_still_makes_a_row(conn):
    feed(
        conn,
        ev(
            EventType.SESSION_ENDED,
            Door.SSH,
            {"reason": "hard_cap", "duration_s": 7200},
        ),
    )
    [s] = db.query(conn, "SELECT * FROM sessions")
    assert s["end_reason"] == "hard_cap" and s["started_at"] is None


def test_a_blocked_ip_is_a_low_alert(conn):
    feed(
        conn,
        ev(
            EventType.IP_BLOCKED,
            Door.SSH,
            {
                "src_ip": "203.0.113.9",
                "failures_in_window": 21,
                "block_duration_s": 900,
            },
            session=None,
            identity=None,
        ),
    )
    assert alerts(conn) == [("low", "ip_blocked")]


# ------------------------------------------------------ capacity refused
def denied(minutes: int) -> Event:
    return ev(
        EventType.CAPACITY_DENIED,
        Door.SSH,
        {
            "src_ip": "203.0.113.9",
            "username": "deploy",
            "reason": "cap",
            "error_code": "pool_empty",
        },
        session=None,
        ts=T0 + timedelta(minutes=minutes),
    )


def test_capacity_refusals_alert_only_after_more_than_three_in_an_hour(conn):
    feed(conn, denied(0), denied(1), denied(2))
    assert alerts(conn) == []
    feed(conn, denied(3))
    assert alerts(conn) == [("medium", "capacity_exhausted")]
    feed(conn, denied(4), denied(5))
    assert alerts(conn) == [("medium", "capacity_exhausted")]  # one per hour


def test_capacity_refusals_far_apart_do_not_add_up(conn):
    feed(conn, denied(0), denied(30), denied(60), denied(90))
    assert alerts(conn) == []  # never more than 3 inside any single hour


# -------------------------------------- the generated /.env credential
def test_using_the_credential_on_the_door_that_issued_it_is_medium(conn):
    feed(conn, issued(), gate(Door.WEB))
    assert alerts(conn) == [("medium", "honeytoken_used")]


def test_using_the_credential_on_the_other_door_is_high(conn):
    feed(conn, issued(), gate(Door.SSH))
    assert alerts(conn) == [("high", "honeytoken_used")]
    [row] = db.query(conn, "SELECT title, token_id FROM alerts")
    assert row["token_id"] == "cred-id-1"
    assert "web to ssh" in row["title"]


def test_each_door_is_alerted_once(conn):
    feed(conn, issued(), gate(Door.SSH), gate(Door.SSH), gate(Door.WEB))
    assert alerts(conn) == [("high", "honeytoken_used"), ("medium", "honeytoken_used")]


def test_a_denied_login_or_a_bait_credential_is_not_a_honeytoken_use(conn):
    feed(
        conn,
        issued(),
        gate(Door.SSH, decision="deny"),
        gate(Door.SSH, kind="bait_fixed"),
    )
    assert alerts(conn) == []


def test_the_credential_of_another_identity_is_not_matched(conn):
    feed(conn, issued("id-1"), gate(Door.SSH, identity="id-2"))
    # id-2 never got a credential, so the door of issue is unknown: medium, not high
    assert alerts(conn) == [("medium", "honeytoken_used")]


# ------------------------------------------------- planted file honeytokens
def test_reading_a_planted_file_with_a_tilde_path_is_medium(conn):
    feed(conn, planted(), read("cat ~/.aws/credentials"))
    assert alerts(conn) == [("medium", "honeytoken_access")]


def test_reading_a_planted_file_by_its_full_path_is_medium(conn):
    feed(conn, planted(), read("cat /home/deploy/.aws/credentials"))
    assert alerts(conn) == [("medium", "honeytoken_access")]


def test_reading_a_planted_file_by_a_relative_path_is_medium(conn):
    feed(conn, planted(), read("cat .aws/credentials", cwd="/home/deploy"))
    assert alerts(conn) == [("medium", "honeytoken_access")]


def test_the_same_token_read_twice_alerts_once(conn):
    feed(
        conn, planted(), read("cat ~/.aws/credentials"), read("head ~/.aws/credentials")
    )
    assert alerts(conn) == [("medium", "honeytoken_access")]


def test_reading_some_other_file_raises_nothing(conn):
    feed(conn, planted(), read("cat ~/.bashrc"), read("cat /etc/hosts"))
    assert alerts(conn) == []


def test_listing_a_folder_is_not_reading_the_token(conn):
    feed(conn, planted(), read("ls ~/.aws"), read("ls /home/deploy/.aws"))
    assert alerts(conn) == []


def test_a_token_planted_for_another_attacker_is_not_triggered(conn):
    feed(
        conn, planted(identity="id-9"), read("cat ~/.aws/credentials", identity="id-1")
    )
    assert alerts(conn) == []


def test_reading_before_it_was_planted_raises_nothing(conn):
    feed(conn, read("cat ~/.aws/credentials"), planted())
    assert alerts(conn) == []


def test_a_planted_web_page_is_a_token_when_it_is_served(conn):
    page = planted("envbak-9f8e7d6c", "/backup/.env.bak")

    def get(status):
        return ev(
            EventType.WEB_REQUEST,
            Door.WEB,
            {"method": "GET", "path": "/backup/.env.bak", "status_code": status},
        )

    feed(conn, page, get(404))
    assert alerts(conn) == []
    feed(conn, get(200))
    assert alerts(conn) == [("medium", "honeytoken_access")]


def test_a_token_id_with_odd_characters_is_not_registered(conn):
    feed(conn, planted(token="bad id!"), read("cat ~/.aws/credentials"))
    assert db.query(conn, "SELECT * FROM honeytokens") == []
    assert alerts(conn) == []


# -------------------------------------------------------------- callbacks
def callback(token, ip="198.51.100.7") -> Event:
    return Event(
        type=EventType.HONEYTOKEN_USED,
        door=Door.WEB,
        payload={
            "token_id": token,
            "source": "callback",
            "src_ip": ip,
            "user_agent": "aws-cli",
        },
        ts=T0,
    )


def test_a_callback_for_a_known_token_is_high_and_knows_who_planted_it(conn):
    feed(conn, planted(), callback("awskey-1a2b3c4d"))
    [a] = db.query(conn, "SELECT * FROM alerts")
    assert (a["severity"], a["kind"]) == ("high", "honeytoken_used")
    assert (a["session_id"], a["identity_id"], a["token_id"]) == (
        "s-1",
        "id-1",
        "awskey-1a2b3c4d",
    )
    assert "198.51.100.7" in a["detail"]


def test_a_callback_for_an_unknown_token_raises_no_alert_but_is_stored(conn):
    feed(conn, callback("scanner-guess-1"))
    assert alerts(conn) == []
    assert db.query(conn, "SELECT COUNT(*) AS n FROM events")[0]["n"] == 1


def test_the_same_callback_from_the_same_ip_alerts_once(conn):
    feed(conn, planted(), callback("awskey-1a2b3c4d"), callback("awskey-1a2b3c4d"))
    assert alerts(conn) == [("high", "honeytoken_used")]


# ----------------------------------------------------- the Brain's actions
def action(kind="flag_for_soc", severity="high", **extra) -> str:
    import json

    proposal = {
        "schema_version": "0.2",
        "action": kind,
        "rationale": "reading secrets",
        **extra,
    }
    if severity:
        proposal["severity"] = severity
    return json.dumps(
        {
            "schema_version": "0.2",
            "session_id": "s-1",
            "identity_id": "id-1",
            "ts": T0.isoformat(),
            "proposal": proposal,
        }
    )


def test_flag_for_soc_becomes_an_alert_with_the_severity_the_brain_asked_for(conn):
    assert ingest.handle_message(conn, {"data": action()}, "actions") == "stored"
    conn.commit()
    [a] = db.query(conn, "SELECT * FROM alerts")
    assert (a["severity"], a["kind"], a["session_id"]) == ("high", "brain_flag", "s-1")
    assert a["detail"] == "reading secrets"


def test_other_actions_raise_no_alert(conn):
    ingest.handle_message(conn, {"data": action("add_file", severity=None)}, "actions")
    conn.commit()
    assert alerts(conn) == []
    assert db.query(conn, "SELECT COUNT(*) AS n FROM actions")[0]["n"] == 1


def test_the_same_flag_delivered_twice_alerts_once(conn):
    ingest.handle_message(conn, {"data": action()}, "actions")
    assert ingest.handle_message(conn, {"data": action()}, "actions") == "duplicate"
    conn.commit()
    assert alerts(conn) == [("high", "brain_flag")]


# ------------------------------------------------------------ robustness
def test_a_repeated_event_does_not_repeat_its_alert(conn):
    e = ev(EventType.SESSION_STARTED, Door.SSH, {"src_ip": "1.2.3.4", "username": "u",
                                                 "credential_kind": "generated", "container_id": "c"})  # fmt: skip
    feed(conn, e, e)
    assert alerts(conn) == [("low", "session_started")]


def test_attacker_text_in_an_alert_is_cut_and_kept_as_plain_text(conn):
    evil = "<script>alert(1)</script>" + "x" * 1000
    feed(
        conn,
        issued(),
        Event(
            type=EventType.GATE_DECISION,
            door=Door.SSH,
            identity_id="id-1",
            session_id="s-1",
            payload={"decision": "allow", "reason": "x", "username": evil,
                     "credential_kind": "generated", "src_ip": "1.2.3.4"},
            ts=T0,
        ),
    )  # fmt: skip
    [a] = db.query(conn, "SELECT detail FROM alerts")
    assert len(a["detail"]) == 300
    assert a["detail"].startswith("<script>")  # stored raw; the dashboard escapes it


def test_events_with_an_offset_timezone_are_stored_in_utc(conn):
    plus_two = datetime(2026, 12, 15, 12, 0, tzinfo=timezone_plus(2))
    feed(
        conn,
        ev(EventType.SESSION_STARTED, Door.SSH, {"src_ip": "1.2.3.4"}, ts=plus_two),
    )
    [row] = db.query(conn, "SELECT ts FROM events")
    assert row["ts"].startswith("2026-12-15T10:00:00")


def timezone_plus(hours: int):
    from datetime import timezone

    return timezone(timedelta(hours=hours))


# -------------------------------------------------------- path matching
@pytest.mark.parametrize(
    ("token", "item", "expected"),
    [
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "~/.aws/credentials"), True),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "/home/deploy/.aws/credentials", "/home/deploy/.aws/credentials"), True),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "../deploy/.aws/credentials", "/home/deploy/.aws/credentials"), True),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", ".aws/credentials"), True),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "credentials"), True),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "~/.aws"), False),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "~/.bashrc"), False),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "/etc/credentials", "/etc/credentials"), False),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "."), False),
        ("/home/deploy/.aws/credentials", SeenItem("ssh_read", "~"), False),
        ("/backup/.env.bak", SeenItem("web_page", "/backup/.env.bak"), True),
        ("/backup/.env.bak", SeenItem("web_page", "/backup/other"), False),
    ],
)  # fmt: skip
def test_path_matching(token, item, expected):
    assert path_matches(token, item) is expected
