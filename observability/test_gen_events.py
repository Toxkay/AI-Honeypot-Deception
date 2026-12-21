"""The generator's messages must be accepted by ingest, and tell the whole story.

If they were not accepted, Sonosy, Karen and Mahmoud would be testing with messages
that Karim's own ingest rejects.
"""

import json

import pytest

from observability import db
from observability.gen_events import SCENARIOS
from observability.ingest import handle_message
from observability.labeller import label_message


def load(name: str):
    conn = db.connect(":memory:")
    scenario = SCENARIOS[name]()
    results = [
        handle_message(conn, {"data": e.model_dump_json()}) for e in scenario.events
    ]
    results += [
        handle_message(conn, {"data": json.dumps(body)}, stream)
        for stream, body in scenario.messages
    ]
    conn.commit()
    return conn, scenario, results


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_generated_message_is_accepted_by_ingest(name):
    conn, scenario, results = load(name)
    assert results == ["stored"] * (len(scenario.events) + len(scenario.messages))
    assert conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0] == 0


def test_attack_scenario_fills_the_ledger():
    conn, _, _ = load("attack")
    paths = {r["path"] for r in db.query(conn, "SELECT path FROM seen_ledger")}
    assert {"/.env", "/admin", "~/.aws/credentials", "/var/backups"} <= paths


def test_attack_scenario_raises_the_alerts_the_plan_describes():
    conn, _, _ = load("attack")
    raised = sorted(
        (r["severity"], r["kind"])
        for r in db.query(conn, "SELECT severity, kind FROM alerts")
    )
    assert raised == [
        ("high", "honeytoken_used"),  # the /.env credential used on the other door
        ("high", "honeytoken_used"),  # the planted AWS key called back
        ("low", "session_ended"),
        ("low", "session_started"),
        ("medium", "brain_flag"),
        ("medium", "honeytoken_access"),  # cat ~/.aws/credentials
    ]


def test_attack_scenario_fills_sessions_profiles_actions_and_tokens():
    conn, _, _ = load("attack")
    [session] = db.query(conn, "SELECT * FROM sessions")
    assert session["ended_at"] is not None and session["door"] == "ssh"
    assert db.query(conn, "SELECT goal, events_seen FROM profiles") == [
        {"goal": "credential_hunting", "events_seen": 4}
    ]
    assert db.query(conn, "SELECT action, severity FROM actions") == [
        {"action": "flag_for_soc", "severity": "medium"}
    ]
    assert {r["kind"] for r in db.query(conn, "SELECT kind FROM honeytokens")} == {
        "generated_credential",
        "aws_key",
    }


def test_scan_scenario_is_only_noise():
    """Scanner noise has no identity: nothing in any ledger, and only a low alert."""
    conn, _, _ = load("scan")
    assert conn.execute("SELECT COUNT(*) FROM seen_ledger").fetchone()[0] == 0
    assert [
        (r["severity"], r["kind"]) for r in db.query(conn, "SELECT * FROM alerts")
    ] == [("low", "ip_blocked")]


def test_the_commands_in_the_attack_story_get_the_labels_the_plan_expects():
    scenario = SCENARIOS["attack"]()
    labels = {}
    for e in scenario.events:
        out = label_message({"data": e.model_dump_json()})
        if out is not None and e.type.value == "ssh_command":
            labels[e.payload["command"]] = (
                out.payload["technique_id"],
                out.payload["goal_hint"],
            )
    assert labels == {
        "whoami": ("T1033", "reconnaissance"),
        "ls -la": ("T1083", "reconnaissance"),
        "cat ~/.aws/credentials": ("T1552.001", "credential_hunting"),
        "find / -name id_rsa": ("T1552.004", "credential_hunting"),
        "ls /var/backups": ("T1005", "data_theft"),
    }
