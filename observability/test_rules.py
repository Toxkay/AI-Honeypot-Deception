"""The rules: table sanity, how labels combine, and the hand-labelled answer key."""

import re
import time

import pytest

from common.events import Door, Event, EventType
from observability import rules
from observability.rules import (
    GOAL_PRIORITY,
    MAX_MATCH,
    MAX_TEXT,
    RULES,
    classify,
    label_event,
)
from observability.rules_key import KEY
from observability.rules_report import evaluate


def ssh(command: str) -> Event:
    return Event(
        door=Door.SSH, type=EventType.SSH_COMMAND, payload={"command": command}
    )


def web(path: str, query: str | None = None) -> Event:
    payload = {"method": "GET", "path": path, "status_code": 200}
    if query:
        payload["query"] = query
    return Event(door=Door.WEB, type=EventType.WEB_REQUEST, payload=payload)


# ------------------------------------------------------------ the rule table
def test_rule_ids_are_unique():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))


def test_weights_are_strictly_between_0_and_1():
    assert all(0 < r.weight < 1 for r in RULES)


def test_every_goal_is_a_known_goal():
    assert {r.goal for r in RULES} <= set(GOAL_PRIORITY)


def test_technique_ids_look_like_mitre_ids():
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", r.technique_id) for r in RULES)


def test_every_kind_is_known():
    assert {k for r in RULES for k in r.kinds} <= {"ssh", "web", "auth"}


# --------------------------------------------------------- combining rules
def test_two_rules_for_the_same_goal_combine_as_independent_evidence():
    m = classify("ssh", "whoami; uname -a")  # two reconnaissance rules, 0.5 each
    assert m.goal == "reconnaissance"
    assert m.confidence == pytest.approx(1 - 0.5 * 0.5)
    assert set(m.rule_ids) == {"SSH-REC-USER", "SSH-REC-SYSINFO"}


def test_the_goal_with_the_higher_confidence_wins():
    # "ls" (reconnaissance 0.3) and "backups" (data theft 0.5)
    m = classify("ssh", "ls /var/backups")
    assert m.goal == "data_theft"


def test_a_tie_goes_to_the_priority_order(monkeypatch):
    import re as _re

    fake = (
        rules.Rule(
            "T-REC",
            "T1083",
            "reconnaissance",
            0.5,
            frozenset({"ssh"}),
            _re.compile("x"),
        ),
        rules.Rule(
            "T-CRED",
            "T1552.001",
            "credential_hunting",
            0.5,
            frozenset({"ssh"}),
            _re.compile("x"),
        ),
    )
    monkeypatch.setattr(rules, "RULES", fake)
    assert classify("ssh", "x").goal == "credential_hunting"


def test_the_technique_comes_from_the_strongest_rule_of_the_winning_goal():
    m = classify("ssh", "cat ~/.aws/credentials")
    assert m.technique_id == "T1552.001"
    assert m.confidence == pytest.approx(0.85)


def test_no_match_means_unlabelled():
    m = classify("ssh", "echo hello")
    assert (m.technique_id, m.goal, m.confidence, m.rule_ids) == (
        None,
        "unknown",
        0.0,
        (),
    )
    assert m.labelled is False


# ------------------------------------------------------------ label_event
def test_url_encoded_sql_injection_is_decoded_before_matching():
    label = label_event(web("/customers", "q=%27%20UNION%20SELECT%201,2--"))
    assert label.match.technique_id == "T1190"


def test_the_shown_text_is_the_raw_text_not_the_decoded_text():
    label = label_event(web("/customers", "q=%27%20OR%201=1"))
    assert label.text == "/customers?q=%27%20OR%201=1"


def test_a_failed_ssh_login_label_never_contains_the_password():
    e = Event(
        door=Door.SSH,
        type=EventType.SSH_AUTH_ATTEMPT,
        payload={
            "username": "admin",
            "allowed": False,
            "reason": "x",
            "password": "hunter2",
        },
    )
    label = label_event(e)
    assert label.text == "login attempt as admin"
    assert "hunter2" not in label.text


def test_a_failed_web_login_is_labelled_as_a_login_attempt():
    e = Event(
        door=Door.WEB,
        type=EventType.WEB_REQUEST,
        payload={"method": "POST", "path": "/login", "status_code": 401},
    )
    label = label_event(e)
    assert label.match.technique_id == "T1110.001"


def test_the_shown_text_is_cut_to_the_maximum():
    label = label_event(ssh("echo " + "a" * (MAX_TEXT * 2)))
    assert len(label.text) == MAX_TEXT


@pytest.mark.parametrize(
    "event",
    [
        Event(door=Door.SSH, type=EventType.GATE_DECISION),
        Event(door=Door.SSH, type=EventType.SESSION_STARTED),
        Event(door=Door.INTERNAL, type=EventType.LLM_CALL),
        Event(door=Door.INTERNAL, type=EventType.EVENT_LABELLED),
        Event(
            door=Door.SSH,
            type=EventType.SSH_AUTH_ATTEMPT,
            payload={"username": "deploy", "allowed": True, "reason": "ok"},
        ),
    ],
)
def test_event_types_that_are_not_labelled_return_none(event):
    assert label_event(event) is None


# ------------------------------------------------- attacker text is untrusted
@pytest.mark.parametrize(
    "text",
    [
        "a" * 100_000,
        "select " * 20_000,
        "union " + " " * 50_000 + "select",
        "grep " + "password " * 10_000,
        "' or " * 20_000,
        "\\" * 50_000,
    ],
)
def test_huge_or_nasty_input_is_scanned_quickly(text):
    started = time.perf_counter()
    label_event(ssh(text))
    label_event(web("/customers", text))
    assert time.perf_counter() - started < 1.0


def test_rules_only_scan_the_first_part_of_a_huge_input():
    """Documented limit: padding a command past MAX_MATCH hides the end of it."""
    hidden = "a" * MAX_MATCH + " cat /etc/shadow"
    assert label_event(ssh(hidden)).match.labelled is False
    assert label_event(ssh("cat /etc/shadow")).match.labelled is True


# ------------------------------------------------------ the answer key
def test_the_answer_key_is_big_enough_to_mean_something():
    assert len(KEY) >= 80


def test_goal_accuracy_on_the_answer_key_is_at_least_90_percent():
    assert evaluate()["goal_accuracy"] >= 0.90


def test_technique_is_right_whenever_both_sides_give_a_label():
    assert evaluate()["technique_accuracy"] >= 0.95


def test_harmless_commands_are_never_labelled():
    r = evaluate()
    assert r["per_class"]["none"]["recall"] == 1.0


def test_no_goal_has_a_false_positive_on_the_answer_key():
    r = evaluate()
    for goal in ("credential_hunting", "reconnaissance", "data_theft", "unknown"):
        assert r["per_class"][goal]["fp"] == 0, goal


def test_the_only_disagreements_are_the_known_gaps():
    """A new disagreement means a rule broke, or a new item needs a rule."""
    wrong = evaluate()["wrong"]
    assert all(item.gap for item, _technique, _goal in wrong)
