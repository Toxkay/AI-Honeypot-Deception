"""The demo verifier must pass on a whole story and fail, clearly, when a piece is missing."""

import json

import pytest

from common.events import EventType
from eval import e2e_check
from eval.e2e_check import (
    FAIL,
    PASS,
    SKIP,
    check_session,
    failed,
    latest_sessions,
    main,
)
from observability import db, ingest
from observability.gen_events import attack_scenario
from observability.labeller import label_message


def build(tmp_path, drop=None, mutate=None, labels=True):
    """A database holding one demo story. `drop` removes events of a type, `mutate` edits events."""
    path = str(tmp_path / "sessions.db")
    conn = db.connect(path)
    scenario = attack_scenario()
    for e in scenario.events:
        if drop and e.type.value in drop:
            continue
        if mutate:
            mutate(e)
        ingest.handle_message(conn, {"data": e.model_dump_json()})
        label = label_message({"data": e.model_dump_json()}) if labels else None
        if label is not None:
            ingest.handle_message(conn, {"data": label.model_dump_json()})
    for stream, body in scenario.messages:
        ingest.handle_message(conn, {"data": json.dumps(body)}, stream)
    conn.commit()
    session_id = next(e.session_id for e in scenario.events if e.session_id)
    return path, conn, session_id


def status(results, check):
    return next(r.status for r in results if r.check == check)


def test_the_whole_demo_story_passes(tmp_path):
    _, conn, sid = build(tmp_path)
    results = check_session(conn, sid)
    assert not failed(results), [r for r in results if r.status == FAIL]
    assert [r.status for r in results].count(PASS) >= 10
    assert status(results, "freeze_rule") == SKIP  # honest: not visible in events


def test_strict_mode_wants_a_technique_on_every_command(tmp_path):
    _, conn, sid = build(tmp_path)
    # the demo commands all have techniques, so strict passes too
    assert status(check_session(conn, sid, strict=True), "commands_labelled") == PASS


@pytest.mark.parametrize(
    ("dropped", "check"),
    [
        ("credential_issued", "credential_first"),
        ("container_allocated", "container_after_gate"),
        ("honeytoken_planted", "honeytoken_alert"),
        ("honeytoken_used", "honeytoken_alert"),
        ("soc_summary", "summary_written"),
        ("container_destroyed", "container_destroyed"),
        ("session_started", "lifecycle"),
    ],
)
def test_a_missing_piece_fails_the_matching_check(tmp_path, dropped, check):
    drop = {dropped}
    if check == "honeytoken_alert":  # both the file read and the callback must be gone
        drop = {"honeytoken_planted", "honeytoken_used", "gate_decision"}
    _, conn, sid = build(tmp_path, drop=drop)
    assert status(check_session(conn, sid), check) == FAIL


def test_commands_without_labels_fail(tmp_path):
    _, conn, sid = build(tmp_path, labels=False)
    results = check_session(conn, sid)
    assert status(results, "commands_labelled") == FAIL
    assert "without a label" in next(
        r.detail for r in results if r.check == "commands_labelled"
    )


def test_a_session_with_no_profile_fails(tmp_path):
    path = str(tmp_path / "s.db")
    conn = db.connect(path)
    scenario = attack_scenario()
    for e in scenario.events:
        ingest.handle_message(conn, {"data": e.model_dump_json()})
    conn.commit()
    sid = next(e.session_id for e in scenario.events if e.session_id)
    assert status(check_session(conn, sid), "profile_early") == FAIL


def test_a_profile_that_needed_too_many_events_fails(tmp_path):
    path = str(tmp_path / "s.db")
    conn = db.connect(path)
    scenario = attack_scenario()
    for e in scenario.events:
        ingest.handle_message(conn, {"data": e.model_dump_json()})
    stream, body = scenario.messages[0]
    body["profile"]["events_seen"] = 12
    ingest.handle_message(conn, {"data": json.dumps(body)}, stream)
    conn.commit()
    sid = next(e.session_id for e in scenario.events if e.session_id)
    assert status(check_session(conn, sid), "profile_early") == FAIL


def test_dead_letters_during_the_session_fail(tmp_path):
    _, conn, sid = build(tmp_path)
    ingest.handle_message(conn, {"data": "garbage"})
    conn.commit()
    assert status(check_session(conn, sid), "no_dead_letters") == FAIL


def test_the_container_allocated_before_the_gate_allowed_fails(tmp_path):
    def move_container_first(event):
        if event.type == EventType.CONTAINER_ALLOCATED:
            event.ts = event.ts.replace(year=2020)

    _, conn, sid = build(tmp_path, mutate=move_container_first)
    assert status(check_session(conn, sid), "container_after_gate") == FAIL


def test_a_destroyed_container_without_its_evidence_fails(tmp_path):
    def lose_diff(event):
        if event.type == EventType.CONTAINER_DESTROYED:
            event.payload["diff_saved"] = False

    _, conn, sid = build(tmp_path, mutate=lose_diff)
    assert status(check_session(conn, sid), "container_destroyed") == FAIL


def test_a_running_session_skips_the_end_checks(tmp_path):
    _, conn, sid = build(
        tmp_path, drop={"session_ended", "container_destroyed", "soc_summary"}
    )
    results = check_session(conn, sid)
    for check in ("lifecycle", "summary_written", "container_destroyed"):
        assert status(results, check) == SKIP, check


def test_the_demo_twice_in_a_row(tmp_path):
    path = str(tmp_path / "s.db")
    conn = db.connect(path)
    ids = []
    for _ in range(2):
        scenario = attack_scenario()
        for e in scenario.events:
            ingest.handle_message(conn, {"data": e.model_dump_json()})
            label = label_message({"data": e.model_dump_json()})
            if label is not None:
                ingest.handle_message(conn, {"data": label.model_dump_json()})
        for stream, body in scenario.messages:
            ingest.handle_message(conn, {"data": json.dumps(body)}, stream)
        ids.append(next(e.session_id for e in scenario.events if e.session_id))
    conn.commit()
    assert set(latest_sessions(conn, 2)) == set(ids)
    assert main(["--db", path, "--latest", "2"]) == 0


# ------------------------------------------------------------ the command line
def test_exit_code_and_output(tmp_path, capsys):
    path, _, sid = build(tmp_path)
    assert main(["--db", path, "--session", sid]) == 0
    out = capsys.readouterr().out
    assert f"Session {sid}" in out and "PASS" in out and "-> passed" in out

    second = tmp_path / "second"
    second.mkdir()
    path2, _, sid2 = build(second, drop={"soc_summary"})
    assert main(["--db", path2, "--session", sid2]) == 1
    assert "-> FAILED" in capsys.readouterr().out


def test_json_output_and_errors(tmp_path, capsys):
    path, _, sid = build(tmp_path)
    assert main(["--db", path, "--session", sid, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {r["check"] for r in data[sid]} >= {"credential_first", "summary_written"}
    assert main(["--db", str(tmp_path / "missing.db")]) == 2
    assert main(["--db", path, "--session", "nope"]) == 2
    assert e2e_check.PASS == "PASS"


@pytest.mark.parametrize("missing", ["headline", "goal", "severity", "key_events"])
def test_a_summary_without_a_required_key_fails(tmp_path, missing):
    def break_summary(event):
        if event.type == EventType.SOC_SUMMARY:
            del event.payload[missing]

    _, conn, sid = build(tmp_path, mutate=break_summary)
    results = check_session(conn, sid)
    assert status(results, "summary_written") == FAIL
    assert missing in next(r.detail for r in results if r.check == "summary_written")
