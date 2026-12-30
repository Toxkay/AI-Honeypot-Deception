"""The report tables: right numbers on a known story, and no crash on an empty database."""

import json

import pytest

from common.events import Door, Event, EventType
from eval.report_data import build_report, main, percentile
from eval.test_e2e_check import build
from observability import db, ingest


def llm(task, status, ms, session="s-x"):
    return Event(
        door=Door.INTERNAL, type=EventType.LLM_CALL, session_id=session, identity_id="i-x",
        payload={"task": task, "status": status, "source": "stub", "model_id": "m",
                 "prompt_version": "v1", "latency_ms": ms},
    )  # fmt: skip


def test_the_report_on_the_demo_story(tmp_path):
    _, conn, _ = build(tmp_path)
    for e in (
        llm("profile_update", "ok", 100),
        llm("profile_update", "ok", 300),
        llm("profile_update", "fallback", 900),
    ):
        ingest.handle_message(conn, {"data": e.model_dump_json()})
    conn.commit()
    report = build_report(conn)
    for heading in (
        "Overview",
        "Events by type",
        "Labels",
        "Alerts",
        "Timing",
        "LLM calls",
        "Rules against the answer key",
    ):
        assert f"## {heading}" in report
    assert "| Sessions | 1 |" in report
    assert "| Dead letters | 0 |" in report
    assert "| ssh_command | ssh | 5 |" in report
    assert "T1552.001 | credential_hunting" in report
    assert "| high | honeytoken_used | 2 |" in report
    assert "| profile_update | 3 | 2 | 1 | 0 | 300 | 900 | stub |" in report
    assert "Goal accuracy" in report and "Session length" in report


def test_the_label_table_counts_what_was_labelled(tmp_path):
    _, conn, _ = build(tmp_path)
    report = build_report(conn)
    assert "Labelled:" in report and "Unlabelled (left for the Brain)" in report
    assert "0.75 to 1.00" in report  # the confidence buckets


def test_an_empty_database_gives_a_report_not_a_crash(tmp_path):
    path = str(tmp_path / "empty.db")
    db.connect(path).close()
    from observability.dashboard import open_readonly

    report = build_report(open_readonly(path))
    assert "_No labels._" in report and "_No data._" in report
    assert "| Sessions | 0 |" in report


def test_the_command_line_writes_a_file(tmp_path, capsys):
    path, _, _ = build(tmp_path)
    out = tmp_path / "results" / "report.md"
    assert main(["--db", path, "--out", str(out)]) == 0
    assert out.read_text().startswith("# Data for the report")
    assert main(["--db", str(tmp_path / "missing.db")]) == 2


@pytest.mark.parametrize(
    ("values", "p", "expected"),
    [([1, 2, 3, 4], 50, 2), ([1, 2, 3, 4], 95, 4), ([5], 95, 5)],
)
def test_percentile(values, p, expected):
    assert percentile(values, p) == expected
    assert json.dumps(expected)  # (plain numbers)
