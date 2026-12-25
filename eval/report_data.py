"""Tables for the report, computed from sessions.db.

    uv run python -m eval.report_data --db sessions.db --out eval/results/report-data.md
    docker compose exec dashboard python -m eval.report_data

It reads the database (read-only) and prints Markdown tables you can paste into the
report: what was recorded, how the events were labelled, which alerts fired, how long
things took, how the LLM calls went, and how the rules score against the answer key.
"""

import argparse
import json
import math
import os
import sqlite3
import statistics
import sys
from datetime import datetime

from observability import db
from observability.dashboard import open_readonly
from observability.rules_report import CLASSES, evaluate

BUCKETS = ((0.0, 0.25), (0.25, 0.5), (0.5, 0.75), (0.75, 1.0001))


def _md(headers: list[str], rows: list[list]) -> str:
    if not rows:
        return "_No data._\n"
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _t(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _seconds(start: str | None, end: str | None) -> float | None:
    a, b = _t(start), _t(end)
    return (b - a).total_seconds() if a and b else None


def _stat(values: list[float]) -> str:
    values = [v for v in values if v is not None]
    if not values:
        return "-"
    median, top = (
        round(statistics.median(values), 2) + 0.0,
        round(max(values), 2) + 0.0,
    )  # no "-0.00"
    return f"{median:.2f} / {top:.2f} (n={len(values)})"


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def overview(conn: sqlite3.Connection) -> str:
    row = db.query(
        conn,
        "SELECT COUNT(*) AS events, MIN(ts) AS first, MAX(ts) AS last FROM events",
    )[0]
    sessions = db.query(conn, "SELECT COUNT(*) AS n FROM sessions")[0]["n"]
    identities = db.query(
        conn,
        "SELECT COUNT(DISTINCT identity_id) AS n FROM events WHERE identity_id IS NOT NULL",
    )[0]["n"]
    dead = db.query(conn, "SELECT COUNT(*) AS n FROM dead_letters")[0]["n"]
    return _md(
        ["Measure", "Value"],
        [
            ["Events stored", row["events"]],
            ["First event", row["first"]],
            ["Last event", row["last"]],
            ["Sessions", sessions],
            ["Attacker identities", identities],
            ["Dead letters", dead],
        ],
    )


def events_by_type(conn: sqlite3.Connection) -> str:
    rows = db.query(
        conn,
        "SELECT type, door, COUNT(*) AS n FROM events GROUP BY type, door ORDER BY n DESC",
    )
    return _md(
        ["Event type", "Door", "Count"], [[r["type"], r["door"], r["n"]] for r in rows]
    )


def label_tables(conn: sqlite3.Connection) -> str:
    labels = [
        json.loads(r["payload"])
        for r in db.query(
            conn, "SELECT payload FROM events WHERE type = 'event_labelled'"
        )
    ]
    if not labels:
        return "_No labels._\n"
    labelled = [p for p in labels if p.get("labelled")]
    by_goal: dict[str, int] = {}
    by_technique: dict[tuple, int] = {}
    for p in labelled:
        by_goal[p["goal_hint"]] = by_goal.get(p["goal_hint"], 0) + 1
        key = (p["technique_id"], p["goal_hint"])
        by_technique[key] = by_technique.get(key, 0) + 1
    out = [
        (
            f"Events that went through the rules: {len(labels)}. "
            f"Labelled: {len(labelled)} ({len(labelled) / len(labels):.0%}). "
            f"Unlabelled (left for the Brain): {len(labels) - len(labelled)}.\n"
        ),
        "**By goal**\n",
        _md(
            ["Goal", "Labelled events"],
            sorted(([g, n] for g, n in by_goal.items()), key=lambda r: -r[1]),
        ),
        "**By technique**\n",
        _md(
            ["Technique", "Goal", "Labelled events"],
            [
                [t, g, n]
                for (t, g), n in sorted(by_technique.items(), key=lambda kv: -kv[1])
            ],
        ),
        "**Rule confidence**\n",
        _md(
            ["Confidence", "Labelled events"],
            [
                [
                    f"{lo:.2f} to {min(hi, 1.0):.2f}",
                    sum(lo <= p["rule_confidence"] < hi for p in labelled),
                ]
                for lo, hi in BUCKETS
            ],
        ),
    ]
    return "\n".join(out)


def alert_tables(conn: sqlite3.Connection) -> str:
    rows = db.query(
        conn,
        "SELECT severity, kind, COUNT(*) AS n FROM alerts GROUP BY severity, kind"
        " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, n DESC",
    )
    return _md(
        ["Severity", "Kind", "Alerts"],
        [[r["severity"], r["kind"], r["n"]] for r in rows],
    )


def timing_table(conn: sqlite3.Connection) -> str:
    """Seconds from the start of each session to its first label, profile, alert and summary."""
    first_label, first_profile, first_alert, to_summary, lengths = [], [], [], [], []

    def first(sql: str, args: tuple) -> str | None:
        rows = db.query(conn, sql, args)
        return rows[0]["ts"] if rows and rows[0]["ts"] else None

    for s in db.query(conn, "SELECT * FROM sessions WHERE started_at IS NOT NULL"):
        sid, ident, start = s["session_id"], s["identity_id"], s["started_at"]
        in_scope = "(session_id = ? OR (identity_id = ? AND session_id IS NULL))"
        label = first(
            "SELECT MIN(ts) AS ts FROM events WHERE type = 'event_labelled' AND ts >= ?"
            f" AND {in_scope}",
            (start, sid, ident),
        )
        profile = first(
            "SELECT MIN(ts) AS ts FROM profiles WHERE session_id = ?", (sid,)
        )
        alert = first(
            f"SELECT MIN(ts) AS ts FROM alerts WHERE kind != 'session_started' AND {in_scope}",
            (sid, ident),
        )
        summary = first(
            "SELECT MIN(ts) AS ts FROM events WHERE type = 'soc_summary' AND session_id = ?",
            (sid,),
        )
        first_label.append(_seconds(start, label))
        first_profile.append(_seconds(start, profile))
        first_alert.append(_seconds(start, alert))
        to_summary.append(_seconds(s["ended_at"], summary))
        lengths.append(s["duration_s"])
    return _md(
        ["Measure (seconds)", "Median / max"],
        [
            ["Session start to first label", _stat(first_label)],
            ["Session start to first profile", _stat(first_profile)],
            ["Session start to first alert", _stat(first_alert)],
            ["Session end to SOC summary", _stat(to_summary)],
            ["Session length", _stat([x for x in lengths if x is not None])],
        ],
    )


def llm_table(conn: sqlite3.Connection) -> str:
    calls: dict[str, list[dict]] = {}
    for r in db.query(conn, "SELECT payload FROM events WHERE type = 'llm_call'"):
        p = json.loads(r["payload"])
        calls.setdefault(str(p.get("task")), []).append(p)
    rows = []
    for task, items in sorted(calls.items()):
        status = [c.get("status") for c in items]
        latencies = [
            c["latency_ms"] for c in items if isinstance(c.get("latency_ms"), int)
        ]
        rows.append(
            [
                task,
                len(items),
                status.count("ok"),
                status.count("fallback"),
                status.count("error"),
                f"{statistics.median(latencies):.0f}" if latencies else "-",
                f"{percentile(latencies, 95):.0f}" if latencies else "-",
                ", ".join(sorted({str(c.get("source")) for c in items})),
            ]
        )
    return _md(
        ["Task", "Calls", "ok", "fallback", "error", "Median ms", "p95 ms", "Source"],
        rows,
    )


def rules_table() -> str:
    r = evaluate()
    rows = [
        [
            c,
            m["tp"],
            m["fp"],
            m["fn"],
            f"{m['precision']:.2f}",
            f"{m['recall']:.2f}",
            f"{m['f1']:.2f}",
        ]
        for c, m in ((c, r["per_class"][c]) for c in CLASSES)
    ]
    head = (
        f"Answer key: {r['total']} hand-labelled items. Goal accuracy {r['goal_accuracy']:.1%}. "
        f"Technique accuracy {r['technique_hits']}/{r['technique_total']} = {r['technique_accuracy']:.1%}.\n"
    )
    return (
        head
        + "\n"
        + _md(["Class", "TP", "FP", "FN", "Precision", "Recall", "F1"], rows)
    )


def build_report(conn: sqlite3.Connection) -> str:
    sections = [
        ("Overview", overview(conn)),
        ("Events by type", events_by_type(conn)),
        ("Labels", label_tables(conn)),
        ("Alerts", alert_tables(conn)),
        ("Timing", timing_table(conn)),
        ("LLM calls", llm_table(conn)),
        ("Rules against the answer key", rules_table()),
    ]
    return "# Data for the report\n\n" + "\n".join(
        f"## {name}\n\n{body}" for name, body in sections
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Print report tables from sessions.db")
    ap.add_argument("--db", default=os.getenv("SESSIONS_DB", "sessions.db"))
    ap.add_argument("--out", help="write to this file instead of printing")
    args = ap.parse_args(argv)
    try:
        conn = open_readonly(args.db)
    except (FileNotFoundError, sqlite3.OperationalError):
        print(f"cannot open {args.db}", file=sys.stderr)
        return 2
    report = build_report(conn)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"wrote {args.out}")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
