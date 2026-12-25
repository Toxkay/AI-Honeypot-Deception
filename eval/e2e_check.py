"""Check the demo story end to end, from what sessions.db recorded.

    uv run python -m eval.e2e_check --db sessions.db --latest 1
    docker compose exec dashboard python -m eval.e2e_check --latest 2

It checks the items of the Semester 1 definition of done that can be seen in the
recorded events, for one session or the newest few. Run it after each demo. "The demo
runs twice in a row" means this passes for two sessions in a row.

Exit code 0 means no check failed. A SKIP is not a failure: it means the check does
not apply to that session, or cannot be seen from events (the freeze rule is checked
by the injector's own tests).
"""

import argparse
import json
import os
import sqlite3
import sys
from dataclasses import asdict, dataclass

from observability import db
from observability.dashboard import open_readonly

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"


@dataclass
class Result:
    check: str
    title: str
    status: str
    detail: str = ""


class Story:
    """Everything recorded about one session and its attacker, in time order."""

    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        rows = db.query(
            conn, "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        )
        if not rows:
            raise LookupError(f"no such session: {session_id}")
        self.conn = conn
        self.session = rows[0]
        self.session_id = session_id
        self.identity = self.session["identity_id"]
        scope = "(session_id = ? OR (identity_id = ? AND session_id IS NULL))"
        raw = db.query(
            conn,
            f"SELECT event_id, ts, door, type, session_id, payload FROM events WHERE {scope}"
            " ORDER BY ts, rowid",
            (session_id, self.identity),
        )
        self.events = [{**e, "payload": json.loads(e["payload"])} for e in raw]
        self.labels = {
            e["payload"].get("source_event_id"): e["payload"]
            for e in self.events
            if e["type"] == "event_labelled"
        }

    def of(self, kind: str) -> list[dict]:
        return [e for e in self.events if e["type"] == kind]

    def alerts(self) -> list[dict]:
        return db.query(
            self.conn,
            "SELECT * FROM alerts WHERE session_id = ? OR (identity_id = ? AND session_id IS NULL)",
            (self.session_id, self.identity),
        )


def _check_credential_first(st: Story, strict: bool) -> Result:
    title = "The credential was registered before the /.env file was served"
    issued = st.of("credential_issued")
    served = [
        e
        for e in st.of("web_request")
        if e["payload"].get("path") == "/.env"
        and e["payload"].get("status_code") == 200
    ]
    if not served:
        return Result(
            "credential_first", title, SKIP, "this session did not fetch /.env"
        )
    if not issued:
        return Result(
            "credential_first",
            title,
            FAIL,
            "/.env was served but no credential_issued event exists",
        )
    if issued[0]["ts"] <= served[0]["ts"]:
        return Result(
            "credential_first",
            title,
            PASS,
            f"issued {issued[0]['ts'][11:23]}, served {served[0]['ts'][11:23]}",
        )
    return Result(
        "credential_first",
        title,
        FAIL,
        "credential_issued is later than the /.env response",
    )


def _check_identity_linked(st: Story, strict: bool) -> Result:
    title = "The same credential links the web visit and the SSH visit to one identity"
    if not st.of("credential_issued"):
        return Result(
            "identity_linked", title, SKIP, "no generated credential in this session"
        )
    doors = {e["door"] for e in st.events if e["door"] in ("web", "ssh")}
    if doors >= {"web", "ssh"}:
        return Result(
            "identity_linked",
            title,
            PASS,
            f"identity {st.identity} seen on {sorted(doors)}",
        )
    return Result(
        "identity_linked",
        title,
        FAIL,
        f"identity {st.identity} only seen on {sorted(doors)}",
    )


def _check_container_after_gate(st: Story, strict: bool) -> Result:
    title = "A container was allocated only after the gate allowed the login"
    allocated = st.of("container_allocated")
    if not allocated:
        return Result(
            "container_after_gate", title, FAIL, "no container_allocated event"
        )
    allows = [
        e for e in st.of("gate_decision") if e["payload"].get("decision") == "allow"
    ]
    if not allows:
        return Result(
            "container_after_gate",
            title,
            FAIL,
            "a container exists but the gate never allowed",
        )
    if allows[0]["ts"] <= allocated[0]["ts"]:
        return Result("container_after_gate", title, PASS, "gate allow came first")
    return Result(
        "container_after_gate",
        title,
        FAIL,
        "the container was allocated before the gate allowed",
    )


def _check_commands_labelled(st: Story, strict: bool) -> Result:
    title = "Every command is stored with a label"
    commands = st.of("ssh_command")
    if not commands:
        return Result("commands_labelled", title, FAIL, "the session has no commands")
    missing = [
        c["payload"].get("command", "")[:40]
        for c in commands
        if c["event_id"] not in st.labels
    ]
    if missing:
        return Result(
            "commands_labelled",
            title,
            FAIL,
            f"{len(missing)} without a label, e.g. {missing[0]!r}",
        )
    with_technique = [
        c for c in commands if st.labels[c["event_id"]].get("technique_id")
    ]
    detail = f"{len(commands)} commands, {len(with_technique)} with a MITRE technique"
    if strict and len(with_technique) != len(commands):
        return Result(
            "commands_labelled",
            title,
            FAIL,
            detail + " (strict: every command needs a technique)",
        )
    return Result("commands_labelled", title, PASS, detail)


def _check_profile_early(st: Story, strict: bool) -> Result:
    title = "A profile appeared after 3 to 5 events"
    rows = db.query(
        st.conn,
        "SELECT events_seen, goal, confidence FROM profiles WHERE session_id = ? ORDER BY id LIMIT 1",
        (st.session_id,),
    )
    if not rows:
        return Result("profile_early", title, FAIL, "no profile was stored")
    first = rows[0]
    if first["events_seen"] <= 5:
        return Result(
            "profile_early",
            title,
            PASS,
            f"first profile from {first['events_seen']} events: {first['goal']} ({first['confidence']})",
        )
    return Result(
        "profile_early",
        title,
        FAIL,
        f"the first profile needed {first['events_seen']} events",
    )


def _check_honeytoken_alert(st: Story, strict: bool) -> Result:
    title = "Using a honeytoken raised an alert"
    kinds = [
        a for a in st.alerts() if a["kind"] in ("honeytoken_access", "honeytoken_used")
    ]
    if kinds:
        top = max(kinds, key=lambda a: ("low", "medium", "high").index(a["severity"]))
        return Result(
            "honeytoken_alert",
            title,
            PASS,
            f"{len(kinds)} alert(s), highest {top['severity']}: {top['title']}",
        )
    return Result(
        "honeytoken_alert", title, FAIL, "no honeytoken alert for this attacker"
    )


def _check_lifecycle(st: Story, strict: bool) -> Result:
    title = "The session has a start and an end"
    s = st.session
    if not s["started_at"]:
        return Result("lifecycle", title, FAIL, "no session_started event")
    if not s["ended_at"]:
        return Result("lifecycle", title, SKIP, "the session is still running")
    if s["started_at"] <= s["ended_at"]:
        return Result(
            "lifecycle",
            title,
            PASS,
            f"ended: {s['end_reason']} after {s['duration_s']} s",
        )
    return Result("lifecycle", title, FAIL, "the end is earlier than the start")


def _check_summary(st: Story, strict: bool) -> Result:
    title = "A SOC summary was written at session end"
    if not st.session["ended_at"]:
        return Result("summary_written", title, SKIP, "the session is still running")
    summaries = st.of("soc_summary")
    if not summaries:
        return Result("summary_written", title, FAIL, "no soc_summary event")
    last = summaries[-1]
    if last["ts"] < st.session["ended_at"]:
        return Result(
            "summary_written", title, FAIL, "the summary is older than the session end"
        )
    required = ("headline", "goal", "severity", "key_events")
    missing = [k for k in required if not last["payload"].get(k)]
    if missing:
        return Result(
            "summary_written",
            title,
            FAIL,
            f"the summary is missing: {', '.join(missing)}",
        )
    shown = last["payload"].get("source") or "not stated"
    detail = f"{len(last['payload']['key_events'])} key events, source: {shown}"
    return Result("summary_written", title, PASS, detail)


def _check_destroyed(st: Story, strict: bool) -> Result:
    title = "The container was destroyed with its evidence saved"
    if not st.session["ended_at"]:
        return Result(
            "container_destroyed", title, SKIP, "the session is still running"
        )
    destroyed = st.of("container_destroyed")
    if not destroyed:
        return Result(
            "container_destroyed", title, FAIL, "no container_destroyed event"
        )
    if destroyed[-1]["payload"].get("diff_saved") is True:
        return Result(
            "container_destroyed",
            title,
            PASS,
            f"container {destroyed[-1]['payload'].get('container_id')}, diff saved",
        )
    return Result(
        "container_destroyed",
        title,
        FAIL,
        "the container was destroyed but the overlay diff was not saved",
    )


def _check_ledger(st: Story, strict: bool) -> Result:
    title = "The seen-ledger recorded what the attacker was shown"
    n = db.query(
        st.conn,
        "SELECT COUNT(*) AS n FROM seen_ledger WHERE identity_id = ?",
        (st.identity,),
    )[0]["n"]
    if n:
        return Result("ledger_filled", title, PASS, f"{n} rows")
    return Result("ledger_filled", title, FAIL, "no ledger rows for this attacker")


def _check_freeze(st: Story, strict: bool) -> Result:
    return Result(
        "freeze_rule",
        "Nothing the attacker already saw was changed by an injection",
        SKIP,
        "not visible in events; the injector's freeze tests cover it",
    )


CHECKS = (
    _check_credential_first,
    _check_identity_linked,
    _check_container_after_gate,
    _check_commands_labelled,
    _check_profile_early,
    _check_honeytoken_alert,
    _check_lifecycle,
    _check_summary,
    _check_destroyed,
    _check_ledger,
    _check_freeze,
)


def check_session(
    conn: sqlite3.Connection, session_id: str, strict: bool = False
) -> list[Result]:
    story = Story(conn, session_id)
    results = [check(story, strict) for check in CHECKS]
    since = story.session["started_at"] or ""
    dead = db.query(
        conn, "SELECT COUNT(*) AS n FROM dead_letters WHERE received_at >= ?", (since,)
    )[0]["n"]
    results.append(
        Result(
            "no_dead_letters",
            "No message was rejected while the session ran",
            PASS if dead == 0 else FAIL,
            "0 dead letters"
            if dead == 0
            else f"{dead} dead letters since the session started",
        )
    )
    return results


def latest_sessions(conn: sqlite3.Connection, n: int) -> list[str]:
    rows = db.query(
        conn,
        "SELECT session_id FROM sessions ORDER BY COALESCE(started_at, ended_at) DESC LIMIT ?",
        (n,),
    )
    return [r["session_id"] for r in rows]


def failed(results: list[Result]) -> bool:
    return any(r.status == FAIL for r in results)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check the demo story against sessions.db")
    ap.add_argument("--db", default=os.getenv("SESSIONS_DB", "sessions.db"))
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--session", help="check this session id")
    group.add_argument(
        "--latest", type=int, default=1, help="check the newest N sessions"
    )
    ap.add_argument(
        "--strict", action="store_true", help="every command needs a MITRE technique"
    )
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = ap.parse_args(argv)

    try:
        conn = open_readonly(args.db)
    except (FileNotFoundError, sqlite3.OperationalError):
        print(f"cannot open {args.db}", file=sys.stderr)
        return 2
    ids = [args.session] if args.session else latest_sessions(conn, args.latest)
    if not ids:
        print("no sessions in the database", file=sys.stderr)
        return 2

    bad = False
    report = {}
    for session_id in ids:
        try:
            results = check_session(conn, session_id, args.strict)
        except LookupError as exc:
            print(exc, file=sys.stderr)
            return 2
        report[session_id] = results
        bad = bad or failed(results)
    if args.json:
        print(
            json.dumps({k: [asdict(r) for r in v] for k, v in report.items()}, indent=2)
        )
    else:
        for session_id, results in report.items():
            print(f"\nSession {session_id}")
            for r in results:
                print(
                    f"  {r.status:4}  {r.title}"
                    + (f"  ({r.detail})" if r.detail else "")
                )
            verdict = "FAILED" if failed(results) else "passed"
            counts = {
                s: sum(r.status == s for r in results) for s in (PASS, FAIL, SKIP)
            }
            print(
                f"  -> {verdict}: {counts[PASS]} passed, {counts[FAIL]} failed, {counts[SKIP]} skipped"
            )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
