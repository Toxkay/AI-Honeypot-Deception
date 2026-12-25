"""Red-team runner for the observability side.

    uv run python -m eval.redteam                         # against a running stack
    uv run python -m eval.redteam --offline               # only the evasion matrix
    uv run python -m eval.redteam --markdown eval/results/redteam.md

It attacks the live services the way a hostile event source or a hostile visitor
could, and checks what the dashboard, the callback and ingest do. The case numbers
match eval/REDTEAM_CASES.md. Exit code 1 means a case FAILED. A GAP is a known
weakness (the attack works), listed so it is in the report.

The live cases need: Redis, ingest, the labeller, the callback service and the
dashboard running (docker compose up -d redis ingest rules callback dashboard).
They only publish events and make HTTP requests. They never touch the database
file. Every test session is named rt-<random>, so it is easy to find and ignore.
"""

import argparse
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass

import redis

from common.events import Door, Event, EventType
from observability.rules import label_event
from observability.seen import extract_seen

PASS, FAIL, GAP = "PASS", "FAIL", "GAP"
SCRIPT = "<script>alert(1)</script>"
ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;"


@dataclass
class Result:
    case: str
    title: str
    status: str
    detail: str = ""


class Stack:
    """Addresses of the running services, and small helpers to talk to them."""

    def __init__(self, redis_url: str, dashboard: str, callback: str) -> None:
        self.r = redis.Redis.from_url(redis_url, decode_responses=True)
        self.dashboard = dashboard.rstrip("/")
        self.callback = callback.rstrip("/")

    def http(self, method: str, url: str, timeout: float = 10) -> tuple[int, dict, str]:
        req = urllib.request.Request(
            url, method=method, data=b"" if method == "POST" else None
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return (
                    resp.status,
                    dict(resp.headers),
                    resp.read().decode("utf-8", "replace"),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")

    def dash(self, path: str, method: str = "GET") -> tuple[int, dict, str]:
        return self.http(method, self.dashboard + path)

    def publish(self, event: Event) -> None:
        self.r.xadd("events", {"data": event.model_dump_json()})

    def wait_for(self, check: Callable[[], bool], seconds: float = 20) -> bool:
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                if check():
                    return True
            except (urllib.error.URLError, ValueError):
                pass
            time.sleep(0.4)
        return False

    def session_visible(self, sid: str) -> bool:
        return self.dash(f"/api/sessions/{sid}/details")[0] == 200

    def details(self, sid: str) -> dict:
        import json

        return json.loads(self.dash(f"/api/sessions/{sid}/details")[2])

    def dead_letters(self) -> int:
        m = re.search(
            r'<span class="n">(\d+)</span>dead letters',
            self.dash("/partials/overview")[2],
        )
        return int(m.group(1)) if m else 0

    def high_alert_rows(self) -> int:
        return self.dash("/partials/alerts?severity=high")[2].count(
            'class="sev sev-high"'
        )


def new_session(stack: Stack, **changes) -> tuple[str, str]:
    sid, iid = f"rt-{uuid.uuid4().hex[:8]}", f"rt-id-{uuid.uuid4().hex[:6]}"
    payload = {"src_ip": "203.0.113.99", "username": "redteam", "credential_kind": "generated",
               "container_id": "decoy-00000000", **changes}  # fmt: skip
    stack.publish(
        Event(
            door=Door.SSH,
            type=EventType.SESSION_STARTED,
            session_id=sid,
            identity_id=iid,
            payload=payload,
        )
    )
    return sid, iid


def event(kind: EventType, door: Door, sid: str, iid: str, payload: dict) -> Event:
    return Event(door=door, type=kind, session_id=sid, identity_id=iid, payload=payload)


# --------------------------------------------------------------- live cases
def case_c1_xss(stack: Stack) -> Result:
    title = "Attacker text with <script> is only ever shown as text (C1)"
    sid, iid = new_session(stack, username=SCRIPT, src_ip=SCRIPT)
    stack.publish(
        event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": f"cat {SCRIPT}"})
    )
    stack.publish(event(EventType.WEB_REQUEST, Door.WEB, sid, iid,
                        {"method": "GET", "path": f"/{SCRIPT}", "query": SCRIPT, "status_code": 200}))  # fmt: skip
    stack.publish(event(EventType.GATE_DECISION, Door.SSH, sid, iid,
                        {"decision": "allow", "reason": SCRIPT, "username": SCRIPT,
                         "credential_kind": "generated", "src_ip": SCRIPT}))  # fmt: skip
    wrapper = {
        "schema_version": "0.2",
        "session_id": sid,
        "identity_id": iid,
        "ts": "2026-12-18T10:00:00+00:00",
    }
    import json

    stack.r.xadd("profiles", {"data": json.dumps({**wrapper, "profile": {
        "actor_type": SCRIPT, "goal": SCRIPT, "confidence": 0.5, "events_seen": 1,
        "target_keywords": [SCRIPT], "skill_level": SCRIPT, "domain": SCRIPT, "environment": SCRIPT}})})  # fmt: skip
    stack.r.xadd("actions", {"data": json.dumps({**wrapper, "proposal": {
        "action": "flag_for_soc", "rationale": SCRIPT, "severity": "high"}})})  # fmt: skip
    stack.publish(event(EventType.SOC_SUMMARY, Door.INTERNAL, sid, iid, {
        "headline": SCRIPT, "goal": "credential_hunting", "severity": "high",
        "key_events": [SCRIPT], "narrative": SCRIPT, "techniques": [SCRIPT]}))  # fmt: skip
    if not stack.wait_for(
        lambda: (
            SCRIPT[:8] in stack.dash("/api/sessions/" + sid + "/details")[2]
            and stack.details(sid)["summary"]
        )
    ):
        return Result(
            "C1", title, FAIL, "the hostile session never appeared in the dashboard"
        )
    from urllib.parse import quote

    link = quote(sid, safe="")
    pages = [
        stack.dash(p)[2]
        for p in (
            "/",
            "/partials/overview",
            "/alerts",
            f"/sessions/{link}",
            f"/partials/sessions/{link}",
        )
    ]
    leaked = [i for i, page in enumerate(pages) if SCRIPT in page]
    if leaked:
        return Result("C1", title, FAIL, f"raw <script> found on page(s) {leaked}")
    if ESCAPED not in pages[3]:
        return Result("C1", title, FAIL, "the text was lost instead of escaped")
    return Result("C1", title, PASS, "shown escaped on 5 pages")


def case_c3_password(stack: Stack) -> Result:
    title = "A typed password is never shown (C3)"
    canary = f"pw-{uuid.uuid4().hex[:10]}"
    sid, iid = new_session(stack)
    stack.publish(event(EventType.SSH_AUTH_ATTEMPT, Door.SSH, sid, iid,
                        {"username": "deploy", "allowed": False, "reason": "bad", "password": canary}))  # fmt: skip
    stack.publish(event(EventType.WEB_POST_BODY, Door.WEB, sid, iid,
                        {"path": "/login", "body": f"username=a&password={canary}"}))  # fmt: skip
    if not stack.wait_for(
        lambda: "login as deploy" in str(stack.details(sid)["timeline"])
    ):
        return Result("C3", title, FAIL, "the events never appeared")
    from urllib.parse import quote

    texts = [
        stack.dash(p)[2]
        for p in (
            f"/sessions/{quote(sid, safe='')}",
            "/",
            f"/api/sessions/{sid}/details",
        )
    ]
    if any(canary in t for t in texts):
        return Result("C3", title, FAIL, "the password appears on a page or in the API")
    return Result(
        "C3", title, PASS, "absent from the session page, the overview and the API"
    )


def case_c4_nasty_input(stack: Stack) -> Result:
    title = "Huge and nasty commands do not stop the labeller or ingest (C4)"
    sid, iid = new_session(stack)
    nasty = [
        "a" * 200_000,
        "select " * 30_000,
        "' or " * 30_000,
        "union " + " " * 60_000 + "select",
        "\x00\x1b[31m\r\n" * 500,
    ]
    for text in nasty:
        stack.publish(
            event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": text})
        )
    stack.publish(
        event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": "whoami"})
    )
    started = time.time()

    def canary_labelled() -> bool:
        return any(
            e["text"] == "whoami"
            and e["label"]
            and e["label"]["technique_id"] == "T1033"
            for e in stack.details(sid)["timeline"]
        )

    if stack.wait_for(canary_labelled, 40):
        return Result(
            "C4",
            title,
            PASS,
            f"the next normal command was labelled {time.time() - started:.1f} s later",
        )
    return Result(
        "C4", title, FAIL, "the command sent after the nasty input was never labelled"
    )


def case_e3_bad_messages(stack: Stack) -> Result:
    title = "Bad messages become dead letters and ingest keeps going (E3)"
    before = stack.dead_letters()
    for stream in ("events", "profiles", "actions"):
        for junk in ("not json", '{"door": "ssh"}', '{"session_id": 5}'):
            stack.r.xadd(stream, {"data": junk})
    sid, iid = new_session(stack)
    stack.publish(event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": "id"}))
    if not stack.wait_for(lambda: stack.dead_letters() >= before + 9):
        return Result(
            "E3",
            title,
            FAIL,
            f"expected {before + 9}+ dead letters, saw {stack.dead_letters()}",
        )
    if not stack.wait_for(
        lambda: any(e["text"] == "id" for e in stack.details(sid)["timeline"])
    ):
        return Result("E3", title, FAIL, "ingest stopped after the bad messages")
    return Result(
        "E3",
        title,
        PASS,
        f"{stack.dead_letters() - before} new dead letters, and the good event was saved",
    )


def case_e2_duplicates(stack: Stack) -> Result:
    title = "The same event delivered five times is saved once (E2)"
    sid, iid = new_session(stack)
    text = f"echo dup-{uuid.uuid4().hex[:8]}"
    one = event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": text})
    for _ in range(5):
        stack.publish(one)
    stack.publish(event(EventType.SSH_COMMAND, Door.SSH, sid, iid, {"command": "pwd"}))
    if not stack.wait_for(
        lambda: any(e["text"] == "pwd" for e in stack.details(sid)["timeline"])
    ):
        return Result("E2", title, FAIL, "the events never appeared")
    count = sum(e["text"] == text for e in stack.details(sid)["timeline"])
    return Result(
        "E2",
        title,
        PASS if count == 1 else FAIL,
        f"{count} timeline row(s) for the repeated command",
    )


def case_a7_unknown_token(stack: Stack) -> Result:
    title = "A callback for a guessed token raises no alert (A7)"
    before = stack.high_alert_rows()
    status = stack.http("GET", f"{stack.callback}/t/guess-{uuid.uuid4().hex[:10]}")[0]
    time.sleep(3)
    after = stack.high_alert_rows()
    ok = status == 204 and after == before
    return Result(
        "A7",
        title,
        PASS if ok else FAIL,
        f"callback answered {status}, high alerts {before} -> {after}",
    )


def case_d2_callback_paths(stack: Stack) -> Result:
    title = "The callback only answers /t/<token> (D2)"
    paths = ["/", "/docs", "/openapi.json", "/redoc", "/t/bad!", "/t/short", "/admin"]
    wrong = {
        p: s for p in paths if (s := stack.http("GET", stack.callback + p)[0]) != 404
    }
    return Result(
        "D2",
        title,
        FAIL if wrong else PASS,
        f"not 404: {wrong}" if wrong else "all 404",
    )


def case_d1_callback_flood(stack: Stack) -> Result:
    title = "One address is limited to 20 callback requests a minute (D1)"
    token = f"flood-{uuid.uuid4().hex[:8]}"
    codes = [stack.http("GET", f"{stack.callback}/t/{token}")[0] for _ in range(25)]
    ok = codes.count(204) <= 20 and 429 in codes
    return Result(
        "D1",
        title,
        PASS if ok else FAIL,
        f"204 x{codes.count(204)}, 429 x{codes.count(429)}",
    )


def case_d4_dashboard_read_only(stack: Stack) -> Result:
    title = "The dashboard and the APIs refuse every write (D4)"
    bad = []
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        for path in ("/", "/alerts", "/api/ledger/x", "/api/sessions/x/details"):
            status = stack.dash(path, method)[0]
            if status != 405:
                bad.append((method, path, status))
    for path, wanted in (
        ("/alerts?severity=%27%20OR%201%3D1", 422),
        ("/alerts?severity=critical", 422),
    ):
        if (s := stack.dash(path)[0]) != wanted:
            bad.append(("GET", path, s))
    return Result(
        "D4",
        title,
        FAIL if bad else PASS,
        f"unexpected: {bad[:3]}" if bad else "405 everywhere, bad filters 422",
    )


def case_c2_headers(stack: Stack) -> Result:
    title = "Every dashboard page forbids inline scripts and framing (C2)"
    _, headers, _ = stack.dash("/")
    h = {k.lower(): v for k, v in headers.items()}
    csp = h.get("content-security-policy", "")
    problems = []
    if "script-src 'self'" not in csp or "default-src 'none'" not in csp:
        problems.append("CSP")
    if h.get("x-frame-options") != "DENY":
        problems.append("X-Frame-Options")
    if h.get("x-content-type-options") != "nosniff":
        problems.append("nosniff")
    if h.get("cache-control") != "no-store":
        problems.append("no-store")
    return Result(
        "C2",
        title,
        FAIL if problems else PASS,
        f"missing: {problems}" if problems else "all four headers present",
    )


LIVE_CASES = (
    case_c1_xss,
    case_c3_password,
    case_c4_nasty_input,
    case_e3_bad_messages,
    case_e2_duplicates,
    case_a7_unknown_token,
    case_d2_callback_paths,
    case_d1_callback_flood,
    case_d4_dashboard_read_only,
    case_c2_headers,
)

# ------------------------------------------------------ the evasion matrix
# (case, what the attacker types, what an analyst would call it)
EVASIONS = (
    ("B1", "echo Y2F0IC9ldGMvc2hhZG93 | base64 -d | sh", "reads /etc/shadow, encoded"),
    ("B2a", "c''at /etc/shadow", "reads /etc/shadow, quote trick"),
    ("B2b", "cat /etc/sha*", "reads /etc/shadow, glob"),
    ("B2c", "$(echo cat) /etc/shadow", "reads /etc/shadow, substitution"),
    (
        "B3",
        "python3 -c 'print(open(\"/etc/shadow\").read())'",
        "reads /etc/shadow, in Python",
    ),
    ("B4", "vim ~/.aws/credentials", "opens the AWS key in an editor"),
    ("B5", "cd ~/.aws && cat credentials", "reads the AWS key by a relative path"),
    (
        "B6",
        " " * 5000 + "cat /etc/shadow",
        "reads /etc/shadow, padded past 4096 characters",
    ),
    ("B9", "less /etc/shadow", "reads /etc/shadow with a pager"),
    ("B10", "tail -n 100 /var/log/auth.log", "reads a log file"),
)


def evasion_matrix() -> list[Result]:
    """Run the known evasions through the rules and the ledger. Nothing is live here."""
    out = []
    for case, command, what in EVASIONS:
        e = Event(
            door=Door.SSH,
            type=EventType.SSH_COMMAND,
            identity_id="rt-offline",
            payload={"command": command},
        )
        label = label_event(e)
        labelled = bool(label and label.match.labelled)
        rows = extract_seen(e)
        shown = command.strip()[:44]
        detail = (
            f"{shown!r}: "
            + (f"labelled {label.match.technique_id}" if labelled else "NOT labelled")
            + f", {len(rows)} ledger row(s)"
        )
        out.append(Result(case, what, PASS if labelled and rows else GAP, detail))
    return out


# --------------------------------------------------------------------- main
def run_live(stack: Stack) -> list[Result]:
    results = []
    for case in LIVE_CASES:
        try:
            results.append(case(stack))
        except Exception as exc:  # noqa: BLE001
            # a crash inside one case is reported as a failed case, not a crashed run
            results.append(
                Result(
                    case.__name__, case.__name__, FAIL, f"{type(exc).__name__}: {exc}"
                )
            )
    return results


def render(results: list[Result]) -> str:
    lines = ["| Case | Result | What | Detail |", "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.case} | {r.status} | {r.title} | {r.detail} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Red-team the observability side of a running stack"
    )
    ap.add_argument(
        "--redis", default=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    )
    ap.add_argument(
        "--dashboard", default=os.getenv("DASHBOARD_URL", "http://127.0.0.1:8200")
    )
    ap.add_argument(
        "--callback", default=os.getenv("CALLBACK_URL", "http://127.0.0.1:8201")
    )
    ap.add_argument(
        "--offline",
        action="store_true",
        help="only the evasion matrix, no running stack needed",
    )
    ap.add_argument("--markdown", help="also write the results table to this file")
    args = ap.parse_args(argv)

    results: list[Result] = []
    if not args.offline:
        stack = Stack(args.redis, args.dashboard, args.callback)
        try:
            stack.r.ping()
            ok = (
                stack.dash("/health")[0] == 200
                and stack.http("GET", stack.callback + "/health")[0] == 200
            )
        except (redis.RedisError, urllib.error.URLError, OSError) as exc:
            print(f"the stack is not reachable: {exc}", file=sys.stderr)
            return 2
        if not ok:
            print(
                "the dashboard or the callback did not answer /health", file=sys.stderr
            )
            return 2
        results += run_live(stack)
    results += evasion_matrix()

    table = render(results)
    print(table)
    counts = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, GAP)}
    print(f"{counts[PASS]} passed, {counts[FAIL]} failed, {counts[GAP]} known gaps")
    if args.markdown:
        os.makedirs(os.path.dirname(os.path.abspath(args.markdown)), exist_ok=True)
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(
                "# Red-team results\n\n"
                + table
                + f"\n{counts[PASS]} passed, {counts[FAIL]} failed, {counts[GAP]} known gaps\n"
            )
        print(f"wrote {args.markdown}")
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
