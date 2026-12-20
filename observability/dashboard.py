"""The SOC dashboard: a read-only web view of sessions.db.

    uv run uvicorn observability.dashboard:app --host 127.0.0.1 --port 8200

Pages:
  /                    overview: counts, live sessions, newest alerts
  /sessions/<id>       one attacker session: profile, alerts, labelled timeline
  /alerts?severity=    all alerts, optionally only low, medium or high

The page parts refresh themselves every 5 seconds with HTMX (plain HTML attributes,
no JavaScript of our own).

Safety rules this file follows:
- It never writes. The database is opened read-only and with query_only on.
- Everything an attacker can influence (commands, paths, usernames, keywords, the
  Brain's rationale) is shown as text. The templates escape it, and the page's
  Content-Security-Policy also forbids inline scripts, so even a missed escape
  could not run.
- Passwords are never shown: the `password` field is dropped, and password values
  in a captured POST body are replaced with ***.
- There is no login. Keep the dashboard on a private network (compose binds it to
  127.0.0.1).
"""

import json
import os
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import jinja2
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from . import db

BASE = Path(__file__).parent
SEVERITIES = ("low", "medium", "high")
HIDDEN_KEYS = {"password", "passwd", "secret", "api_key", "token"}
HIDDEN_TYPES = {
    "container_resources",
    "event_labelled",
}  # too noisy, or merged into their source
MAX_TIMELINE = 500
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

_SENSITIVE = r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key)"
_FORM_VALUE = re.compile(rf"(?i)\b({_SENSITIVE})=([^&\s]*)")
_JSON_VALUE = re.compile(rf'(?i)("{_SENSITIVE}"\s*:\s*)"[^"]*"')


def mask(text: str) -> str:
    """Replace password-like values in a captured body with ***."""
    return _JSON_VALUE.sub(r'\1"***"', _FORM_VALUE.sub(r"\1=***", text))


def summarize(kind: str, p: dict) -> str:
    """One readable line for an event. Plain text: the template escapes it."""

    def g(key: str) -> str:
        return str(p.get(key, ""))

    if kind == "ssh_command":
        text = g("command")
    elif kind == "web_request":
        query = f"?{g('query')}" if p.get("query") else ""
        text = f"{g('method')} {g('path')}{query} -> {g('status_code')}"
    elif kind == "web_post_body":
        text = f"POST {g('path')}: {mask(g('body'))}"
    elif kind == "ssh_auth_attempt":
        verdict = "allowed" if p.get("allowed") else "denied"
        text = f"login as {g('username')}: {verdict} ({g('reason')})"
    elif kind == "gate_decision":
        text = f"{g('decision')}: {g('reason')} ({g('credential_kind') or 'no credential'})"
    else:
        shown = {k: v for k, v in p.items() if k not in HIDDEN_KEYS}
        text = "; ".join(f"{k}={v}" for k, v in shown.items())
    return text[:300]


def short_ts(value: object) -> str:
    return (
        f"{value[:19].replace('T', ' ')} UTC"
        if isinstance(value, str) and value
        else ""
    )


def open_readonly(path: str) -> sqlite3.Connection:
    """Open sessions.db so that it cannot be changed, even by mistake."""
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5, check_same_thread=False)
    conn.execute("PRAGMA query_only = ON")
    return conn


# --------------------------------------------------------------- the data
def overview_data(conn: sqlite3.Connection) -> dict:
    counts = db.query(
        conn,
        "SELECT (SELECT COUNT(*) FROM sessions) AS sessions,"
        " (SELECT COUNT(*) FROM sessions WHERE started_at IS NOT NULL AND ended_at IS NULL) AS live,"
        " (SELECT COUNT(*) FROM events) AS events,"
        " (SELECT COUNT(*) FROM dead_letters) AS dead_letters",
    )[0]
    by_severity = {
        r["severity"]: r["n"]
        for r in db.query(
            conn, "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        )
    }
    sessions = db.query(
        conn,
        "SELECT s.*,"
        " (SELECT goal FROM profiles p WHERE p.session_id = s.session_id ORDER BY id DESC LIMIT 1) AS goal,"
        " (SELECT confidence FROM profiles p WHERE p.session_id = s.session_id ORDER BY id DESC LIMIT 1) AS confidence,"
        " (SELECT COUNT(*) FROM alerts a WHERE a.session_id = s.session_id) AS alert_count"
        " FROM sessions s ORDER BY COALESCE(s.started_at, s.ended_at) DESC LIMIT 25",
    )
    recent = db.query(conn, "SELECT * FROM alerts ORDER BY id DESC LIMIT 15")
    return {
        "counts": counts,
        "severity_counts": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "sessions": sessions,
        "alerts": recent,
    }


def session_data(conn: sqlite3.Connection, session_id: str) -> dict | None:
    rows = db.query(conn, "SELECT * FROM sessions WHERE session_id = ?", (session_id,))
    if not rows:
        return None
    session = rows[0]
    identity = session["identity_id"]
    # Events before the session starts (the /.env fetch) carry the identity but no session.
    scope = "(session_id = ? OR (identity_id = ? AND session_id IS NULL))"
    args = (session_id, identity)

    events = db.query(
        conn,
        f"SELECT event_id, ts, door, type, payload FROM events WHERE {scope}"
        f" AND type NOT IN ('container_resources', 'event_labelled') ORDER BY ts, rowid LIMIT {MAX_TIMELINE}",
        args,
    )
    labels = {}
    for row in db.query(
        conn,
        f"SELECT payload FROM events WHERE type = 'event_labelled' AND {scope}",
        args,
    ):
        label = json.loads(row["payload"])
        labels[label.get("source_event_id")] = label
    timeline = []
    for e in events:
        payload = json.loads(e["payload"])
        timeline.append(
            {
                "ts": e["ts"],
                "type": e["type"],
                "door": e["door"],
                "summary": summarize(e["type"], payload),
                "label": labels.get(e["event_id"]),
            }
        )
    profile = db.query(
        conn,
        "SELECT * FROM profiles WHERE session_id = ? ORDER BY id DESC LIMIT 1",
        (session_id,),
    )
    if profile:
        profile[0]["target_keywords"] = json.loads(
            profile[0]["target_keywords"] or "[]"
        )
    return {
        "session": session,
        "profile": profile[0] if profile else None,
        "actions": db.query(
            conn,
            "SELECT * FROM actions WHERE session_id = ? ORDER BY id DESC LIMIT 10",
            (session_id,),
        ),
        "alerts": db.query(
            conn, f"SELECT * FROM alerts WHERE {scope} ORDER BY id", args
        ),
        "timeline": timeline,
    }


def alerts_data(conn: sqlite3.Connection, severity: str | None) -> list[dict]:
    if severity:
        return db.query(
            conn,
            "SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT 200",
            (severity,),
        )
    return db.query(conn, "SELECT * FROM alerts ORDER BY id DESC LIMIT 200")


# ---------------------------------------------------------------- the app
def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(
        title="Honey Agent SOC dashboard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.db_path = db_path or os.getenv("SESSIONS_DB", "sessions.db")
    app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(BASE / "templates"),
        autoescape=True,  # everything is escaped unless a template says otherwise (none do)
    )
    env.filters["short_ts"] = short_ts
    env.filters["pathseg"] = lambda value: quote(
        str(value), safe=""
    )  # encodes every "/" too
    templates = Jinja2Templates(env=env)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def get_conn(request: Request) -> Iterator[sqlite3.Connection]:
        try:
            conn = open_readonly(request.app.state.db_path)
        except (FileNotFoundError, sqlite3.OperationalError) as exc:
            raise HTTPException(
                status_code=503, detail="The database is not ready yet."
            ) from exc
        try:
            yield conn
        finally:
            conn.close()

    Conn = Annotated[sqlite3.Connection, Depends(get_conn)]

    def page(request: Request, name: str, **context):
        return templates.TemplateResponse(request, name, context)

    def severity_filter(severity: str | None = Query(default=None)) -> str | None:
        if severity is not None and severity not in SEVERITIES:
            raise HTTPException(
                status_code=422, detail="severity must be low, medium or high"
            )
        return severity

    Severity = Annotated[str | None, Depends(severity_filter)]

    def known_session(session_id: str, conn: sqlite3.Connection) -> dict:
        data = session_data(conn, session_id)  # the id is only ever a query parameter
        if data is None:
            raise HTTPException(status_code=404, detail="No such session.")
        return data

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/")
    def overview(request: Request, conn: Conn):
        return page(request, "overview.html", **overview_data(conn))

    @app.get("/partials/overview")
    def overview_partial(request: Request, conn: Conn):
        return page(request, "_overview_body.html", **overview_data(conn))

    @app.get("/sessions/{session_id:path}")
    def session_page(session_id: str, request: Request, conn: Conn):
        return page(request, "session.html", **known_session(session_id, conn))

    @app.get("/partials/sessions/{session_id:path}")
    def session_partial(session_id: str, request: Request, conn: Conn):
        return page(request, "_session_body.html", **known_session(session_id, conn))

    @app.get("/alerts")
    def alerts_page(
        request: Request,
        severity: Severity,
        conn: Conn,
    ):
        return page(
            request,
            "alerts.html",
            severity=severity,
            alerts=alerts_data(conn, severity),
        )

    @app.get("/partials/alerts")
    def alerts_partial(
        request: Request,
        severity: Severity,
        conn: Conn,
    ):
        return page(request, "_alerts_table.html", alerts=alerts_data(conn, severity))

    return app


app = create_app()
