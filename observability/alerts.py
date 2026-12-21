"""Alerts and honeytokens: what the SOC should look at.

Ingest calls process_event() for every new event, and process_action() for every new
Brain action, inside the same database transaction as the saving. Alerts never end a
session. They only appear on the dashboard.

Severity follows the plan's architecture walk-through:

  low     an interaction started or ended, or a brute-force IP was blocked
  medium  a planted honeytoken file was read, or a generated credential was used on
          the door that issued it, or container capacity was refused more than
          3 times in an hour
  high    a generated credential was used on the OTHER door (the attacker moved
          from one door to the other), or a planted token called back
  (any)   flag_for_soc: the severity the Brain asked for

Honeytokens come from three places:
  - the generated /.env credential: registered from `credential_issued` as
    token `cred-<identity_id>`
  - files the injector plants: registered from `honeytoken_planted`
  - a callback (`honeytoken_used`) says a planted token was used outside the decoy
"""

import posixpath
import re
import sqlite3
from datetime import UTC, timedelta

from common.events import Event, EventType

from . import db
from .messages import ActionMessage
from .seen import SeenItem

TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
CAPACITY_LIMIT = 3  # more than this many refusals in an hour raises an alert
CAPACITY_WINDOW = timedelta(hours=1)


def _s(payload: dict, key: str) -> str:
    value = payload.get(key)
    return value if isinstance(value, str) else ""


def _raise(
    conn: sqlite3.Connection,
    event: Event,
    severity: str,
    kind: str,
    title: str,
    detail: str,
    dedupe_key: str,
    *,
    token_id: str | None = None,
    session_id: str | None = None,
    identity_id: str | None = None,
) -> None:
    db.store_alert(
        conn,
        ts=db.utc_iso(event.ts),
        severity=severity,
        kind=kind,
        title=title,
        detail=detail,
        session_id=session_id if session_id is not None else event.session_id,
        identity_id=identity_id if identity_id is not None else event.identity_id,
        token_id=token_id,
        source_event_id=event.event_id,
        dedupe_key=dedupe_key,
    )


def process_event(conn: sqlite3.Connection, event: Event, seen: list[SeenItem]) -> None:
    """Update the derived tables and raise alerts for one newly saved event."""
    p = event.payload
    kind = event.type

    if kind == EventType.SESSION_STARTED and event.session_id:
        db.record_session_started(conn, event)
        detail = (
            f"{_s(p, 'username')} from {_s(p, 'src_ip')} via {event.door.value}, "
            f"{_s(p, 'credential_kind')} credential"
        )
        _raise(conn, event, "low", "session_started", "Session started", detail,
               f"session_started:{event.session_id}")  # fmt: skip

    elif kind == EventType.SESSION_ENDED and event.session_id:
        db.record_session_ended(conn, event)
        detail = f"{_s(p, 'reason')} after {p.get('duration_s')} s"
        _raise(conn, event, "low", "session_ended", "Session ended", detail,
               f"session_ended:{event.session_id}")  # fmt: skip

    elif kind == EventType.IP_BLOCKED:
        detail = (
            f"{_s(p, 'src_ip')}: {p.get('failures_in_window')} failed logins, "
            f"blocked for {p.get('block_duration_s')} s"
        )
        _raise(conn, event, "low", "ip_blocked", "Brute force blocked", detail,
               f"ip_blocked:{event.event_id}")  # fmt: skip

    elif kind == EventType.CAPACITY_DENIED:
        until = db.utc_iso(event.ts)
        since = db.utc_iso(event.ts - CAPACITY_WINDOW)
        count = db.count_events(conn, "capacity_denied", since, until)
        if count > CAPACITY_LIMIT:
            bucket = event.ts.astimezone(UTC).strftime("%Y%m%d%H")
            _raise(conn, event, "medium", "capacity_exhausted",
                   "Container capacity refused many logins",
                   f"{count} logins refused in the last hour; last reason: {_s(p, 'reason')}",
                   f"capacity_denied:{bucket}")  # fmt: skip

    elif kind == EventType.CREDENTIAL_ISSUED and event.identity_id:
        db.register_honeytoken(
            conn,
            token_id=f"cred-{event.identity_id}",
            kind="generated_credential",
            path="/.env",
            door=event.door.value,
            session_id=None,
            identity_id=event.identity_id,
            planted_at=db.utc_iso(event.ts),
            source_event_id=event.event_id,
        )

    elif kind == EventType.HONEYTOKEN_PLANTED:
        token_id = _s(p, "token_id")
        if TOKEN_ID_RE.match(token_id):
            db.register_honeytoken(
                conn,
                token_id=token_id,
                kind=_s(p, "kind")[:40] or "other",
                path=_s(p, "path")[:500] or None,
                door=None,
                session_id=event.session_id,
                identity_id=event.identity_id,
                planted_at=db.utc_iso(event.ts),
                source_event_id=event.event_id,
            )

    elif kind == EventType.GATE_DECISION:
        _generated_credential_used(conn, event)

    elif kind == EventType.HONEYTOKEN_USED:
        _token_called_back(conn, event)

    _file_honeytokens_read(conn, event, seen)


def _generated_credential_used(conn: sqlite3.Connection, event: Event) -> None:
    p = event.payload
    if p.get("decision") != "allow" or p.get("credential_kind") != "generated":
        return
    if not event.identity_id:
        return
    token_id = f"cred-{event.identity_id}"
    token = db.get_honeytoken(conn, token_id)
    issued_on = token["door"] if token else None
    door = event.door.value
    across = issued_on is not None and issued_on != door
    detail = f"{_s(p, 'username')} from {_s(p, 'src_ip')}"
    if across:
        _raise(conn, event, "high", "honeytoken_used",
               f"Generated credential used across doors ({issued_on} to {door})", detail,
               f"honeytoken_used:{token_id}:{door}", token_id=token_id)  # fmt: skip
    else:
        _raise(conn, event, "medium", "honeytoken_used",
               f"Generated credential used on {door}", detail,
               f"honeytoken_used:{token_id}:{door}", token_id=token_id)  # fmt: skip


def _token_called_back(conn: sqlite3.Connection, event: Event) -> None:
    p = event.payload
    token_id = _s(p, "token_id")
    token = db.get_honeytoken(conn, token_id)
    if token is None:
        return  # an unknown token: random scanners hit callback URLs, so no alert
    detail = f"called back from {_s(p, 'src_ip')} ({_s(p, 'user_agent')[:100]})"
    _raise(conn, event, "high", "honeytoken_used",
           f"Honeytoken used outside the decoy: {token['kind']}", detail,
           f"honeytoken_callback:{token_id}:{_s(p, 'src_ip')}",
           token_id=token_id, session_id=token["session_id"],
           identity_id=token["identity_id"])  # fmt: skip


def _file_honeytokens_read(
    conn: sqlite3.Connection, event: Event, seen: list[SeenItem]
) -> None:
    if not seen or not event.identity_id:
        return
    tokens = db.file_honeytokens(conn, event.identity_id)
    if not tokens:
        return
    for item in seen:
        if item.kind == "ssh_read" or (
            item.kind == "web_page" and item.status_code == 200
        ):
            for token in tokens:
                if path_matches(token["path"], item):
                    _raise(conn, event, "medium", "honeytoken_access",
                           f"Honeytoken file read: {token['path']}",
                           f"{token['kind']} token {token['token_id']} was opened",
                           f"honeytoken_access:{token['token_id']}",
                           token_id=token["token_id"])  # fmt: skip


def path_matches(token_path: str, item: SeenItem) -> bool:
    """Does this ledger row point at the file the token was planted in?

    The ledger keeps a path as the attacker typed it, with a full path only when it
    could be worked out. So a `~/x` or a relative path is matched by its ending. That
    can match a similar path elsewhere, which is the safe direction: a few extra
    medium alerts are better than a missed token.
    """
    token = posixpath.normpath(token_path)
    if item.abs_path is not None:
        return posixpath.normpath(item.abs_path) == token
    typed = item.path
    if typed.startswith("/"):
        return posixpath.normpath(typed) == token
    rest = typed.removeprefix("~/")
    if rest in ("", ".", "~"):
        return False
    rest = posixpath.normpath(rest)
    return rest != "." and token.endswith("/" + rest.lstrip("/"))


def process_action(conn: sqlite3.Connection, msg: ActionMessage, raw: str) -> None:
    """A flag_for_soc action from the Brain becomes an alert with the severity it asked for."""
    a = msg.proposal
    if a.action != "flag_for_soc" or a.severity is None:
        return
    db.store_alert(
        conn,
        ts=db.utc_iso(msg.ts),
        severity=a.severity,
        kind="brain_flag",
        title="The Brain flagged this session",
        detail=a.rationale,
        session_id=msg.session_id,
        identity_id=msg.identity_id,
        token_id=None,
        source_event_id=None,
        dedupe_key=f"flag_for_soc:{db.raw_hash(raw)}",
    )
