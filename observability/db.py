"""sessions.db: the SQLite file that Karim's ingest service owns.

One service writes this file (ingest). Everyone else only reads it.
"""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime

from common.events import Event

from .messages import ActionMessage, ProfileMessage
from .seen import SeenItem

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id       TEXT PRIMARY KEY,
    ts             TEXT NOT NULL,
    session_id     TEXT,
    identity_id    TEXT,
    door           TEXT NOT NULL,
    type           TEXT NOT NULL,
    payload        TEXT NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session  ON events(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_identity ON events(identity_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_type     ON events(type, ts);

CREATE TABLE IF NOT EXISTS dead_letters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    raw         TEXT NOT NULL,
    error       TEXT NOT NULL,
    stream      TEXT NOT NULL DEFAULT 'events'
);

CREATE TABLE IF NOT EXISTS seen_ledger (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id          TEXT NOT NULL,
    identity_id       TEXT NOT NULL,
    session_id        TEXT,
    ts                TEXT NOT NULL,
    kind              TEXT NOT NULL,
    method            TEXT,
    path              TEXT NOT NULL,
    abs_path          TEXT,
    query             TEXT,
    status_code       INTEGER,
    redirect_location TEXT
);
CREATE INDEX IF NOT EXISTS idx_seen_identity ON seen_ledger(identity_id, path);

CREATE TABLE IF NOT EXISTS sessions (
    session_id      TEXT PRIMARY KEY,
    identity_id     TEXT,
    door            TEXT,
    src_ip          TEXT,
    username        TEXT,
    credential_kind TEXT,
    container_id    TEXT,
    started_at      TEXT,
    ended_at        TEXT,
    end_reason      TEXT,
    duration_s      INTEGER
);

CREATE TABLE IF NOT EXISTS profiles (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_hash        TEXT NOT NULL UNIQUE,
    session_id      TEXT NOT NULL,
    identity_id     TEXT NOT NULL,
    ts              TEXT NOT NULL,
    goal            TEXT,
    actor_type      TEXT,
    skill_level     TEXT,
    domain          TEXT,
    environment     TEXT,
    confidence      REAL,
    events_seen     INTEGER,
    target_keywords TEXT,
    raw             TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_profiles_session ON profiles(session_id, id);

CREATE TABLE IF NOT EXISTS actions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_hash    TEXT NOT NULL UNIQUE,
    session_id  TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    ts          TEXT NOT NULL,
    action      TEXT,
    severity    TEXT,
    rationale   TEXT,
    raw         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_session ON actions(session_id, id);

CREATE TABLE IF NOT EXISTS honeytokens (
    token_id        TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    path            TEXT,
    door            TEXT,
    session_id      TEXT,
    identity_id     TEXT,
    planted_at      TEXT NOT NULL,
    source_event_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_honeytokens_identity ON honeytokens(identity_id);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    severity        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    title           TEXT NOT NULL,
    detail          TEXT,
    session_id      TEXT,
    identity_id     TEXT,
    token_id        TEXT,
    source_event_id TEXT,
    dedupe_key      TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts      ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);
"""

MAX_RAW_BYTES = 64 * 1024  # a dead letter keeps at most this much of the bad message
MAX_ALERT_TEXT = 300  # alert titles and details can hold attacker text, so they are cut


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")  # readers do not block the writer
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    _migrate(conn)
    conn.commit()
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring a database made by an older version up to date."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(dead_letters)")}
    if "stream" not in columns:  # added in Phase 2
        conn.execute(
            "ALTER TABLE dead_letters ADD COLUMN stream TEXT NOT NULL DEFAULT 'events'"
        )


def utc_iso(moment: datetime) -> str:
    """Every time in the database is UTC, so text comparison orders them correctly."""
    return moment.astimezone(UTC).isoformat()


def _dicts(cur: sqlite3.Cursor) -> list[dict]:
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def query(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict]:
    return _dicts(conn.execute(sql, args))


# ------------------------------------------------------------------ events
def store_event(conn: sqlite3.Connection, event: Event, seen: list[SeenItem]) -> str:
    """Save one event and its ledger rows. Does not commit.

    Returns "stored", or "duplicate" if this event_id was already saved. A duplicate
    adds nothing, so a message that Redis delivers twice is harmless.
    """
    ts = utc_iso(event.ts)
    cur = conn.execute(
        "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)",
        (
            event.event_id,
            ts,
            event.session_id,
            event.identity_id,
            event.door.value,
            event.type.value,
            json.dumps(event.payload, separators=(",", ":")),
            event.schema_version,
        ),
    )
    if cur.rowcount == 0:
        return "duplicate"
    for s in seen:
        conn.execute(
            "INSERT INTO seen_ledger (event_id, identity_id, session_id, ts, kind,"
            " method, path, abs_path, query, status_code, redirect_location)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                event.event_id,
                event.identity_id,
                event.session_id,
                ts,
                s.kind,
                s.method,
                s.path,
                s.abs_path,
                s.query,
                s.status_code,
                s.redirect_location,
            ),
        )
    return "stored"


def store_dead_letter(
    conn: sqlite3.Connection, raw: str, error: str, stream: str = "events"
) -> None:
    """Keep a message that could not be read, so nothing disappears silently."""
    conn.execute(
        "INSERT INTO dead_letters (received_at, raw, error, stream) VALUES (?,?,?,?)",
        (datetime.now(UTC).isoformat(), raw[:MAX_RAW_BYTES], error, stream),
    )


def list_seen(conn: sqlite3.Connection, identity_id: str) -> list[sqlite3.Row]:
    """Everything this attacker identity has been shown, oldest first."""
    conn.row_factory = sqlite3.Row
    return conn.execute(
        "SELECT * FROM seen_ledger WHERE identity_id = ? ORDER BY id", (identity_id,)
    ).fetchall()


def count_events(
    conn: sqlite3.Connection, event_type: str, since: str, until: str
) -> int:
    """How many events of this type happened between two UTC times (inclusive)."""
    return conn.execute(
        "SELECT COUNT(*) FROM events WHERE type = ? AND ts >= ? AND ts <= ?",
        (event_type, since, until),
    ).fetchone()[0]


# ---------------------------------------------------------------- sessions
def record_session_started(conn: sqlite3.Connection, event: Event) -> None:
    p = event.payload
    conn.execute(
        "INSERT OR IGNORE INTO sessions (session_id) VALUES (?)", (event.session_id,)
    )
    conn.execute(
        "UPDATE sessions SET identity_id = COALESCE(?, identity_id), door = ?, src_ip = ?,"
        " username = ?, credential_kind = ?, container_id = ?, started_at = ?"
        " WHERE session_id = ?",
        (
            event.identity_id,
            event.door.value,
            _text(p.get("src_ip")),
            _text(p.get("username")),
            _text(p.get("credential_kind")),
            _text(p.get("container_id")),
            utc_iso(event.ts),
            event.session_id,
        ),
    )


def record_session_ended(conn: sqlite3.Connection, event: Event) -> None:
    p = event.payload
    duration = p.get("duration_s")
    conn.execute(
        "INSERT OR IGNORE INTO sessions (session_id) VALUES (?)", (event.session_id,)
    )
    conn.execute(
        "UPDATE sessions SET identity_id = COALESCE(?, identity_id), ended_at = ?,"
        " end_reason = ?, duration_s = ? WHERE session_id = ?",
        (
            event.identity_id,
            utc_iso(event.ts),
            _text(p.get("reason")),
            duration if isinstance(duration, int) else None,
            event.session_id,
        ),
    )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


# ------------------------------------------------- profiles and actions
def _raw_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def store_profile(conn: sqlite3.Connection, msg: ProfileMessage, raw: str) -> str:
    p = msg.profile
    cur = conn.execute(
        "INSERT OR IGNORE INTO profiles (raw_hash, session_id, identity_id, ts, goal,"
        " actor_type, skill_level, domain, environment, confidence, events_seen,"
        " target_keywords, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            _raw_hash(raw),
            msg.session_id,
            msg.identity_id,
            utc_iso(msg.ts),
            p.goal,
            p.actor_type,
            p.skill_level,
            p.domain,
            p.environment,
            p.confidence,
            p.events_seen,
            json.dumps(p.target_keywords),
            raw,
        ),
    )
    return "stored" if cur.rowcount else "duplicate"


def store_action(conn: sqlite3.Connection, msg: ActionMessage, raw: str) -> str:
    a = msg.proposal
    cur = conn.execute(
        "INSERT OR IGNORE INTO actions (raw_hash, session_id, identity_id, ts, action,"
        " severity, rationale, raw) VALUES (?,?,?,?,?,?,?,?)",
        (
            _raw_hash(raw),
            msg.session_id,
            msg.identity_id,
            utc_iso(msg.ts),
            a.action,
            a.severity,
            a.rationale,
            raw,
        ),
    )
    return "stored" if cur.rowcount else "duplicate"


def raw_hash(raw: str) -> str:
    return _raw_hash(raw)


# -------------------------------------------------------------- honeytokens
def register_honeytoken(
    conn: sqlite3.Connection,
    *,
    token_id: str,
    kind: str,
    path: str | None,
    door: str | None,
    session_id: str | None,
    identity_id: str | None,
    planted_at: str,
    source_event_id: str | None,
) -> bool:
    cur = conn.execute(
        "INSERT OR IGNORE INTO honeytokens (token_id, kind, path, door, session_id,"
        " identity_id, planted_at, source_event_id) VALUES (?,?,?,?,?,?,?,?)",
        (
            token_id,
            kind,
            path,
            door,
            session_id,
            identity_id,
            planted_at,
            source_event_id,
        ),
    )
    return cur.rowcount > 0


def get_honeytoken(conn: sqlite3.Connection, token_id: str) -> dict | None:
    rows = query(conn, "SELECT * FROM honeytokens WHERE token_id = ?", (token_id,))
    return rows[0] if rows else None


def file_honeytokens(conn: sqlite3.Connection, identity_id: str) -> list[dict]:
    """Tokens planted in files or pages for this attacker (not the /.env credential)."""
    return query(
        conn,
        "SELECT * FROM honeytokens WHERE identity_id = ? AND path IS NOT NULL"
        " AND kind != 'generated_credential'",
        (identity_id,),
    )


# ------------------------------------------------------------------- alerts
def store_alert(
    conn: sqlite3.Connection,
    *,
    ts: str,
    severity: str,
    kind: str,
    title: str,
    detail: str | None,
    session_id: str | None,
    identity_id: str | None,
    token_id: str | None,
    source_event_id: str | None,
    dedupe_key: str,
) -> bool:
    """Save an alert. The same dedupe_key is saved once. Returns True if it is new."""
    cur = conn.execute(
        "INSERT OR IGNORE INTO alerts (ts, severity, kind, title, detail, session_id,"
        " identity_id, token_id, source_event_id, dedupe_key) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            ts,
            severity,
            kind,
            title[:MAX_ALERT_TEXT],
            (detail or "")[:MAX_ALERT_TEXT],
            session_id,
            identity_id,
            token_id,
            source_event_id,
            dedupe_key,
        ),
    )
    return cur.rowcount > 0
