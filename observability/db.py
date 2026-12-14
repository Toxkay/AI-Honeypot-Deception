"""sessions.db: the SQLite file that Karim's ingest service owns.

One service writes this file (ingest). Everyone else only reads it.
"""

import json
import sqlite3
from datetime import UTC, datetime

from common.events import Event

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

CREATE TABLE IF NOT EXISTS dead_letters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    raw         TEXT NOT NULL,
    error       TEXT NOT NULL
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
"""

MAX_RAW_BYTES = 64 * 1024  # a dead letter keeps at most this much of the bad message


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")  # readers do not block the writer
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def store_event(conn: sqlite3.Connection, event: Event, seen: list[SeenItem]) -> str:
    """Save one event and its ledger rows. Does not commit.

    Returns "stored", or "duplicate" if this event_id was already saved. A duplicate
    adds nothing, so a message that Redis delivers twice is harmless.
    """
    cur = conn.execute(
        "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)",
        (
            event.event_id,
            event.ts.isoformat(),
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
                event.ts.isoformat(),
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


def store_dead_letter(conn: sqlite3.Connection, raw: str, error: str) -> None:
    """Keep a message that could not be read, so nothing disappears silently."""
    conn.execute(
        "INSERT INTO dead_letters (received_at, raw, error) VALUES (?,?,?)",
        (datetime.now(UTC).isoformat(), raw[:MAX_RAW_BYTES], error),
    )


def list_seen(conn: sqlite3.Connection, identity_id: str) -> list[sqlite3.Row]:
    """Everything this attacker identity has been shown, oldest first."""
    conn.row_factory = sqlite3.Row
    return conn.execute(
        "SELECT * FROM seen_ledger WHERE identity_id = ? ORDER BY id", (identity_id,)
    ).fetchall()
