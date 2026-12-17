"""The database layer: schema, upgrade of an older file, and time handling."""

import sqlite3
from datetime import UTC, datetime, timedelta, timezone

from observability import db

OLD_DEAD_LETTERS = """
CREATE TABLE dead_letters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    raw         TEXT NOT NULL,
    error       TEXT NOT NULL
);
"""


def tables(conn) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    return {r[0] for r in rows}


def test_connect_creates_every_table_and_can_run_twice(tmp_path):
    path = str(tmp_path / "s.db")
    db.connect(path).close()
    conn = db.connect(path)
    wanted = {
        "events", "dead_letters", "seen_ledger", "sessions",
        "profiles", "actions", "honeytokens", "alerts",
    }  # fmt: skip
    assert wanted <= tables(conn)


def test_a_file_database_uses_wal_mode(tmp_path):
    conn = db.connect(str(tmp_path / "s.db"))
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_a_database_made_by_phase_1_is_upgraded_without_losing_data(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.executescript(OLD_DEAD_LETTERS)
    old.execute(
        "INSERT INTO dead_letters (received_at, raw, error) VALUES ('t', 'raw', 'err')"
    )
    old.commit()
    old.close()

    conn = db.connect(path)
    [row] = db.query(conn, "SELECT * FROM dead_letters")
    assert (row["raw"], row["error"], row["stream"]) == ("raw", "err", "events")
    db.store_dead_letter(conn, "x", "y", "profiles")  # the new column works
    assert (
        db.query(conn, "SELECT stream FROM dead_letters ORDER BY id")[-1]["stream"]
        == "profiles"
    )


def test_times_are_stored_in_utc():
    plus_five = datetime(2026, 12, 15, 15, 0, tzinfo=timezone(timedelta(hours=5)))
    assert db.utc_iso(plus_five) == "2026-12-15T10:00:00+00:00"
    assert (
        db.utc_iso(datetime(2026, 12, 15, 10, 0, tzinfo=UTC))
        == "2026-12-15T10:00:00+00:00"
    )


def test_a_dead_letter_keeps_only_the_first_64_kib(tmp_path):
    conn = db.connect(":memory:")
    db.store_dead_letter(conn, "x" * (db.MAX_RAW_BYTES * 2), "too big")
    [row] = db.query(conn, "SELECT length(raw) AS n FROM dead_letters")
    assert row["n"] == db.MAX_RAW_BYTES


def test_the_same_alert_key_is_saved_once():
    conn = db.connect(":memory:")
    args = {
        "ts": "t", "severity": "low", "kind": "k", "title": "t", "detail": "d",
        "session_id": None, "identity_id": None, "token_id": None,
        "source_event_id": None, "dedupe_key": "same",
    }  # fmt: skip
    assert db.store_alert(conn, **args) is True
    assert db.store_alert(conn, **args) is False
