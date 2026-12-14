"""The generator's events must be accepted by ingest. If they are not, A, B and C
would be testing against events that D's own code rejects."""

import sqlite3

import pytest

from observability import db
from observability.gen_events import SCENARIOS
from observability.ingest import handle_message


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_generated_event_is_accepted_by_ingest(name):
    conn = db.connect(":memory:")
    events = SCENARIOS[name]()
    results = [handle_message(conn, {"data": e.model_dump_json()}) for e in events]
    conn.commit()
    assert results == ["stored"] * len(events)
    assert conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0] == 0


def test_attack_scenario_fills_the_ledger():
    conn = db.connect(":memory:")
    for e in SCENARIOS["attack"]():
        handle_message(conn, {"data": e.model_dump_json()})
    conn.commit()
    conn.row_factory = sqlite3.Row
    paths = {r["path"] for r in conn.execute("SELECT path FROM seen_ledger")}
    assert {"/.env", "/admin", "~/.aws/credentials", "/var/backups"} <= paths


def test_scan_scenario_leaves_the_ledger_empty():
    """Noise from scanners has no identity, so it must not reach any ledger."""
    conn = db.connect(":memory:")
    for e in SCENARIOS["scan"]():
        handle_message(conn, {"data": e.model_dump_json()})
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM seen_ledger").fetchone()[0] == 0
