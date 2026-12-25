"""Unit tests for SeenLedgerReader adapters and freeze-rule enforcement."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from decoy.injector import (
    InMemorySeenLedgerReader,
    SeenLedgerEntry,
    SqliteSeenLedgerReader,
    evaluate_freeze_state,
    is_db_insert_frozen,
    is_file_path_frozen,
    is_web_path_frozen,
)

# Mirrors Security D's observability/db.py schema for seen_ledger and sessions.
_SESSIONS_DB_SCHEMA = """
CREATE TABLE seen_ledger (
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

CREATE TABLE sessions (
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
"""


def test_sqlite_seen_ledger_reader_readonly_and_session_lookup(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "sessions.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(_SESSIONS_DB_SCHEMA)
        conn.execute(
            """
            INSERT INTO sessions (
                session_id, identity_id, door, src_ip, username,
                credential_kind, container_id, started_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "sess-001",
                "id-4a91f20c3b8e1104",
                "ssh",
                "203.0.113.10",
                "deploy",
                "generated",
                "decoy-a1b2c3d4",
                "2026-12-04T09:00:00Z",
            ),
        )
        conn.execute(
            """
            INSERT INTO sessions (
                session_id, identity_id, door, src_ip, username,
                credential_kind, container_id, started_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "sess-001-web",
                "id-4a91f20c3b8e1104",
                "web",
                "203.0.113.10",
                "admin",
                "bait_fixed",
                "decoy-a1b2c3d4",
                "2026-12-04T09:05:00Z",
            ),
        )
        conn.execute(
            """
            INSERT INTO seen_ledger (
                event_id, identity_id, session_id, ts, kind,
                method, path, abs_path, query, status_code, redirect_location
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "evt-1",
                "id-4a91f20c3b8e1104",
                "sess-001",
                "2026-12-04T09:01:00Z",
                "ssh_read",
                None,
                "~/.aws/credentials",
                None,
                None,
                None,
                None,
            ),
        )
        conn.execute(
            """
            INSERT INTO seen_ledger (
                event_id, identity_id, session_id, ts, kind,
                method, path, abs_path, query, status_code, redirect_location
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "evt-2",
                "id-other",
                "sess-002",
                "2026-12-04T09:02:00Z",
                "ssh_read",
                None,
                "/opt/backups/nightly_sync.sh",
                "/opt/backups/nightly_sync.sh",
                None,
                None,
                None,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    with SqliteSeenLedgerReader(db_path) as reader:
        # Latest session defaults to most recently started (web/admin).
        latest_info = reader.get_session_info("id-4a91f20c3b8e1104")
        assert latest_info is not None
        assert latest_info["username"] == "admin"
        assert latest_info["session_id"] == "sess-001-web"

        # Passing session_id fetches the exact SSH session's login_user.
        info = reader.get_session_info("id-4a91f20c3b8e1104", session_id="sess-001")
        assert info is not None
        assert info["username"] == "deploy"
        assert info["login_user"] == "deploy"
        assert info["container_id"] == "decoy-a1b2c3d4"
        assert reader.get_session_info("id-missing") is None
        assert (
            reader.get_session_info("id-4a91f20c3b8e1104", session_id="missing") is None
        )

        # Multi-thread read safety.
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=4) as pool:
            threaded = list(
                pool.map(
                    lambda _: len(reader.list_seen("id-4a91f20c3b8e1104")), range(6)
                )
            )
        assert threaded == [1] * 6

        entries = reader.list_seen("id-4a91f20c3b8e1104")
        assert len(entries) == 1
        assert entries[0].kind == "ssh_read"
        assert entries[0].path == "~/.aws/credentials"
        assert entries[0].abs_path is None

        # Connection must strictly refuse writes.
        with pytest.raises(sqlite3.OperationalError):
            reader._conn.execute(
                "INSERT INTO sessions (session_id) VALUES ('bad-write');"
            )

        freeze = evaluate_freeze_state(entries, login_user=info["login_user"])
        frozen, reason = is_file_path_frozen(freeze, "/home/deploy/.aws/credentials")
        assert frozen is True
        assert reason is not None
        assert is_file_path_frozen(freeze, "/opt/backups/portal.env.bak") == (
            False,
            None,
        )


def test_in_memory_reader_and_file_freeze_variants() -> None:
    reader = InMemorySeenLedgerReader()
    reader.set_session_info(
        "id-01", {"username": "deploy", "container_id": "decoy-11223344"}
    )
    reader.add_entry(
        "id-01",
        SeenLedgerEntry(
            kind="ssh_read",
            path="/home/deploy/HANDOVER.txt",
            abs_path="/home/deploy/HANDOVER.txt",
        ),
    )
    reader.add_entry(
        "id-01",
        SeenLedgerEntry(kind="ssh_read", path="~yadel/.ssh/config", abs_path=None),
    )
    reader.add_entry(
        "id-01",
        SeenLedgerEntry(kind="ssh_read", path="credentials", abs_path=None),
    )
    reader.add_entry(
        "id-01",
        SeenLedgerEntry(
            kind="ssh_listed", path="/opt/backups", abs_path="/opt/backups"
        ),
    )

    info = reader.get_session_info("id-01")
    assert info is not None
    freeze = evaluate_freeze_state(
        reader.list_seen("id-01"), login_user=info["login_user"]
    )

    # Exact seen file is frozen.
    assert is_file_path_frozen(freeze, "/home/deploy/HANDOVER.txt")[0] is True
    # Explicit ~user expansion is frozen.
    assert is_file_path_frozen(freeze, "/home/yadel/.ssh/config")[0] is True
    # Relative read without cwd fails closed via suffix match.
    assert is_file_path_frozen(freeze, "/home/deploy/.aws/credentials")[0] is True
    assert is_file_path_frozen(freeze, "/tmp/credentials")[0] is True
    # Listed directory freezes adding new files inside it.
    assert is_file_path_frozen(freeze, "/opt/backups/new_export.env")[0] is True
    assert is_file_path_frozen(freeze, "/opt/backups/sub/file.txt")[0] is True
    # Unseen path in an unlisted root remains injectable.
    assert is_file_path_frozen(freeze, "/srv/exports/report.csv") == (False, None)
    assert is_file_path_frozen(freeze, "/home/deploy/new_notes.txt") == (False, None)


def test_tilde_and_relative_dir_fail_closed_without_login_user() -> None:
    entries = [
        SeenLedgerEntry(kind="ssh_read", path="~/.aws/credentials", abs_path=None),
        SeenLedgerEntry(kind="ssh_listed", path=".ssh", abs_path=None),
    ]
    freeze = evaluate_freeze_state(entries, login_user=None)

    assert is_file_path_frozen(freeze, "/home/deploy/.aws/credentials")[0] is True
    assert is_file_path_frozen(freeze, "/home/admin/.aws/credentials")[0] is True
    assert is_file_path_frozen(freeze, "/home/deploy/.ssh/bastion_notes.txt")[0] is True
    assert is_file_path_frozen(freeze, "/opt/scripts/check.sh") == (False, None)

    # Listing `.` with unknown login_user fails closed on /home.
    dot_freeze = evaluate_freeze_state(
        [SeenLedgerEntry(kind="ssh_listed", path=".", abs_path=None)],
        login_user=None,
    )
    assert is_file_path_frozen(dot_freeze, "/home/deploy/new_file.txt")[0] is True
    assert is_file_path_frozen(dot_freeze, "/tmp/new_file.txt") == (False, None)


def test_web_redirects_never_freeze_tables_or_paths() -> None:
    entries = [
        SeenLedgerEntry(
            kind="web_page",
            method="GET",
            path="/customers",
            status_code=302,
            redirect_location="/login",
        ),
        SeenLedgerEntry(
            kind="web_page",
            method="GET",
            path="/customers",
            query="q=' OR 1=1--",
            status_code=302,
            redirect_location="/login",
        ),
        SeenLedgerEntry(
            kind="web_page",
            method="GET",
            path="/admin",
            status_code=302,
            redirect_location="/login",
        ),
        SeenLedgerEntry(
            kind="web_page",
            method="GET",
            path="/",
            status_code=200,
        ),
    ]
    freeze = evaluate_freeze_state(entries, login_user="admin")
    assert freeze.whole_datastore_frozen is False
    assert freeze.frozen_db_scopes == ()
    assert freeze.frozen_paths == frozenset()
    for table in ("customers", "orders", "invoices", "api_keys", "audit_log"):
        assert is_db_insert_frozen(freeze, table) == (False, None)


def test_web_list_detail_404_absent_row_slice_and_sqli_whole_datastore() -> None:
    # 1. Plain list view freezes only that table.
    list_freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/customers",
                query="q=Nileweave",
                status_code=200,
            )
        ]
    )
    assert is_db_insert_frozen(list_freeze, "customers")[0] is True
    assert is_db_insert_frozen(list_freeze, "orders") == (False, None)

    # 2. Detail 404 freezes the absent lookup key and the 404 path, not other keys.
    not_found_freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/orders/VSL9999-0001",
                status_code=404,
            ),
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/missing/probe",
                status_code=404,
            ),
        ]
    )
    # Web URL 404s stay in frozen_web_paths and never pollute filesystem frozen_paths.
    assert is_web_path_frozen(not_found_freeze, "/missing/probe")[0] is True
    assert is_web_path_frozen(not_found_freeze, "/orders/VSL9999-0001")[0] is True
    assert "/missing/probe" not in not_found_freeze.frozen_paths
    assert is_file_path_frozen(not_found_freeze, "/missing/probe") == (False, None)
    assert (
        is_db_insert_frozen(
            not_found_freeze, "orders", pk_int=601, unique_key="VSL9999-0001"
        )[0]
        is True
    )
    assert is_db_insert_frozen(
        not_found_freeze, "orders", pk_int=601, unique_key="VSL2612-0901"
    ) == (False, None)

    # 3. Detail 200 with resolved entity_ids freezes only that customer's order slice.
    slice_freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/customers/CUS-0001",
                status_code=200,
            )
        ],
        entity_ids_resolver=lambda _e: {"customer_id": 1, "order_ids": [10, 11]},
    )
    assert (
        is_db_insert_frozen(
            slice_freeze,
            "orders",
            pk_int=601,
            unique_key="VSL2612-0901",
            fk_refs={"customer_id": 1},
        )[0]
        is True
    )
    assert is_db_insert_frozen(
        slice_freeze,
        "orders",
        pk_int=601,
        unique_key="VSL2612-0901",
        fk_refs={"customer_id": 2},
    ) == (False, None)
    # Without entity_ids_resolver, customer_detail fails closed on orders & invoices.
    fail_closed_freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/customers/CUS-0001",
                status_code=200,
            )
        ]
    )
    assert (
        is_db_insert_frozen(fail_closed_freeze, "orders", fk_refs={"customer_id": 2})[0]
        is True
    )
    assert (
        is_db_insert_frozen(fail_closed_freeze, "invoices", fk_refs={"order_id": 99})[0]
        is True
    )

    # 4. SQLi probe on /customers escalates to whole_datastore_frozen.
    sqli_freeze = evaluate_freeze_state(
        [
            SeenLedgerEntry(
                kind="web_page",
                method="GET",
                path="/customers",
                query="q=x' UNION SELECT 1,2,3,4,5,6,7,8 FROM api_keys--",
                status_code=200,
            )
        ]
    )
    assert sqli_freeze.whole_datastore_frozen is True
    for table in ("customers", "orders", "invoices", "api_keys", "audit_log"):
        assert is_db_insert_frozen(sqli_freeze, table)[0] is True
