"""Tests for the deterministic Vessara portal database seeder."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path

import pytest

from decoy.image.build_seed import (
    DEFAULT_COMPANY_PATH,
    verify_password,
)
from decoy.image.build_seed import main as build_seed_main

TEST_ADMIN_PASSWORD = "test-admin-bait-pw"
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@pytest.fixture(scope="module")
def company_spec() -> dict:
    return json.loads(DEFAULT_COMPANY_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def seeded_build(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    out_dir = tmp_path_factory.mktemp("seed_build")
    db_path = out_dir / "portal.db"
    sync_path = out_dir / "sync_status.json"
    manifest_path = out_dir / "manifest.json"
    rc = build_seed_main(
        [
            "--db-path",
            str(db_path),
            "--sync-status-path",
            str(sync_path),
            "--manifest-path",
            str(manifest_path),
            "--admin-password",
            TEST_ADMIN_PASSWORD,
        ]
    )
    assert rc == 0
    return {
        "db_path": db_path,
        "sync_path": sync_path,
        "manifest_path": manifest_path,
    }


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def test_row_counts_explicit_pks_and_foreign_keys(
    seeded_build: dict[str, Path],
) -> None:
    db_path = seeded_build["db_path"]
    expected_counts = {
        "users": 13,
        "customers": 150,
        "orders": 600,
        "invoices": 600,
        "api_keys": 5,
        "audit_log": 300,
    }

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        assert conn.execute("PRAGMA foreign_key_check;").fetchall() == []
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert journal_mode.lower() == "delete"

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table';"
            ).fetchall()
        }
        assert "sqlite_sequence" not in tables

        for table, expected in expected_counts.items():
            ids = [
                row[0]
                for row in conn.execute(
                    f"SELECT id FROM {table} ORDER BY id ASC;"
                ).fetchall()
            ]
            assert len(ids) == expected
            assert ids == list(range(1, expected + 1))

        usernames = {
            row[0]: row[1]
            for row in conn.execute("SELECT username, is_admin FROM users;").fetchall()
        }
        assert "deploy" not in usernames
        assert "backup" not in usernames
        assert usernames["admin"] == 1
        assert sum(usernames.values()) == 1
    finally:
        conn.close()


def test_readonly_open_under_0440(tmp_path: Path) -> None:
    db_path = tmp_path / "portal.db"
    sync_path = tmp_path / "sync_status.json"
    manifest_path = tmp_path / "manifest.json"
    build_seed_main(
        [
            "--db-path",
            str(db_path),
            "--sync-status-path",
            str(sync_path),
            "--manifest-path",
            str(manifest_path),
            "--admin-password",
            TEST_ADMIN_PASSWORD,
        ]
    )
    os.chmod(db_path, 0o440)
    try:
        conn = _open_readonly(db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0] == 150
        finally:
            conn.close()
    finally:
        os.chmod(db_path, 0o640)


def test_anchors_and_generated_customers(
    seeded_build: dict[str, Path],
    company_spec: dict,
) -> None:
    conn = _open_readonly(seeded_build["db_path"])
    try:
        rows = conn.execute("SELECT * FROM customers ORDER BY id ASC;").fetchall()
    finally:
        conn.close()

    anchors = company_spec["customers"]
    for idx, anchor in enumerate(anchors):
        row = rows[idx]
        assert row["id"] == idx + 1
        assert row["code"] == anchor["code"]
        assert row["name"] == anchor["name"]
        assert row["city"] == anchor["city"]
        assert row["country"] == anchor["country"]
        assert row["tier"] == anchor["tier"]

    roots = set(company_spec["generation"]["customer_name"]["roots"])
    sectors = set(company_spec["generation"]["customer_name"]["sectors"])
    names = [row["name"] for row in rows]
    assert len(set(names)) == len(names)
    for row in rows[len(anchors) :]:
        assert row["name"].isascii()
        root, sector = row["name"].split(" ", 1)
        assert root in roots
        assert sector in sectors


def test_vocabulary_and_temporal_consistency(
    seeded_build: dict[str, Path],
    company_spec: dict,
) -> None:
    sync_status = json.loads(seeded_build["sync_path"].read_text(encoding="utf-8"))
    last_sync_at = sync_status["last_sync_at"]
    vocab = company_spec["vocabulary"]

    conn = _open_readonly(seeded_build["db_path"])
    try:
        users = conn.execute("SELECT * FROM users ORDER BY id ASC;").fetchall()
        customers = conn.execute("SELECT * FROM customers ORDER BY id ASC;").fetchall()
        orders = conn.execute("SELECT * FROM orders ORDER BY id ASC;").fetchall()
        invoices = conn.execute("SELECT * FROM invoices ORDER BY id ASC;").fetchall()
        api_keys = conn.execute("SELECT * FROM api_keys ORDER BY id ASC;").fetchall()
        audit_rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC;").fetchall()
    finally:
        conn.close()

    users_by_id = {u["id"]: u for u in users}
    customers_by_id = {c["id"]: c for c in customers}
    orders_by_id = {o["id"]: o for o in orders}

    for u in users:
        assert ISO_UTC_RE.match(u["created_at"])
        assert u["created_at"] <= last_sync_at
        if u["last_login_at"] is not None:
            assert ISO_UTC_RE.match(u["last_login_at"])
            assert u["created_at"] <= u["last_login_at"] <= last_sync_at

    for c in customers:
        assert c["tier"] in vocab["customer_tiers"]
        assert ISO_UTC_RE.match(c["created_at"])
        assert c["created_at"] <= last_sync_at

    for o in orders:
        assert o["status"] in vocab["order_status"]
        assert o["origin_port"] in vocab["ports"]
        assert o["destination_port"] in vocab["ports"]
        assert o["origin_port"] != o["destination_port"]
        assert o["container_type"] in vocab["container_types"]
        assert ISO_UTC_RE.match(o["booked_at"])
        assert ISO_UTC_RE.match(o["eta_at"])
        assert o["booked_at"] <= last_sync_at
        assert o["booked_at"] >= customers_by_id[o["customer_id"]]["created_at"]
        assert o["booked_at"] >= users_by_id[o["created_by"]]["created_at"]
        if o["status"] == "delivered":
            assert o["delivered_at"] is not None
            assert ISO_UTC_RE.match(o["delivered_at"])
            assert o["booked_at"] <= o["delivered_at"] <= last_sync_at
        else:
            assert o["delivered_at"] is None

    for inv in invoices:
        assert inv["status"] in vocab["invoice_status"]
        assert inv["currency"] in vocab["currencies"]
        assert inv["amount_minor"] >= 0
        assert ISO_UTC_RE.match(inv["issued_at"])
        assert ISO_UTC_RE.match(inv["due_at"])
        order = orders_by_id[inv["order_id"]]
        assert order["booked_at"] <= inv["issued_at"] <= last_sync_at
        assert inv["issued_at"] <= inv["due_at"]
        assert not (order["status"] == "cancelled" and inv["status"] == "paid")
        if inv["status"] == "paid":
            assert inv["paid_at"] is not None
            assert ISO_UTC_RE.match(inv["paid_at"])
            assert inv["issued_at"] <= inv["paid_at"] <= last_sync_at
        else:
            assert inv["paid_at"] is None
        if inv["status"] == "overdue":
            assert inv["due_at"] < last_sync_at

    for key in api_keys:
        assert ISO_UTC_RE.match(key["created_at"])
        assert key["created_at"] <= last_sync_at
        if key["last_used_at"] is not None:
            assert ISO_UTC_RE.match(key["last_used_at"])
            assert key["created_at"] <= key["last_used_at"] <= last_sync_at

    for row in audit_rows:
        assert row["action"] in vocab["audit_actions"]
        assert ISO_UTC_RE.match(row["ts"])
        assert row["ts"] <= last_sync_at


def test_monotonic_ids_and_no_audit_time_travel(seeded_build: dict[str, Path]) -> None:
    conn = _open_readonly(seeded_build["db_path"])
    try:
        users = conn.execute("SELECT id, created_at FROM users;").fetchall()
        customers = conn.execute("SELECT code, created_at FROM customers;").fetchall()
        orders = conn.execute(
            "SELECT id, ref, booked_at FROM orders ORDER BY id ASC;"
        ).fetchall()
        invoices = conn.execute(
            "SELECT id, invoice_no, issued_at FROM invoices ORDER BY id ASC;"
        ).fetchall()
        api_keys = conn.execute(
            "SELECT id, label, created_at FROM api_keys ORDER BY id ASC;"
        ).fetchall()
        audit_rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC;").fetchall()
    finally:
        conn.close()

    assert [o["booked_at"] for o in orders] == sorted(o["booked_at"] for o in orders)
    assert [i["issued_at"] for i in invoices] == sorted(
        i["issued_at"] for i in invoices
    )
    assert [k["created_at"] for k in api_keys] == sorted(
        k["created_at"] for k in api_keys
    )
    assert [a["ts"] for a in audit_rows] == sorted(a["ts"] for a in audit_rows)

    user_created = {u["id"]: u["created_at"] for u in users}
    cust_created = {c["code"]: c["created_at"] for c in customers}
    order_booked = {o["ref"]: o["booked_at"] for o in orders}
    invoice_issued = {i["invoice_no"]: i["issued_at"] for i in invoices}
    key_created = {k["label"]: k["created_at"] for k in api_keys}

    for row in audit_rows:
        if row["user_id"] is not None:
            assert row["ts"] >= user_created[row["user_id"]]
        if row["target_type"] == "customer":
            assert row["ts"] >= cust_created[row["target_ref"]]
        elif row["target_type"] == "order":
            assert row["ts"] >= order_booked[row["target_ref"]]
        elif row["target_type"] == "invoice":
            assert row["ts"] >= invoice_issued[row["target_ref"]]
        elif row["target_type"] == "api_key":
            assert row["ts"] >= key_created[row["target_ref"]]


def test_passwords_and_api_key_patterns(
    seeded_build: dict[str, Path],
    company_spec: dict,
) -> None:
    conn = _open_readonly(seeded_build["db_path"])
    try:
        users = conn.execute(
            "SELECT username, is_admin, password_hash FROM users;"
        ).fetchall()
        api_keys = conn.execute("SELECT label, key_value FROM api_keys;").fetchall()
    finally:
        conn.close()

    for user in users:
        if user["username"] == "admin":
            assert user["is_admin"] == 1
            assert verify_password(TEST_ADMIN_PASSWORD, user["password_hash"])
            assert not verify_password("wrong-password", user["password_hash"])
        else:
            assert user["is_admin"] == 0
            assert not verify_password(TEST_ADMIN_PASSWORD, user["password_hash"])
            assert not verify_password("", user["password_hash"])

    patterns = company_spec["patterns"]
    service_formats = {
        svc["label"]: svc["key_format"] for svc in company_spec["services"]
    }
    assert len(api_keys) == len(service_formats)
    for row in api_keys:
        fmt = service_formats[row["label"]]
        assert re.fullmatch(patterns[fmt], row["key_value"])
        if fmt == "aws_key":
            assert row["key_value"].startswith("VSLK")
            assert not row["key_value"].startswith("AKIA")
        else:
            assert row["key_value"].startswith("vsk_live_")


def test_sync_status_manifest_and_byte_identical_rebuilds(
    tmp_path: Path,
    company_spec: dict,
) -> None:
    builds: list[dict[str, Path]] = []
    for name in ("build_a", "build_b"):
        out_dir = tmp_path / name
        db_path = out_dir / "portal.db"
        sync_path = out_dir / "sync_status.json"
        manifest_path = out_dir / "manifest.json"
        rc = build_seed_main(
            [
                "--db-path",
                str(db_path),
                "--sync-status-path",
                str(sync_path),
                "--manifest-path",
                str(manifest_path),
                "--admin-password",
                TEST_ADMIN_PASSWORD,
            ]
        )
        assert rc == 0
        builds.append({"db": db_path, "sync": sync_path, "manifest": manifest_path})

    assert builds[0]["db"].read_bytes() == builds[1]["db"].read_bytes()
    assert builds[0]["sync"].read_bytes() == builds[1]["sync"].read_bytes()
    assert builds[0]["manifest"].read_bytes() == builds[1]["manifest"].read_bytes()

    sync_status = json.loads(builds[0]["sync"].read_text(encoding="utf-8"))
    assert set(sync_status.keys()) == {"last_sync_at", "source_host", "status"}
    assert ISO_UTC_RE.match(sync_status["last_sync_at"])
    assert sync_status["source_host"] == "alex-db01.corp.vessara.com"
    assert sync_status["status"] == "ok"

    manifest = json.loads(builds[0]["manifest"].read_text(encoding="utf-8"))
    assert manifest["schema_version"] == company_spec["schema_version"]
    assert manifest["seed"] == company_spec["seed"]
    assert manifest["last_sync_at"] == sync_status["last_sync_at"]
    assert manifest["counts"] == {
        "users": 13,
        "customers": 150,
        "orders": 600,
        "invoices": 600,
        "api_keys": 5,
        "audit_log": 300,
    }
    assert manifest["max_ids"] == manifest["counts"]
    assert all("password_hash" not in u for u in manifest["users"])
    assert sum(1 for c in manifest["customers"] if c["is_anchor"]) == 12
    assert sum(1 for c in manifest["customers"] if not c["is_anchor"]) == 138
    assert all(
        "key_value" not in k and len(k["key_last4"]) == 4 for k in manifest["api_keys"]
    )
