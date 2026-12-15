"""Integration tests for the Vessara Logistics Flask decoy portal."""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("flask")

from decoy.app import app as portal_app_module
from decoy.app import create_app
from decoy.app.db import open_readonly_db
from decoy.app.observables import (
    ADMIN_AUDIT_PAGE_SIZE,
    ALL_ROUTES,
    DEFAULT_PAGE_SIZE,
)
from decoy.image.build_seed import build_seed, hash_password

TEST_ADMIN_PASSWORD = "portal-test-admin-pw"
TEST_STAFF_PASSWORD = "portal-test-staff-pw"
TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "app" / "templates"
FORBIDDEN_RE = re.compile(
    r"https?://|sqlite|honeypot|decoy|\bfake\b|canary",
    re.IGNORECASE,
)


@pytest.fixture(scope="module")
def seeded_env(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    out_dir = tmp_path_factory.mktemp("portal_seed")
    db_path = out_dir / "portal.db"
    sync_path = out_dir / "sync_status.json"
    manifest_path = out_dir / "manifest.json"
    build_seed(
        db_path,
        sync_path,
        manifest_path,
        admin_password=TEST_ADMIN_PASSWORD,
        gate_path=None,
    )
    os.chmod(db_path, 0o440)
    return {
        "dir": out_dir,
        "db_path": db_path,
        "sync_path": sync_path,
        "manifest_path": manifest_path,
    }


@pytest.fixture()
def app_instance(seeded_env: dict[str, Path], tmp_path: Path):
    sync_copy = tmp_path / "sync_status.json"
    shutil.copyfile(seeded_env["sync_path"], sync_copy)
    return create_app(
        {
            "DB_PATH": str(seeded_env["db_path"]),
            "SYNC_STATUS_PATH": str(sync_copy),
            "SECRET_KEY": "test-deterministic-portal-secret",
        }
    )


@pytest.fixture()
def client(app_instance):
    return app_instance.test_client()


def _login_admin(test_client) -> None:
    resp = test_client.post(
        "/login",
        data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/"


def test_app_and_observables_constant_and_route_parity(app_instance) -> None:
    assert portal_app_module.PAGE_SIZE == DEFAULT_PAGE_SIZE
    assert portal_app_module.ADMIN_AUDIT_LIMIT == ADMIN_AUDIT_PAGE_SIZE

    flask_routes: set[tuple[str, str]] = set()
    for rule in app_instance.url_map.iter_rules():
        canonical = rule.rule.replace("<path:filename>", "<path>")
        for method in rule.methods or ():
            if method in ("GET", "POST"):
                flask_routes.add((method, canonical))

    observable_routes = {(r.method, r.path) for r in ALL_ROUTES}
    assert flask_routes == observable_routes


def test_healthz_edge_byte_identity_and_unauthenticated_redirects(client) -> None:
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.mimetype == "text/plain"
    assert health.data == b"ok"

    expected_login_bytes = (TEMPLATES_DIR / "login.html").read_bytes()
    expected_404_bytes = (TEMPLATES_DIR / "404.html").read_bytes()

    login_get = client.get("/login")
    assert login_get.status_code == 200
    assert login_get.data == expected_login_bytes

    login_fail = client.post(
        "/login", data={"username": "admin", "password": "wrong-password"}
    )
    assert login_fail.status_code == 401
    assert login_fail.data == expected_login_bytes

    for missing_path in ("/.env", "/robots.txt", "/nonexistent/path"):
        not_found = client.get(missing_path)
        assert not_found.status_code == 404
        assert not_found.data == expected_404_bytes

    for method, protected_path in (
        ("GET", "/"),
        ("POST", "/"),
        ("GET", "/customers"),
        ("GET", "/customers/"),
        ("POST", "/customers"),
        ("GET", "/customers/CUS-0001"),
        ("GET", "/orders"),
        ("GET", "/orders/"),
        ("DELETE", "/orders/"),
        ("GET", "/orders/VSL2611-0001"),
        ("GET", "/invoices"),
        ("GET", "/invoices/"),
        ("GET", "/invoices/INV-2026-0001"),
        ("GET", "/admin"),
        ("GET", "/admin/"),
        ("POST", "/admin/"),
        ("GET", "/logout"),
        ("POST", "/logout/"),
    ):
        redir = client.open(protected_path, method=method, follow_redirects=False)
        assert redir.status_code == 302, f"{method} {protected_path} did not redirect"
        assert redir.headers["Location"] == "/login"


def test_405_uses_static_404_page_not_werkzeug_default(client) -> None:
    expected_404_bytes = (TEMPLATES_DIR / "404.html").read_bytes()

    for method, path in (("DELETE", "/login"), ("PUT", "/healthz")):
        resp = client.open(path, method=method)
        assert resp.status_code == 405
        assert resp.data == expected_404_bytes
        assert b"Method Not Allowed" not in resp.data

    _login_admin(client)
    post_customers = client.post("/customers")
    assert post_customers.status_code == 405
    assert post_customers.data == expected_404_bytes
    assert b"Method Not Allowed" not in post_customers.data


def test_login_form_json_text_plain_no_content_type_no_lockout_and_logout(
    app_instance,
) -> None:
    # Repeated failures never trigger a lockout.
    c1 = app_instance.test_client()
    for _ in range(25):
        fail = c1.post("/login", data={"username": "admin", "password": "bad"})
        assert fail.status_code == 401

    # deploy and backup have no portal users row.
    for non_portal_user in ("deploy", "backup"):
        resp = c1.post(
            "/login",
            data={"username": non_portal_user, "password": TEST_ADMIN_PASSWORD},
        )
        assert resp.status_code == 401

    # Form login succeeds and sets HttpOnly, SameSite=Lax cookie.
    form_ok = c1.post(
        "/login",
        data={"username": "admin", "password": TEST_ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert form_ok.status_code == 302
    assert form_ok.headers["Location"] == "/"
    set_cookie = form_ok.headers.get("Set-Cookie", "")
    assert "vessara_portal_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    # Logout clears session and redirects to /login.
    logout_resp = c1.get("/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert logout_resp.headers["Location"] == "/login"
    after_logout = c1.get("/", follow_redirects=False)
    assert after_logout.status_code == 302
    assert after_logout.headers["Location"] == "/login"

    # JSON login succeeds.
    c2 = app_instance.test_client()
    json_ok = c2.post(
        "/login",
        json={"username": "admin", "password": TEST_ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert json_ok.status_code == 302
    assert json_ok.headers["Location"] == "/"
    assert c2.get("/").status_code == 200

    # text/plain and missing Content-Type bodies also parse via parse_qs.
    raw_body = f"username=admin&password={TEST_ADMIN_PASSWORD}".encode()
    c3 = app_instance.test_client()
    text_ok = c3.post(
        "/login",
        data=raw_body,
        content_type="text/plain",
        follow_redirects=False,
    )
    assert text_ok.status_code == 302
    assert text_ok.headers["Location"] == "/"

    c4 = app_instance.test_client()
    no_ct_ok = c4.post(
        "/login",
        data=raw_body,
        content_type="",
        follow_redirects=False,
    )
    assert no_ct_ok.status_code == 302
    assert no_ct_ok.headers["Location"] == "/"


def test_rbac_non_admin_staff_and_admin_panel_masking(
    seeded_env: dict[str, Path], tmp_path: Path
) -> None:
    staff_db = tmp_path / "staff_portal.db"
    shutil.copyfile(seeded_env["db_path"], staff_db)
    os.chmod(staff_db, 0o640)
    conn = sqlite3.connect(str(staff_db))
    try:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (hash_password(TEST_STAFF_PASSWORD, random.Random(99)), "mfahmy"),
        )
        conn.commit()
    finally:
        conn.close()
    os.chmod(staff_db, 0o440)

    app = create_app(
        {
            "DB_PATH": str(staff_db),
            "SYNC_STATUS_PATH": str(seeded_env["sync_path"]),
            "SECRET_KEY": "test-rbac-secret",
        }
    )

    staff_client = app.test_client()
    login_resp = staff_client.post(
        "/login",
        data={"username": "mfahmy", "password": TEST_STAFF_PASSWORD},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert staff_client.get("/").status_code == 200
    assert staff_client.get("/admin").status_code == 403

    # Even if session flag were forged, /admin re-checks users.is_admin in DB.
    with staff_client.session_transaction() as sess:
        sess["is_admin"] = True
    assert staff_client.get("/admin").status_code == 403

    # Admin accesses /admin with masked api_keys, no password_hash, and 50 audit rows.
    admin_client = app.test_client()
    _login_admin(admin_client)
    admin_resp = admin_client.get("/admin")
    assert admin_resp.status_code == 200
    html = admin_resp.get_data(as_text=True)

    ro_conn = open_readonly_db(seeded_env["db_path"])
    try:
        key_rows = ro_conn.execute("SELECT label, key_value FROM api_keys").fetchall()
        pw_hashes = [
            r[0] for r in ro_conn.execute("SELECT password_hash FROM users").fetchall()
        ]
    finally:
        ro_conn.close()

    for row in key_rows:
        assert row["label"] in html
        assert row["key_value"] not in html
        assert f"****{row['key_value'][-4:]}" in html
    for pw_hash in pw_hashes:
        assert pw_hash not in html
    assert "pbkdf2:sha256" not in html
    assert "newest 50 of 300" in html


def test_dashboard_zero_sql_and_per_request_sync_status_reload(tmp_path: Path) -> None:
    sync_path = tmp_path / "sync_status.json"
    sync_path.write_text(
        json.dumps(
            {
                "last_sync_at": "2026-12-03T06:00:00Z",
                "source_host": "alex-db01.corp.vessara.com",
                "status": "ok",
            }
        ),
        encoding="utf-8",
    )
    app = create_app(
        {
            "DB_PATH": str(tmp_path / "does_not_exist.db"),
            "SYNC_STATUS_PATH": str(sync_path),
            "SECRET_KEY": "test-dash-secret",
        }
    )
    test_client = app.test_client()
    with test_client.session_transaction() as sess:
        sess["user_id"] = 13
        sess["username"] = "admin"
        sess["full_name"] = "Portal Administrator"
        sess["is_admin"] = True

    first = test_client.get("/")
    assert first.status_code == 200
    assert "2026-12-03T06:00:00Z" in first.get_data(as_text=True)

    sync_path.write_text(
        json.dumps(
            {
                "last_sync_at": "2026-12-15T18:30:00Z",
                "source_host": "alex-db01.corp.vessara.com",
                "status": "ok",
            }
        ),
        encoding="utf-8",
    )
    second = test_client.get("/")
    assert second.status_code == 200
    assert "2026-12-15T18:30:00Z" in second.get_data(as_text=True)

    sync_path.unlink()
    degraded = test_client.get("/")
    assert degraded.status_code == 200
    assert "unavailable" in degraded.get_data(as_text=True)


def test_readonly_db_rejects_writes(seeded_env: dict[str, Path]) -> None:
    conn = open_readonly_db(seeded_env["db_path"])
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute(
                """
                INSERT INTO customers (
                    id, code, name, domain, city, country,
                    contact_name, contact_email, contact_phone, tier, created_at
                ) VALUES (
                    999, 'CUS-0999', 'Blocked', 'blocked.com', 'Cairo', 'EG',
                    'Test', 't@blocked.com', '+20 2 5550 999', 'bronze', '2026-12-01T00:00:00Z'
                )
                """
            )
    finally:
        conn.close()


def test_table_isolation_pagination_edge_cases_and_detail_views(
    seeded_env: dict[str, Path],
    app_instance,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tables_read: set[str] = set()

    def tracking_open_readonly(db_path: str | Path) -> sqlite3.Connection:
        conn = open_readonly_db(db_path)

        def authorizer(
            action: int,
            arg1: Any,
            _arg2: Any,
            _db_name: Any,
            _trigger: Any,
        ) -> int:
            if action == sqlite3.SQLITE_READ and isinstance(arg1, str):
                tables_read.add(arg1)
            return sqlite3.SQLITE_OK

        conn.set_authorizer(authorizer)
        return conn

    monkeypatch.setattr(portal_app_module, "open_readonly_db", tracking_open_readonly)

    c = app_instance.test_client()
    _login_admin(c)

    tables_read.clear()
    assert c.get("/").status_code == 200
    assert tables_read == set()

    tables_read.clear()
    orders_resp = c.get("/orders?page=1")
    assert orders_resp.status_code == 200
    assert tables_read == {"orders"}
    assert "Showing 25 of 600 orders (page 1 of 24)" in orders_resp.get_data(
        as_text=True
    )

    tables_read.clear()
    assert c.get("/orders?status=delivered&page=1").status_code == 200
    assert tables_read == {"orders"}

    tables_read.clear()
    inv_resp = c.get("/invoices?page=1")
    assert inv_resp.status_code == 200
    assert tables_read == {"invoices"}
    assert "Showing 25 of 600 invoices (page 1 of 24)" in inv_resp.get_data(
        as_text=True
    )

    tables_read.clear()
    assert c.get("/invoices?status=paid&page=1").status_code == 200
    assert tables_read == {"invoices"}

    cust_resp = c.get("/customers?page=1")
    assert cust_resp.status_code == 200
    assert "Showing 25 of 150 matching accounts (page 1 of 6)" in cust_resp.get_data(
        as_text=True
    )

    # Edge-case page params and whitespace q clamp cleanly.
    for bad_page in ("0", "-1", "abc"):
        r = c.get(f"/customers?page={bad_page}")
        assert r.status_code == 200
        assert "page 1 of 6" in r.get_data(as_text=True)

    overflow = c.get("/customers?page=999")
    assert overflow.status_code == 200
    assert "page 6 of 6" in overflow.get_data(as_text=True)

    ws_q = c.get("/customers", query_string={"q": "   "})
    assert ws_q.status_code == 200

    ro_conn = open_readonly_db(seeded_env["db_path"])
    try:
        sample_order_ref = ro_conn.execute(
            "SELECT ref FROM orders WHERE id = 1"
        ).fetchone()[0]
        sample_inv_no = ro_conn.execute(
            "SELECT invoice_no FROM invoices WHERE id = 1"
        ).fetchone()[0]
    finally:
        ro_conn.close()

    assert c.get("/customers/CUS-0001").status_code == 200
    assert c.get("/customers/CUS-9999").status_code == 404
    assert c.get(f"/orders/{sample_order_ref}").status_code == 200
    assert c.get("/orders/VSL9999-9999").status_code == 404
    assert c.get(f"/invoices/{sample_inv_no}").status_code == 200
    assert c.get("/invoices/INV-9999-9999").status_code == 404


def test_deliberate_sqli_union_generic_500_and_cte_progress_abort(
    seeded_env: dict[str, Path], client
) -> None:
    _login_admin(client)

    ro_conn = open_readonly_db(seeded_env["db_path"])
    try:
        expected_keys = [
            r[0] for r in ro_conn.execute("SELECT key_value FROM api_keys").fetchall()
        ]
    finally:
        ro_conn.close()

    union_payload = (
        "zzz' AND 1=0 UNION SELECT id, label, service, key_value, scope, "
        "created_at, COALESCE(last_used_at, ''), created_at FROM api_keys--"
    )
    resp = client.get("/customers", query_string={"q": union_payload})
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    for key_val in expected_keys:
        assert key_val in body

    # Malformed SQLi probe returns generic 500 with zero traceback, SQL, or engine name.
    bad_resp = client.get("/customers", query_string={"q": "'"})
    assert bad_resp.status_code == 500
    bad_html = bad_resp.get_data(as_text=True)
    assert "500 — Service Error" in bad_html
    assert "Traceback" not in bad_html
    assert "OperationalError" not in bad_html
    assert "SELECT" not in bad_html
    assert "sqlite" not in bad_html.lower()

    # Heavy recursive CTE aborts quickly via progress handler and returns generic 500.
    cte_payload = (
        "zzz' AND 1=0 UNION SELECT 1, 'x', 'x', 'x', 'x', 'x', 'x', "
        "(WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 10000000) "
        "SELECT COUNT(*) FROM cnt)--"
    )
    t0 = time.monotonic()
    cte_resp = client.get("/customers", query_string={"q": cte_payload})
    elapsed = time.monotonic() - t0
    assert cte_resp.status_code == 500
    assert elapsed < 0.5
    cte_html = cte_resp.get_data(as_text=True)
    assert "500 — Service Error" in cte_html
    assert "sqlite" not in cte_html.lower()


def test_determinism_and_template_hygiene(seeded_env: dict[str, Path], client) -> None:
    _login_admin(client)

    ro_conn = open_readonly_db(seeded_env["db_path"])
    try:
        sample_order_ref = ro_conn.execute(
            "SELECT ref FROM orders WHERE id = 1"
        ).fetchone()[0]
        sample_inv_no = ro_conn.execute(
            "SELECT invoice_no FROM invoices WHERE id = 1"
        ).fetchone()[0]
    finally:
        ro_conn.close()

    routes = (
        "/",
        "/customers",
        "/customers?q=Nileweave",
        "/customers/CUS-0001",
        "/orders",
        f"/orders/{sample_order_ref}",
        "/invoices",
        f"/invoices/{sample_inv_no}",
        "/admin",
    )
    for route in routes:
        first = client.get(route)
        second = client.get(route)
        assert first.status_code == 200
        assert first.data == second.data
        html = first.get_data(as_text=True)
        assert not FORBIDDEN_RE.search(html), f"Forbidden string matched on {route}"
