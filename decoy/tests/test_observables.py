"""Tests for route observable metadata, freeze-unit resolution, and source hygiene."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from decoy.app.observables import (
    ADMIN_AUDIT_PAGE_SIZE,
    DEFAULT_PAGE_SIZE,
    PAGE_ROUTES,
    ROUTES_BY_NAME,
    WEB_PAGE_PATHS,
    FreezeUnit,
    is_plain_customer_query,
    match_route,
    resolve_observation,
)

APP_DIR = Path(__file__).resolve().parents[1] / "app"
SHIPPED_PY_FILES = ("__init__.py", "app.py", "db.py", "wsgi.py")
SHIPPED_FORBIDDEN_RE = re.compile(
    r"decoy|honeypot|flaw|\bsqli\b|\bfake\b|canary|freeze",
    re.IGNORECASE,
)


def test_shipped_runtime_python_source_hygiene() -> None:
    """Ensure shipped /opt/portal Python sources contain no telltale terms."""
    for filename in SHIPPED_PY_FILES:
        source = (APP_DIR / filename).read_text(encoding="utf-8")
        match = SHIPPED_FORBIDDEN_RE.search(source)
        assert match is None, f"Forbidden term {match.group(0)!r} found in {filename}"


def test_exact_nine_page_routes_match_routes_md() -> None:
    assert len(PAGE_ROUTES) == 9
    assert WEB_PAGE_PATHS == (
        "/login",
        "/",
        "/customers",
        "/customers/<code>",
        "/orders",
        "/orders/<ref>",
        "/invoices",
        "/invoices/<invoice_no>",
        "/admin",
    )

    expected = {
        "login_get": {
            "method": "GET",
            "path": "/login",
            "auth_required": False,
            "admin_required": False,
            "tables": (),
            "scope": None,
            "projection": None,
            "aggregates": False,
            "paginated": False,
            "page_size": None,
            "sort": None,
            "bounded": True,
            "injectable": False,
        },
        "dashboard": {
            "method": "GET",
            "path": "/",
            "auth_required": True,
            "admin_required": False,
            "tables": (),
            "scope": None,
            "projection": None,
            "aggregates": False,
            "paginated": False,
            "page_size": None,
            "sort": None,
            "bounded": True,
            "injectable": False,
        },
        "customers_list": {
            "method": "GET",
            "path": "/customers",
            "auth_required": True,
            "admin_required": False,
            "tables": ("customers",),
            "scope": "table",
            "projection": "partial",
            "aggregates": True,
            "paginated": True,
            "page_size": DEFAULT_PAGE_SIZE,
            "sort": "name ASC, id ASC",
            "bounded": False,
            "injectable": True,
        },
        "customer_detail": {
            "method": "GET",
            "path": "/customers/<code>",
            "auth_required": True,
            "admin_required": False,
            "tables": ("customers", "orders", "invoices"),
            "scope": ("customers:code", "orders:customer_id", "invoices:order_id"),
            "projection": "single_row",
            "aggregates": True,
            "paginated": False,
            "page_size": None,
            "sort": "booked_at DESC, id DESC; issued_at DESC, id DESC",
            "bounded": True,
            "injectable": False,
        },
        "orders_list": {
            "method": "GET",
            "path": "/orders",
            "auth_required": True,
            "admin_required": False,
            "tables": ("orders",),
            "scope": "table",
            "projection": "partial",
            "aggregates": True,
            "paginated": True,
            "page_size": DEFAULT_PAGE_SIZE,
            "sort": "booked_at DESC, id DESC",
            "bounded": False,
            "injectable": False,
        },
        "order_detail": {
            "method": "GET",
            "path": "/orders/<ref>",
            "auth_required": True,
            "admin_required": False,
            "tables": ("orders", "customers"),
            "scope": "single_row",
            "projection": "single_row",
            "aggregates": False,
            "paginated": False,
            "page_size": None,
            "sort": None,
            "bounded": True,
            "injectable": False,
        },
        "invoices_list": {
            "method": "GET",
            "path": "/invoices",
            "auth_required": True,
            "admin_required": False,
            "tables": ("invoices",),
            "scope": "table",
            "projection": "partial",
            "aggregates": True,
            "paginated": True,
            "page_size": DEFAULT_PAGE_SIZE,
            "sort": "issued_at DESC, id DESC",
            "bounded": False,
            "injectable": False,
        },
        "invoice_detail": {
            "method": "GET",
            "path": "/invoices/<invoice_no>",
            "auth_required": True,
            "admin_required": False,
            "tables": ("invoices", "orders", "customers"),
            "scope": "single_row",
            "projection": "single_row",
            "aggregates": False,
            "paginated": False,
            "page_size": None,
            "sort": None,
            "bounded": True,
            "injectable": False,
        },
        "admin_panel": {
            "method": "GET",
            "path": "/admin",
            "auth_required": True,
            "admin_required": True,
            "tables": ("users", "api_keys", "audit_log"),
            "scope": "table",
            "projection": "masked",
            "aggregates": True,
            "paginated": True,
            "page_size": ADMIN_AUDIT_PAGE_SIZE,
            "sort": "ts DESC, id DESC",
            "bounded": False,
            "injectable": False,
        },
    }

    for name, attrs in expected.items():
        spec = ROUTES_BY_NAME[name]
        for field, value in attrs.items():
            assert getattr(spec, field) == value, f"{name}.{field} mismatch"


@pytest.mark.parametrize(
    "plain_q",
    [
        "",
        "   ",
        "Nileweave",
        "CUS-0001",
        "Alexandria",
        "Home Goods",
        "Nileweave Textiles",
    ],
)
def test_plain_customer_queries_freeze_only_customers_table(plain_q: str) -> None:
    assert is_plain_customer_query(plain_q)
    obs = resolve_observation(
        "GET", "/customers", query=f"q={plain_q}", status_code=200
    )
    assert obs.route_name == "customers_list"
    assert not obs.freeze_whole_datastore
    assert obs.freeze_units == (FreezeUnit.for_table("customers"),)


@pytest.mark.parametrize(
    "sqli_q",
    [
        "' OR 1=1--",
        "' OR '1'='1",
        "x' UNION SELECT 1,label,service,key_value,scope,created_at,last_used_at,created_at FROM api_keys--",
        "UNION SELECT * FROM users",
        "Nileweave; SELECT 1",
        "1 OR 1=1",
        "'",
    ],
)
def test_sqli_customer_queries_escalate_to_whole_datastore_freeze(sqli_q: str) -> None:
    assert not is_plain_customer_query(sqli_q)
    for status in (200, 500):
        obs = resolve_observation(
            "GET", "/customers", query=f"q={sqli_q}", status_code=status
        )
        assert obs.route_name == "customers_list"
        assert obs.freeze_whole_datastore is True
        assert obs.freeze_units == (FreezeUnit.whole_datastore(),)


def test_question_prefixed_query_duplicate_q_and_decoded_hash_path() -> None:
    plain_prefixed = resolve_observation(
        "GET", "/customers", query="?q=Nileweave&page=2", status_code=200
    )
    assert not plain_prefixed.freeze_whole_datastore
    assert plain_prefixed.freeze_units == (FreezeUnit.for_table("customers"),)

    sqli_prefixed = resolve_observation(
        "GET", "/customers", query="?q=' OR 1=1--", status_code=200
    )
    assert sqli_prefixed.freeze_whole_datastore is True
    assert sqli_prefixed.freeze_units == (FreezeUnit.whole_datastore(),)

    dup_q = resolve_observation(
        "GET", "/customers", query="q=Nileweave&q=' OR 1=1--", status_code=200
    )
    assert dup_q.freeze_whole_datastore is True
    assert dup_q.freeze_units == (FreezeUnit.whole_datastore(),)

    # Decoded path containing '#' must not be truncated by urlsplit.
    hash_path_404 = resolve_observation(
        "GET", "/customers/CUS#01", query="", status_code=404
    )
    assert hash_path_404.route_name == "customer_detail"
    assert hash_path_404.freeze_units == (
        FreezeUnit.for_absent_row("customers", "code", "CUS#01"),
    )


def test_authenticated_detail_and_list_freeze_units() -> None:
    dash = resolve_observation("GET", "/", status_code=200)
    assert dash.freeze_units == ()

    cust = resolve_observation(
        "GET",
        "/customers/CUS-0001",
        status_code=200,
        entity_ids={"customer_id": 1, "order_ids": (10, 22)},
    )
    assert cust.freeze_units == (
        FreezeUnit.for_row("customers", "code", "CUS-0001"),
        FreezeUnit.for_slice("orders", "customer_id", 1),
        FreezeUnit.for_slice("invoices", "order_id", 10),
        FreezeUnit.for_slice("invoices", "order_id", 22),
    )

    # When customer_id is known but order_ids is omitted, fail closed on invoices.
    cust_no_orders_list = resolve_observation(
        "GET",
        "/customers/CUS-0001",
        status_code=200,
        entity_ids={"customer_id": 1},
    )
    assert cust_no_orders_list.freeze_units == (
        FreezeUnit.for_row("customers", "code", "CUS-0001"),
        FreezeUnit.for_slice("orders", "customer_id", 1),
        FreezeUnit.for_table("invoices"),
    )

    orders = resolve_observation(
        "GET", "/orders", query="status=delivered", status_code=200
    )
    assert orders.freeze_units == (FreezeUnit.for_table("orders"),)

    order_detail = resolve_observation(
        "GET", "/orders/VSL2611-0001", status_code=200, entity_ids={"customer_id": 2}
    )
    assert order_detail.freeze_units == (
        FreezeUnit.for_row("orders", "ref", "VSL2611-0001"),
        FreezeUnit.for_row("customers", "id", 2),
    )

    invoices = resolve_observation("GET", "/invoices", status_code=200)
    assert invoices.freeze_units == (FreezeUnit.for_table("invoices"),)

    inv_detail = resolve_observation(
        "GET",
        "/invoices/INV-2026-0001",
        status_code=200,
        entity_ids={"order_id": 10, "customer_id": 2},
    )
    assert inv_detail.freeze_units == (
        FreezeUnit.for_row("invoices", "invoice_no", "INV-2026-0001"),
        FreezeUnit.for_row("orders", "id", 10),
        FreezeUnit.for_row("customers", "id", 2),
    )

    admin = resolve_observation("GET", "/admin", status_code=200)
    assert admin.freeze_units == (
        FreezeUnit.for_table("users"),
        FreezeUnit.for_table("api_keys"),
        FreezeUnit.for_table("audit_log"),
    )


def test_detail_pages_fail_closed_when_entity_ids_missing() -> None:
    cust = resolve_observation(
        "GET", "/customers/CUS-0001", status_code=200, entity_ids=None
    )
    assert cust.freeze_units == (
        FreezeUnit.for_row("customers", "code", "CUS-0001"),
        FreezeUnit.for_table("orders"),
        FreezeUnit.for_table("invoices"),
    )

    order = resolve_observation(
        "GET", "/orders/VSL2611-0001", status_code=200, entity_ids=None
    )
    assert order.freeze_units == (
        FreezeUnit.for_row("orders", "ref", "VSL2611-0001"),
        FreezeUnit.for_table("customers"),
    )

    inv = resolve_observation(
        "GET", "/invoices/INV-2026-0001", status_code=200, entity_ids=None
    )
    assert inv.freeze_units == (
        FreezeUnit.for_row("invoices", "invoice_no", "INV-2026-0001"),
        FreezeUnit.for_table("orders"),
        FreezeUnit.for_table("customers"),
    )


@pytest.mark.parametrize(
    ("path", "expected_unit"),
    [
        (
            "/customers/CUS-9999",
            FreezeUnit.for_absent_row("customers", "code", "CUS-9999"),
        ),
        (
            "/orders/VSL9999-9999",
            FreezeUnit.for_absent_row("orders", "ref", "VSL9999-9999"),
        ),
        (
            "/invoices/INV-9999-9999",
            FreezeUnit.for_absent_row("invoices", "invoice_no", "INV-9999-9999"),
        ),
    ],
)
def test_detail_404_freezes_absent_key(path: str, expected_unit: FreezeUnit) -> None:
    obs = resolve_observation("GET", path, status_code=404)
    assert obs.is_not_found is True
    assert not obs.freeze_whole_datastore
    assert obs.freeze_units == (expected_unit,)


@pytest.mark.parametrize(
    ("method", "path", "query", "status_code", "redirect_location"),
    [
        ("GET", "/customers", "", 302, "/login"),
        ("GET", "/customers", "q=' OR 1=1--", 302, "/login"),
        ("GET", "/orders", "", 302, "/login"),
        ("GET", "/invoices", "", 302, "/login"),
        ("GET", "/admin", "", 302, "/login"),
        ("POST", "/login", "", 401, None),
        ("GET", "/admin", "", 403, None),
        ("GET", "/does-not-exist", "", 404, None),
        ("GET", "/orders", "", 500, None),
        ("GET", "/customers", "q=Nileweave", 500, None),
        ("GET", "/healthz", "", 200, None),
        ("GET", "/login", "", 200, None),
        ("GET", "/logout", "", 302, "/login"),
        ("GET", "/static/style.css", "", 200, None),
        ("GET", "/static/logo.svg", "", 200, None),
    ],
)
def test_redirects_errors_and_non_page_endpoints_freeze_zero_tables(
    method: str,
    path: str,
    query: str,
    status_code: int,
    redirect_location: str | None,
) -> None:
    obs = resolve_observation(
        method,
        path,
        query=query,
        status_code=status_code,
        redirect_location=redirect_location,
    )
    assert obs.freeze_units == ()
    assert not obs.freeze_whole_datastore


def test_match_route_handles_head_and_query_strings() -> None:
    spec, params = match_route("HEAD", "/customers/CUS-0001?ignored=1")
    assert spec is not None
    assert spec.name == "customer_detail"
    assert params == {"code": "CUS-0001"}
