"""Tests for route observable metadata and freeze-unit resolution."""

from __future__ import annotations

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
            "scope": ("customers:code", "orders:customer_id", "invoices:customer_id"),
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
    obs = resolve_observation("GET", "/customers", query=f"q={sqli_q}", status_code=200)
    assert obs.route_name == "customers_list"
    assert obs.freeze_whole_datastore is True
    assert obs.freeze_units == (FreezeUnit.whole_datastore(),)


def test_authenticated_detail_and_list_freeze_units() -> None:
    dash = resolve_observation("GET", "/", status_code=200)
    assert dash.freeze_units == ()

    cust = resolve_observation(
        "GET", "/customers/CUS-0001", status_code=200, entity_ids={"customer_id": 1}
    )
    assert cust.freeze_units == (
        FreezeUnit.for_row("customers", "code", "CUS-0001"),
        FreezeUnit.for_slice("orders", "customer_id", 1),
        FreezeUnit.for_slice("invoices", "customer_id", 1),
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
        ("GET", "/customers/CUS-9999", "", 404, None),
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
