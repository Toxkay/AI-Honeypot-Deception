"""Route metadata and freeze-unit definitions for the Vessara portal.

This module encodes the observable contract defined in ``decoy/app/routes.md``
so Security D's seen-ledger and Security C's freeze-rule checker share one
authoritative specification.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qs

DEFAULT_PAGE_SIZE = 25
ADMIN_AUDIT_PAGE_SIZE = 50

FreezeKind = Literal["table", "slice", "row", "absent_row", "whole_datastore"]

_SQLI_CHAR_RE = re.compile(r"""['";\\=()%_<>\|\+]|\-\-|/\*|\*/""")
_SQLI_KEYWORD_RE = re.compile(
    r"\b(?:union|select|from|where|order\s+by|group\s+by|having|limit|offset|"
    r"pragma|sqlite_master|sqlite_schema|sqlite_temp_master|attach|detach|"
    r"case|when|then|else|cast|hex|char|glob|like|exec|sleep|"
    r"(?:or|and)\s+(?:not\s+)?(?:\d+|true|false|null))\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FreezeUnit:
    """Immutable freeze target produced when an authenticated page is served."""

    kind: FreezeKind
    table: str | None = None
    column: str | None = None
    value: str | int | None = None

    @classmethod
    def for_table(cls, table: str) -> FreezeUnit:
        return cls(kind="table", table=table)

    @classmethod
    def for_slice(cls, table: str, column: str, value: str | int) -> FreezeUnit:
        return cls(kind="slice", table=table, column=column, value=value)

    @classmethod
    def for_row(cls, table: str, column: str, value: str | int) -> FreezeUnit:
        return cls(kind="row", table=table, column=column, value=value)

    @classmethod
    def for_absent_row(cls, table: str, column: str, value: str | int) -> FreezeUnit:
        return cls(kind="absent_row", table=table, column=column, value=value)

    @classmethod
    def whole_datastore(cls) -> FreezeUnit:
        return cls(kind="whole_datastore")


@dataclass(frozen=True)
class RouteSpec:
    """Observable metadata for a portal page or non-page endpoint."""

    name: str
    path: str
    method: str
    auth_required: bool
    admin_required: bool
    tables: tuple[str, ...]
    scope: str | tuple[str, ...] | None
    projection: str | None
    aggregates: bool
    paginated: bool
    page_size: int | None
    sort: str | None
    bounded: bool
    injectable: bool
    is_page: bool = True


@dataclass(frozen=True)
class ObservationFreeze:
    """Freeze decision derived from a single observed HTTP response."""

    route_name: str | None
    freeze_units: tuple[FreezeUnit, ...]
    freeze_whole_datastore: bool = False
    is_redirect: bool = False
    is_not_found: bool = False


PAGE_ROUTES: tuple[RouteSpec, ...] = (
    RouteSpec(
        name="login_get",
        path="/login",
        method="GET",
        auth_required=False,
        admin_required=False,
        tables=(),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
    ),
    RouteSpec(
        name="dashboard",
        path="/",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=(),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
    ),
    RouteSpec(
        name="customers_list",
        path="/customers",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("customers",),
        scope="table",
        projection="partial",
        aggregates=True,
        paginated=True,
        page_size=DEFAULT_PAGE_SIZE,
        sort="name ASC, id ASC",
        bounded=False,
        injectable=True,
    ),
    RouteSpec(
        name="customer_detail",
        path="/customers/<code>",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("customers", "orders", "invoices"),
        scope=("customers:code", "orders:customer_id", "invoices:order_id"),
        projection="single_row",
        aggregates=True,
        paginated=False,
        page_size=None,
        sort="booked_at DESC, id DESC; issued_at DESC, id DESC",
        bounded=True,
        injectable=False,
    ),
    RouteSpec(
        name="orders_list",
        path="/orders",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("orders",),
        scope="table",
        projection="partial",
        aggregates=True,
        paginated=True,
        page_size=DEFAULT_PAGE_SIZE,
        sort="booked_at DESC, id DESC",
        bounded=False,
        injectable=False,
    ),
    RouteSpec(
        name="order_detail",
        path="/orders/<ref>",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("orders", "customers"),
        scope="single_row",
        projection="single_row",
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
    ),
    RouteSpec(
        name="invoices_list",
        path="/invoices",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("invoices",),
        scope="table",
        projection="partial",
        aggregates=True,
        paginated=True,
        page_size=DEFAULT_PAGE_SIZE,
        sort="issued_at DESC, id DESC",
        bounded=False,
        injectable=False,
    ),
    RouteSpec(
        name="invoice_detail",
        path="/invoices/<invoice_no>",
        method="GET",
        auth_required=True,
        admin_required=False,
        tables=("invoices", "orders", "customers"),
        scope="single_row",
        projection="single_row",
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
    ),
    RouteSpec(
        name="admin_panel",
        path="/admin",
        method="GET",
        auth_required=True,
        admin_required=True,
        tables=("users", "api_keys", "audit_log"),
        scope="table",
        projection="masked",
        aggregates=True,
        paginated=True,
        page_size=ADMIN_AUDIT_PAGE_SIZE,
        sort="ts DESC, id DESC",
        bounded=False,
        injectable=False,
    ),
)

NON_PAGE_ROUTES: tuple[RouteSpec, ...] = (
    RouteSpec(
        name="login_post",
        path="/login",
        method="POST",
        auth_required=False,
        admin_required=False,
        tables=("users",),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
        is_page=False,
    ),
    RouteSpec(
        name="logout",
        path="/logout",
        method="GET",
        auth_required=False,
        admin_required=False,
        tables=(),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
        is_page=False,
    ),
    RouteSpec(
        name="static_asset",
        path="/static/<path>",
        method="GET",
        auth_required=False,
        admin_required=False,
        tables=(),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
        is_page=False,
    ),
    RouteSpec(
        name="healthz",
        path="/healthz",
        method="GET",
        auth_required=False,
        admin_required=False,
        tables=(),
        scope=None,
        projection=None,
        aggregates=False,
        paginated=False,
        page_size=None,
        sort=None,
        bounded=True,
        injectable=False,
        is_page=False,
    ),
)

ALL_ROUTES: tuple[RouteSpec, ...] = PAGE_ROUTES + NON_PAGE_ROUTES
ROUTES_BY_NAME: dict[str, RouteSpec] = {route.name: route for route in ALL_ROUTES}
WEB_PAGE_PATHS: tuple[str, ...] = tuple(route.path for route in PAGE_ROUTES)

_ROUTE_PATTERNS: tuple[tuple[str, re.Pattern[str], RouteSpec], ...] = (
    ("GET", re.compile(r"^/login$"), ROUTES_BY_NAME["login_get"]),
    ("POST", re.compile(r"^/login$"), ROUTES_BY_NAME["login_post"]),
    ("GET", re.compile(r"^/logout$"), ROUTES_BY_NAME["logout"]),
    ("GET", re.compile(r"^/healthz$"), ROUTES_BY_NAME["healthz"]),
    ("GET", re.compile(r"^/static/(?P<path>.+)$"), ROUTES_BY_NAME["static_asset"]),
    ("GET", re.compile(r"^/$"), ROUTES_BY_NAME["dashboard"]),
    ("GET", re.compile(r"^/customers$"), ROUTES_BY_NAME["customers_list"]),
    (
        "GET",
        re.compile(r"^/customers/(?P<code>[^/]+)$"),
        ROUTES_BY_NAME["customer_detail"],
    ),
    ("GET", re.compile(r"^/orders$"), ROUTES_BY_NAME["orders_list"]),
    ("GET", re.compile(r"^/orders/(?P<ref>[^/]+)$"), ROUTES_BY_NAME["order_detail"]),
    ("GET", re.compile(r"^/invoices$"), ROUTES_BY_NAME["invoices_list"]),
    (
        "GET",
        re.compile(r"^/invoices/(?P<invoice_no>[^/]+)$"),
        ROUTES_BY_NAME["invoice_detail"],
    ),
    ("GET", re.compile(r"^/admin$"), ROUTES_BY_NAME["admin_panel"]),
)

_DETAIL_ABSENT_KEYS: dict[str, tuple[str, str, str]] = {
    "customer_detail": ("customers", "code", "code"),
    "order_detail": ("orders", "ref", "ref"),
    "invoice_detail": ("invoices", "invoice_no", "invoice_no"),
}


def is_plain_customer_query(q: str) -> bool:
    """Return True only when ``q`` looks like a plain text search, not SQLi."""
    stripped = q.strip()
    if not stripped:
        return True
    if _SQLI_CHAR_RE.search(stripped):
        return False
    return not _SQLI_KEYWORD_RE.search(stripped)


def match_route(
    method: str,
    path: str,
    *,
    strip_query: bool = True,
) -> tuple[RouteSpec | None, dict[str, str]]:
    """Match an HTTP method and URL path to its ``RouteSpec`` and parameters.

    Avoids ``urlsplit`` so already-decoded paths containing ``#`` are not
    truncated. When ``strip_query`` is True, any ``?...`` suffix is removed.
    """
    norm_method = "GET" if method.upper() == "HEAD" else method.upper()
    clean_path = path.split("?", 1)[0] if strip_query else path
    for route_method, pattern, spec in _ROUTE_PATTERNS:
        if norm_method != route_method:
            continue
        match = pattern.match(clean_path)
        if match is not None:
            return spec, match.groupdict()
    return None, {}


def resolve_observation(
    method: str,
    path: str,
    *,
    query: str | None = None,
    status_code: int = 200,
    redirect_location: str | None = None,
    entity_ids: Mapping[str, Any] | None = None,
) -> ObservationFreeze:
    """Compute freeze units for an observed HTTP request/response pair.

    Unauthenticated redirects (such as 302 to ``/login``), 401/403 denials,
    unmatched 404s, and non-page endpoints never freeze any database table.
    Detail-page 404s freeze the absent lookup key so it cannot later flip to 200.
    Detail-page 200s fail closed to related tables when ``entity_ids`` is absent.
    """
    if query is not None:
        clean_path = path
        effective_query = query.lstrip("?")
    elif "?" in path:
        clean_path, raw_query = path.split("?", 1)
        effective_query = raw_query.lstrip("?")
    else:
        clean_path = path
        effective_query = ""

    spec, params = match_route(method, clean_path, strip_query=False)

    if 300 <= status_code < 400 or redirect_location == "/login":
        return ObservationFreeze(
            route_name=spec.name if spec else None,
            freeze_units=(),
            is_redirect=True,
        )

    if status_code == 404:
        if spec is not None and spec.name in _DETAIL_ABSENT_KEYS:
            table, col, param_key = _DETAIL_ABSENT_KEYS[spec.name]
            return ObservationFreeze(
                route_name=spec.name,
                freeze_units=(
                    FreezeUnit.for_absent_row(table, col, params[param_key]),
                ),
                is_not_found=True,
            )
        return ObservationFreeze(
            route_name=spec.name if spec else None,
            freeze_units=(),
            is_not_found=True,
        )

    if status_code in (401, 403):
        return ObservationFreeze(
            route_name=spec.name if spec else None,
            freeze_units=(),
        )

    if spec is None or not spec.is_page:
        return ObservationFreeze(
            route_name=spec.name if spec else None,
            freeze_units=(),
        )

    if spec.name == "customers_list":
        q_vals = parse_qs(effective_query, keep_blank_values=True).get("q", [""])
        if any(not is_plain_customer_query(val) for val in q_vals):
            return ObservationFreeze(
                route_name=spec.name,
                freeze_units=(FreezeUnit.whole_datastore(),),
                freeze_whole_datastore=True,
            )
        if status_code != 200:
            return ObservationFreeze(route_name=spec.name, freeze_units=())
        return ObservationFreeze(
            route_name=spec.name,
            freeze_units=(FreezeUnit.for_table("customers"),),
        )

    if status_code != 200:
        return ObservationFreeze(route_name=spec.name, freeze_units=())

    if spec.name in ("login_get", "dashboard"):
        return ObservationFreeze(route_name=spec.name, freeze_units=())

    if spec.name == "orders_list":
        return ObservationFreeze(
            route_name=spec.name,
            freeze_units=(FreezeUnit.for_table("orders"),),
        )

    if spec.name == "invoices_list":
        return ObservationFreeze(
            route_name=spec.name,
            freeze_units=(FreezeUnit.for_table("invoices"),),
        )

    if spec.name == "admin_panel":
        return ObservationFreeze(
            route_name=spec.name,
            freeze_units=(
                FreezeUnit.for_table("users"),
                FreezeUnit.for_table("api_keys"),
                FreezeUnit.for_table("audit_log"),
            ),
        )

    ids = entity_ids or {}
    if spec.name == "customer_detail":
        units: list[FreezeUnit] = [
            FreezeUnit.for_row("customers", "code", params["code"])
        ]
        if "customer_id" in ids and ids["customer_id"] is not None:
            cid = ids["customer_id"]
            units.append(FreezeUnit.for_slice("orders", "customer_id", cid))
            order_ids = ids.get("order_ids")
            if isinstance(order_ids, Sequence) and not isinstance(
                order_ids, (str, bytes)
            ):
                for oid in order_ids:
                    units.append(FreezeUnit.for_slice("invoices", "order_id", oid))
            else:
                units.append(FreezeUnit.for_table("invoices"))
        else:
            units.append(FreezeUnit.for_table("orders"))
            units.append(FreezeUnit.for_table("invoices"))
        return ObservationFreeze(route_name=spec.name, freeze_units=tuple(units))

    if spec.name == "order_detail":
        units = [FreezeUnit.for_row("orders", "ref", params["ref"])]
        if "customer_id" in ids and ids["customer_id"] is not None:
            units.append(FreezeUnit.for_row("customers", "id", ids["customer_id"]))
        else:
            units.append(FreezeUnit.for_table("customers"))
        return ObservationFreeze(route_name=spec.name, freeze_units=tuple(units))

    if spec.name == "invoice_detail":
        units = [FreezeUnit.for_row("invoices", "invoice_no", params["invoice_no"])]
        if "order_id" in ids and ids["order_id"] is not None:
            units.append(FreezeUnit.for_row("orders", "id", ids["order_id"]))
        else:
            units.append(FreezeUnit.for_table("orders"))
        if "customer_id" in ids and ids["customer_id"] is not None:
            units.append(FreezeUnit.for_row("customers", "id", ids["customer_id"]))
        else:
            units.append(FreezeUnit.for_table("customers"))
        return ObservationFreeze(route_name=spec.name, freeze_units=tuple(units))

    return ObservationFreeze(route_name=spec.name, freeze_units=())
