"""Flask application factory for the Vessara Logistics Operations Portal."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from flask import Flask, Response, g, render_template, request, session
from werkzeug.exceptions import HTTPException

try:
    from .db import (
        format_minor_amount,
        load_sync_status,
        mask_api_key,
        open_readonly_db,
        verify_password,
    )
except ImportError:  # pragma: no cover - standalone /opt/portal execution
    from db import (  # type: ignore[no-redef]
        format_minor_amount,
        load_sync_status,
        mask_api_key,
        open_readonly_db,
        verify_password,
    )

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"

DEFAULT_DB_PATH = "/opt/portal/data/portal.db"
DEFAULT_SYNC_STATUS_PATH = "/opt/portal/data/sync_status.json"
DEFAULT_SECRET_KEY = "vessara-ops-portal-alex-app01-static-signing-key-v1"

PAGE_SIZE = 25
ADMIN_AUDIT_LIMIT = 50
PROTECTED_PREFIXES: tuple[str, ...] = (
    "/customers",
    "/orders",
    "/invoices",
    "/admin",
    "/logout",
)
ORDER_STATUS_OPTIONS: tuple[str, ...] = (
    "booked",
    "in_transit",
    "at_customs",
    "cleared",
    "delivered",
    "delayed",
)
INVOICE_STATUS_OPTIONS: tuple[str, ...] = (
    "draft",
    "issued",
    "paid",
    "overdue",
)


def _raw_html_response(filename: str, status: int) -> Response:
    """Serve static HTML files directly as raw UTF-8 bytes."""
    raw_bytes = (TEMPLATES_DIR / filename).read_bytes()
    return Response(raw_bytes, status=status, content_type="text/html; charset=utf-8")


def _redirect_location(location: str) -> Response:
    """Return a 302 redirect with an exact relative Location header."""
    return Response("", status=302, headers={"Location": location})


def _parse_page(raw_value: str | None) -> int:
    if not raw_value:
        return 1
    try:
        parsed = int(raw_value)
    except ValueError:
        return 1
    return max(1, parsed)


def _total_pages(total_items: int, page_size: int = PAGE_SIZE) -> int:
    return max(1, (total_items + page_size - 1) // page_size)


def _is_authenticated() -> bool:
    return isinstance(session.get("user_id"), int) and bool(session.get("username"))


def _is_protected_path(path: str) -> bool:
    if path == "/":
        return True
    return any(
        path == prefix or path.startswith(f"{prefix}/") for prefix in PROTECTED_PREFIXES
    )


def _extract_login_credentials() -> tuple[str, str]:
    if request.is_json:
        payload = request.get_json(silent=True)
        if isinstance(payload, Mapping):
            username = payload.get("username", "")
            password = payload.get("password", "")
            return (
                username if isinstance(username, str) else str(username),
                password if isinstance(password, str) else str(password),
            )
        return "", ""
    if request.form:
        return request.form.get("username", ""), request.form.get("password", "")
    parsed = parse_qs(request.get_data(as_text=True), keep_blank_values=True)
    return parsed.get("username", [""])[0], parsed.get("password", [""])[0]


def _render_error(status_code: int, title: str, message: str) -> Response:
    body = render_template(
        "error.html",
        status_code=status_code,
        title=title,
        message=message,
    )
    return Response(body, status=status_code, content_type="text/html; charset=utf-8")


def create_app(config: Mapping[str, Any] | None = None) -> Flask:
    """Create and configure the read-only Vessara Operations Portal app."""
    app = Flask(
        __name__,
        template_folder=str(TEMPLATES_DIR),
        static_folder=str(STATIC_DIR),
        static_url_path="/static",
    )

    app.config.update(
        SECRET_KEY=os.environ.get("PORTAL_SECRET_KEY", DEFAULT_SECRET_KEY),
        SESSION_COOKIE_NAME="vessara_portal_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        DB_PATH=os.environ.get("PORTAL_DB_PATH", DEFAULT_DB_PATH),
        SYNC_STATUS_PATH=os.environ.get(
            "PORTAL_SYNC_STATUS_PATH", DEFAULT_SYNC_STATUS_PATH
        ),
        DEBUG=False,
        PROPAGATE_EXCEPTIONS=False,
    )
    if config:
        app.config.update(config)

    app.jinja_env.filters["money"] = format_minor_amount

    def get_db() -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(g, "_portal_db", None)
        if conn is None:
            conn = open_readonly_db(app.config["DB_PATH"])
            g._portal_db = conn
        return conn

    @app.before_request
    def enforce_protected_redirects() -> Response | None:
        if not _is_authenticated() and _is_protected_path(request.path):
            return _redirect_location("/login")
        return None

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        conn: sqlite3.Connection | None = getattr(g, "_portal_db", None)
        if conn is not None:
            conn.close()
            g._portal_db = None

    @app.route("/healthz", methods=["GET"])
    def healthz() -> Response:
        return Response(b"ok", status=200, content_type="text/plain")

    @app.route("/login", methods=["GET"])
    def login_get() -> Response:
        return _raw_html_response("login.html", 200)

    @app.route("/login", methods=["POST"])
    def login_post() -> Response:
        username, password = _extract_login_credentials()
        if not username or not password:
            return _raw_html_response("login.html", 401)
        try:
            db = get_db()
            user = db.execute(
                """
                SELECT id, username, full_name, is_active, is_admin, password_hash
                FROM users
                WHERE username = ? AND is_active = 1
                """,
                (username,),
            ).fetchone()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        if user is None or not verify_password(password, str(user["password_hash"])):
            return _raw_html_response("login.html", 401)

        session.clear()
        session["user_id"] = int(user["id"])
        session["username"] = str(user["username"])
        session["full_name"] = str(user["full_name"])
        session["is_admin"] = bool(user["is_admin"])
        return _redirect_location("/")

    @app.route("/logout", methods=["GET"])
    def logout() -> Response:
        session.clear()
        return _redirect_location("/login")

    @app.route("/", methods=["GET"])
    def dashboard() -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")
        sync_status = load_sync_status(app.config["SYNC_STATUS_PATH"])
        return render_template("dashboard.html", sync_status=sync_status)

    @app.route("/customers", methods=["GET"])
    def customers_list() -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        q = request.args.get("q", "")
        page = _parse_page(request.args.get("page"))

        try:
            db = get_db()
            if q == "":
                total = int(db.execute("SELECT COUNT(*) FROM customers").fetchone()[0])
                pages = _total_pages(total)
                page = min(page, pages)
                offset = (page - 1) * PAGE_SIZE
                rows = db.execute(
                    """
                    SELECT id, code, name, city, country, contact_name, tier, created_at
                    FROM customers
                    ORDER BY name ASC, id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (PAGE_SIZE, offset),
                ).fetchall()
            else:
                sql = (
                    "SELECT id, code, name, city, country, contact_name, tier, created_at "
                    "FROM customers "
                    f"WHERE (name || ' ' || code || ' ' || city) LIKE '%{q}%' "
                    "ORDER BY name ASC, id ASC"
                )
                all_rows = db.execute(sql).fetchall()
                total = len(all_rows)
                pages = _total_pages(total)
                page = min(page, pages)
                start = (page - 1) * PAGE_SIZE
                rows = all_rows[start : start + PAGE_SIZE]
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        return render_template(
            "customers.html",
            customers=rows,
            q=q,
            page=page,
            total=total,
            total_pages=pages,
        )

    @app.route("/customers/<code>", methods=["GET"])
    def customer_detail(code: str) -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        try:
            db = get_db()
            customer = db.execute(
                """
                SELECT id, code, name, domain, city, country,
                       contact_name, contact_email, contact_phone, tier, created_at
                FROM customers
                WHERE code = ?
                """,
                (code,),
            ).fetchone()
            if customer is None:
                return _raw_html_response("404.html", 404)

            orders = db.execute(
                """
                SELECT id, ref, origin_port, destination_port, container_type,
                       container_count, status, booked_at, eta_at, delivered_at
                FROM orders
                WHERE customer_id = ?
                ORDER BY booked_at DESC, id DESC
                """,
                (customer["id"],),
            ).fetchall()

            invoices = db.execute(
                """
                SELECT i.id, i.invoice_no, i.order_id, o.ref AS order_ref,
                       i.amount_minor, i.currency, i.status,
                       i.issued_at, i.due_at, i.paid_at
                FROM invoices i
                JOIN orders o ON o.id = i.order_id
                WHERE o.customer_id = ?
                ORDER BY i.issued_at DESC, i.id DESC
                """,
                (customer["id"],),
            ).fetchall()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        currency_totals: dict[str, int] = {}
        for inv in invoices:
            cur = str(inv["currency"])
            currency_totals[cur] = currency_totals.get(cur, 0) + int(
                inv["amount_minor"]
            )
        scoped_sums = [
            format_minor_amount(amount, cur)
            for cur, amount in sorted(currency_totals.items())
        ]

        return render_template(
            "customer_detail.html",
            customer=customer,
            orders=orders,
            invoices=invoices,
            scoped_sums=scoped_sums,
        )

    @app.route("/orders", methods=["GET"])
    def orders_list() -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        status_filter = request.args.get("status", "").strip()
        page = _parse_page(request.args.get("page"))

        try:
            db = get_db()
            if status_filter:
                total = int(
                    db.execute(
                        "SELECT COUNT(*) FROM orders WHERE status = ?",
                        (status_filter,),
                    ).fetchone()[0]
                )
                pages = _total_pages(total)
                page = min(page, pages)
                offset = (page - 1) * PAGE_SIZE
                rows = db.execute(
                    """
                    SELECT id, ref, customer_id, origin_port, destination_port,
                           container_type, container_count, cargo_description,
                           status, booked_at, eta_at, delivered_at
                    FROM orders
                    WHERE status = ?
                    ORDER BY booked_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (status_filter, PAGE_SIZE, offset),
                ).fetchall()
            else:
                total = int(db.execute("SELECT COUNT(*) FROM orders").fetchone()[0])
                pages = _total_pages(total)
                page = min(page, pages)
                offset = (page - 1) * PAGE_SIZE
                rows = db.execute(
                    """
                    SELECT id, ref, customer_id, origin_port, destination_port,
                           container_type, container_count, cargo_description,
                           status, booked_at, eta_at, delivered_at
                    FROM orders
                    ORDER BY booked_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (PAGE_SIZE, offset),
                ).fetchall()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        return render_template(
            "orders.html",
            orders=rows,
            status_filter=status_filter,
            status_options=ORDER_STATUS_OPTIONS,
            page=page,
            total=total,
            total_pages=pages,
        )

    @app.route("/orders/<ref>", methods=["GET"])
    def order_detail(ref: str) -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        try:
            db = get_db()
            order = db.execute(
                """
                SELECT id, ref, customer_id, created_by, origin_port, destination_port,
                       container_type, container_count, cargo_description,
                       status, booked_at, eta_at, delivered_at
                FROM orders
                WHERE ref = ?
                """,
                (ref,),
            ).fetchone()
            if order is None:
                return _raw_html_response("404.html", 404)

            customer = db.execute(
                """
                SELECT id, code, name, city, country, contact_name, contact_email, tier
                FROM customers
                WHERE id = ?
                """,
                (order["customer_id"],),
            ).fetchone()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        return render_template("order_detail.html", order=order, customer=customer)

    @app.route("/invoices", methods=["GET"])
    def invoices_list() -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        status_filter = request.args.get("status", "").strip()
        page = _parse_page(request.args.get("page"))

        try:
            db = get_db()
            if status_filter:
                total = int(
                    db.execute(
                        "SELECT COUNT(*) FROM invoices WHERE status = ?",
                        (status_filter,),
                    ).fetchone()[0]
                )
                sum_rows = db.execute(
                    """
                    SELECT currency, COALESCE(SUM(amount_minor), 0) AS total_minor
                    FROM invoices
                    WHERE status = ?
                    GROUP BY currency
                    ORDER BY currency ASC
                    """,
                    (status_filter,),
                ).fetchall()
                pages = _total_pages(total)
                page = min(page, pages)
                offset = (page - 1) * PAGE_SIZE
                rows = db.execute(
                    """
                    SELECT id, invoice_no, order_id, amount_minor, currency,
                           status, issued_at, due_at, paid_at
                    FROM invoices
                    WHERE status = ?
                    ORDER BY issued_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (status_filter, PAGE_SIZE, offset),
                ).fetchall()
            else:
                total = int(db.execute("SELECT COUNT(*) FROM invoices").fetchone()[0])
                sum_rows = db.execute(
                    """
                    SELECT currency, COALESCE(SUM(amount_minor), 0) AS total_minor
                    FROM invoices
                    GROUP BY currency
                    ORDER BY currency ASC
                    """
                ).fetchall()
                pages = _total_pages(total)
                page = min(page, pages)
                offset = (page - 1) * PAGE_SIZE
                rows = db.execute(
                    """
                    SELECT id, invoice_no, order_id, amount_minor, currency,
                           status, issued_at, due_at, paid_at
                    FROM invoices
                    ORDER BY issued_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (PAGE_SIZE, offset),
                ).fetchall()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        currency_sums = [
            format_minor_amount(int(r["total_minor"]), str(r["currency"]))
            for r in sum_rows
        ]
        return render_template(
            "invoices.html",
            invoices=rows,
            currency_sums=currency_sums,
            status_filter=status_filter,
            status_options=INVOICE_STATUS_OPTIONS,
            page=page,
            total=total,
            total_pages=pages,
        )

    @app.route("/invoices/<invoice_no>", methods=["GET"])
    def invoice_detail(invoice_no: str) -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        try:
            db = get_db()
            invoice = db.execute(
                """
                SELECT id, invoice_no, order_id, amount_minor, currency,
                       status, issued_at, due_at, paid_at
                FROM invoices
                WHERE invoice_no = ?
                """,
                (invoice_no,),
            ).fetchone()
            if invoice is None:
                return _raw_html_response("404.html", 404)

            order = db.execute(
                """
                SELECT id, ref, customer_id, origin_port, destination_port,
                       container_type, container_count, cargo_description,
                       status, booked_at, eta_at, delivered_at
                FROM orders
                WHERE id = ?
                """,
                (invoice["order_id"],),
            ).fetchone()

            customer = None
            if order is not None:
                customer = db.execute(
                    """
                    SELECT id, code, name, city, country, contact_name, contact_email, tier
                    FROM customers
                    WHERE id = ?
                    """,
                    (order["customer_id"],),
                ).fetchone()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        return render_template(
            "invoice_detail.html",
            invoice=invoice,
            order=order,
            customer=customer,
        )

    @app.route("/admin", methods=["GET"])
    def admin_panel() -> Response | str:
        if not _is_authenticated():
            return _redirect_location("/login")

        try:
            db = get_db()
            current_user = db.execute(
                """
                SELECT id, username, is_active, is_admin
                FROM users
                WHERE id = ?
                """,
                (session["user_id"],),
            ).fetchone()
            if (
                current_user is None
                or int(current_user["is_active"]) != 1
                or int(current_user["is_admin"]) != 1
            ):
                return _render_error(
                    403,
                    "403 — Access Denied",
                    "Administrator privileges are required to view this page.",
                )

            users = db.execute(
                """
                SELECT id, username, email, full_name, job_title, department,
                       site_code, is_active, is_admin, created_at, last_login_at
                FROM users
                ORDER BY id ASC
                """
            ).fetchall()

            raw_keys = db.execute(
                """
                SELECT id, label, service, key_value, owner_user_id, scope,
                       created_at, last_used_at, is_revoked
                FROM api_keys
                ORDER BY id ASC
                """
            ).fetchall()

            audit_total = int(
                db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            )
            audit_rows = db.execute(
                """
                SELECT id, ts, user_id, username, action, target_type,
                       target_ref, source_ip, detail
                FROM audit_log
                ORDER BY ts DESC, id DESC
                LIMIT ?
                """,
                (ADMIN_AUDIT_LIMIT,),
            ).fetchall()
        except sqlite3.Error:
            return _render_error(
                500,
                "500 — Service Error",
                "Unable to process the request at this time.",
            )

        users_by_id = {int(u["id"]): str(u["username"]) for u in users}
        masked_keys = [
            {
                "id": int(k["id"]),
                "label": str(k["label"]),
                "service": str(k["service"]),
                "masked_key": mask_api_key(str(k["key_value"])),
                "owner_username": users_by_id.get(int(k["owner_user_id"]), "unknown"),
                "scope": str(k["scope"]),
                "created_at": str(k["created_at"]),
                "last_used_at": k["last_used_at"],
                "is_revoked": bool(k["is_revoked"]),
            }
            for k in raw_keys
        ]

        return render_template(
            "admin.html",
            users=users,
            api_keys=masked_keys,
            audit_rows=audit_rows,
            audit_total=audit_total,
            audit_limit=ADMIN_AUDIT_LIMIT,
        )

    @app.errorhandler(404)
    def handle_not_found(_err: Any) -> Response:
        return _raw_html_response("404.html", 404)

    @app.errorhandler(405)
    def handle_method_not_allowed(_err: Any) -> Response:
        return _raw_html_response("404.html", 405)

    @app.errorhandler(403)
    def handle_forbidden(_err: Any) -> Response:
        return _render_error(
            403,
            "403 — Access Denied",
            "You do not have permission to access this page.",
        )

    @app.errorhandler(HTTPException)
    def handle_http_exception(err: HTTPException) -> Response:
        code = err.code or 500
        if code == 403:
            return _render_error(
                403,
                "403 — Access Denied",
                "You do not have permission to access this page.",
            )
        if code >= 500:
            return _render_error(
                code,
                f"{code} — Service Error",
                "Unable to process the request at this time.",
            )
        return _raw_html_response("404.html", code)

    @app.errorhandler(500)
    def handle_server_error(_err: Any) -> Response:
        return _render_error(
            500,
            "500 — Service Error",
            "Unable to process the request at this time.",
        )

    return app
