"""Self-contained read-only datastore and authentication helpers.

Uses only the Python 3.11+ standard library so the portal application can run
standalone under ``/opt/portal``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

DEFAULT_SOURCE_HOST = "alex-db01.corp.vessara.com"
PROGRESS_HANDLER_STEP = 10_000
MAX_PROGRESS_TICKS = 100


def open_readonly_db(
    db_path: str | Path,
    *,
    max_ticks: int = MAX_PROGRESS_TICKS,
    step: int = PROGRESS_HANDLER_STEP,
) -> sqlite3.Connection:
    """Open the portal database strictly read-only with a bounded query budget."""
    resolved = Path(db_path).resolve()
    encoded_path = quote(resolved.as_posix(), safe="/")
    conn = sqlite3.connect(f"file:{encoded_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")

    ticks = 0

    def _progress_guard() -> int:
        nonlocal ticks
        ticks += 1
        return 1 if ticks > max_ticks else 0

    conn.set_progress_handler(_progress_guard, step)
    return conn


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify ``password`` against a ``pbkdf2:sha256:<iters>$<salt>$<hex>`` hash."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    method, salt_str, expected_hex = parts
    method_parts = method.split(":")
    if len(method_parts) != 3:
        return False
    scheme, algo, iter_str = method_parts
    if scheme != "pbkdf2" or algo != "sha256":
        return False
    try:
        iterations = int(iter_str)
    except ValueError:
        return False
    if iterations <= 0:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_str.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(digest, expected_hex)


def format_minor_amount(amount_minor: int, currency: str) -> str:
    """Format integer minor currency units without floating-point arithmetic."""
    raw = int(amount_minor)
    sign = "-" if raw < 0 else ""
    major, minor = divmod(abs(raw), 100)
    return f"{sign}{major:,}.{minor:02d} {currency}"


def mask_api_key(key_value: str) -> str:
    """Mask an outbound API key to its trailing four characters."""
    if len(key_value) < 4:
        return "****"
    return f"****{key_value[-4:]}"


def load_sync_status(sync_status_path: str | Path) -> dict[str, str]:
    """Read ``sync_status.json`` from disk on demand, degrading cleanly on error."""
    fallback = {
        "last_sync_at": "unavailable",
        "source_host": DEFAULT_SOURCE_HOST,
        "status": "unavailable",
    }
    try:
        raw = Path(sync_status_path).read_text(encoding="utf-8")
        data: Any = json.loads(raw)
    except (OSError, ValueError):
        return fallback
    if not isinstance(data, dict):
        return fallback
    last_sync_at = data.get("last_sync_at")
    source_host = data.get("source_host")
    status = data.get("status")
    return {
        "last_sync_at": str(last_sync_at) if last_sync_at else fallback["last_sync_at"],
        "source_host": str(source_host) if source_host else fallback["source_host"],
        "status": str(status) if status else fallback["status"],
    }
