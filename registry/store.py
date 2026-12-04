"""SQLite-backed credential and identity store for the Registry service."""

import hmac
import secrets
import sqlite3
import string
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from registry.models import (
    AuthCheckRequest,
    AuthCheckResponse,
    CredentialSummary,
    ExpireIdentityResponse,
    IdentityResponse,
    IssueCredentialRequest,
    IssueCredentialResponse,
)
from registry.policy import GatePolicy

PASSWORD_ALPHABET = string.ascii_letters + string.digits


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(8)}"


def _generate_password(length: int) -> str:
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


class RegistryStore:
    """Owns registry.db and enforces identity/credential policy rules."""

    def __init__(
        self,
        db_path: str | Path,
        policy: GatePolicy,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._policy = policy
        self._clock = clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS identities (
                    identity_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS credentials (
                    credential_id TEXT PRIMARY KEY,
                    identity_id TEXT NOT NULL REFERENCES identities(identity_id),
                    visitor_key TEXT,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    expired_at TEXT,
                    last_used_at TEXT
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_creds_visitor ON credentials (visitor_key, status)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_creds_user ON credentials (username, status)"
            )

    def _expire_stale_locked(self, now: datetime) -> None:
        """Transition any unused credentials past expires_at to expired."""
        now_iso = _format_ts(now)
        rows = self._conn.execute(
            "SELECT credential_id, expires_at FROM credentials WHERE status = 'active'"
        ).fetchall()
        stale_ids = [
            (now_iso, row["credential_id"])
            for row in rows
            if now >= _parse_ts(row["expires_at"])
        ]
        if stale_ids:
            self._conn.executemany(
                "UPDATE credentials SET status = 'expired', expired_at = ? WHERE credential_id = ?",
                stale_ids,
            )

    def issue_credential(self, req: IssueCredentialRequest) -> IssueCredentialResponse:
        """Issue (or return existing) generated credential, persisted before returning."""
        now = self._clock()
        now_iso = _format_ts(now)
        username = req.username or self._policy.generated_credentials.username

        with self._lock, self._conn:
            self._expire_stale_locked(now)

            if req.visitor_key:
                existing = self._conn.execute(
                    """
                    SELECT identity_id, username, password, status, created_at, expires_at
                    FROM credentials
                    WHERE visitor_key = ? AND username = ? AND status = 'active'
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (req.visitor_key, username),
                ).fetchone()
                if existing is not None:
                    return IssueCredentialResponse(
                        identity_id=existing["identity_id"],
                        username=existing["username"],
                        password=existing["password"],
                        status=existing["status"],
                        created_at=existing["created_at"],
                        expires_at=existing["expires_at"],
                        reused=True,
                    )

            identity_id = _new_id("id")
            credential_id = _new_id("cred")
            password = _generate_password(
                self._policy.generated_credentials.password_length
            )
            expires_at = _format_ts(
                now + timedelta(seconds=self._policy.generated_credentials.unused_ttl_s)
            )

            self._conn.execute(
                """
                INSERT INTO identities (identity_id, kind, source_ip, created_at)
                VALUES (?, 'generated', ?, ?)
                """,
                (identity_id, req.source_ip, now_iso),
            )
            self._conn.execute(
                """
                INSERT INTO credentials (
                    credential_id, identity_id, visitor_key, username, password,
                    status, created_at, expires_at, expired_at, last_used_at
                )
                VALUES (?, ?, ?, ?, ?, 'active', ?, ?, NULL, NULL)
                """,
                (
                    credential_id,
                    identity_id,
                    req.visitor_key,
                    username,
                    password,
                    now_iso,
                    expires_at,
                ),
            )

        return IssueCredentialResponse(
            identity_id=identity_id,
            username=username,
            password=password,
            status="active",
            created_at=now_iso,
            expires_at=expires_at,
            reused=False,
        )

    def check_auth(self, req: AuthCheckRequest) -> AuthCheckResponse:
        """Validate login credentials against denied users, generated creds, and bait pairs."""
        if req.username in self._policy.denied_users:
            return AuthCheckResponse(
                allowed=False,
                reason="denied_user",
                kind=None,
                links_identity=False,
                identity_id=None,
            )

        now = self._clock()
        now_iso = _format_ts(now)

        with self._lock, self._conn:
            self._expire_stale_locked(now)

            if req.door in self._policy.generated_credentials.doors:
                candidates = self._conn.execute(
                    """
                    SELECT credential_id, identity_id, password
                    FROM credentials
                    WHERE username = ? AND status = 'active'
                    """,
                    (req.username,),
                ).fetchall()
                for row in candidates:
                    if hmac.compare_digest(row["password"], req.password):
                        self._conn.execute(
                            "UPDATE credentials SET last_used_at = ? WHERE credential_id = ?",
                            (now_iso, row["credential_id"]),
                        )
                        return AuthCheckResponse(
                            allowed=True,
                            reason="matched_generated",
                            kind="generated",
                            links_identity=self._policy.generated_credentials.links_identity,
                            identity_id=row["identity_id"],
                        )

            for pair in self._policy.bait_fixed:
                if (
                    req.door in pair.doors
                    and hmac.compare_digest(pair.username, req.username)
                    and hmac.compare_digest(pair.password, req.password)
                ):
                    identity_id = _new_id("id")
                    self._conn.execute(
                        """
                        INSERT INTO identities (identity_id, kind, source_ip, created_at)
                        VALUES (?, 'bait_fixed', ?, ?)
                        """,
                        (identity_id, req.source_ip, now_iso),
                    )
                    return AuthCheckResponse(
                        allowed=True,
                        reason="matched_bait_fixed",
                        kind="bait_fixed",
                        links_identity=pair.links_identity,
                        identity_id=identity_id,
                    )

        return AuthCheckResponse(
            allowed=False,
            reason="invalid_credentials",
            kind=None,
            links_identity=False,
            identity_id=None,
        )

    def expire_identity(self, identity_id: str) -> ExpireIdentityResponse | None:
        """Mark all active credentials for identity_id as expired. Returns None if unknown."""
        now_iso = _format_ts(self._clock())
        with self._lock, self._conn:
            exists = self._conn.execute(
                "SELECT 1 FROM identities WHERE identity_id = ?",
                (identity_id,),
            ).fetchone()
            if exists is None:
                return None

            cur = self._conn.execute(
                """
                UPDATE credentials
                SET status = 'expired', expired_at = ?
                WHERE identity_id = ? AND status = 'active'
                """,
                (now_iso, identity_id),
            )
            return ExpireIdentityResponse(
                identity_id=identity_id,
                expired_count=cur.rowcount,
            )

    def get_identity(self, identity_id: str) -> IdentityResponse | None:
        """Fetch identity metadata and credential status summaries (without raw passwords)."""
        now = self._clock()
        with self._lock, self._conn:
            self._expire_stale_locked(now)
            ident = self._conn.execute(
                """
                SELECT identity_id, kind, source_ip, created_at
                FROM identities
                WHERE identity_id = ?
                """,
                (identity_id,),
            ).fetchone()
            if ident is None:
                return None

            cred_rows = self._conn.execute(
                """
                SELECT credential_id, username, status, created_at, expires_at, expired_at, last_used_at
                FROM credentials
                WHERE identity_id = ?
                ORDER BY created_at ASC
                """,
                (identity_id,),
            ).fetchall()

            return IdentityResponse(
                identity_id=ident["identity_id"],
                kind=ident["kind"],
                source_ip=ident["source_ip"],
                created_at=ident["created_at"],
                credentials=[
                    CredentialSummary(
                        credential_id=row["credential_id"],
                        username=row["username"],
                        status=row["status"],
                        created_at=row["created_at"],
                        expires_at=row["expires_at"],
                        expired_at=row["expired_at"],
                        last_used_at=row["last_used_at"],
                    )
                    for row in cred_rows
                ],
            )
