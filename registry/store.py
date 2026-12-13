"""SQLite-backed credential and identity store for the Registry service."""

import hmac
import secrets
import sqlite3
import string
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from edge.identity import (
    ObservedSignals,
    StoredIdentityProfile,
    evaluate_identity_match,
    observed_to_signal_tuples,
)
from registry.models import (
    AuthCheckRequest,
    AuthCheckResponse,
    CredentialSummary,
    DoorName,
    ExpireIdentityResponse,
    IdentityResponse,
    IdentitySignalSummary,
    IssueCredentialRequest,
    IssueCredentialResponse,
    RecordSignalsRequest,
    RecordSignalsResponse,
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
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS identity_signals (
                    identity_id TEXT NOT NULL REFERENCES identities(identity_id),
                    signal_kind TEXT NOT NULL,
                    signal_strength TEXT NOT NULL,
                    signal_value TEXT NOT NULL,
                    door TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (identity_id, signal_kind, signal_value)
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_signals_lookup ON identity_signals (signal_kind, signal_value)"
            )

    def _upsert_signals_locked(
        self,
        identity_id: str,
        door: DoorName,
        observed: ObservedSignals,
        now_iso: str,
    ) -> int:
        tuples = observed_to_signal_tuples(observed)
        if not tuples:
            return 0
        self._conn.executemany(
            """
            INSERT INTO identity_signals (
                identity_id, signal_kind, signal_strength, signal_value,
                door, first_seen_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_id, signal_kind, signal_value)
            DO UPDATE SET last_seen_at = excluded.last_seen_at, door = excluded.door
            """,
            [
                (identity_id, kind, strength, value, door, now_iso, now_iso)
                for kind, strength, value in tuples
            ],
        )
        return len(tuples)

    def _load_profile_locked(
        self, identity_id: str, kind: str
    ) -> StoredIdentityProfile:
        rows = self._conn.execute(
            """
            SELECT signal_kind, signal_value
            FROM identity_signals
            WHERE identity_id = ?
            """,
            (identity_id,),
        ).fetchall()
        signals: dict[str, set[str]] = {}
        for row in rows:
            signals.setdefault(row["signal_kind"], set()).add(row["signal_value"])
        return StoredIdentityProfile(
            identity_id=identity_id, kind=kind, signals=signals
        )

    def _find_candidates_by_pubkeys_locked(
        self, pubkeys: list[str]
    ) -> list[StoredIdentityProfile]:
        if not pubkeys:
            return []
        placeholders = ",".join("?" for _ in pubkeys)
        id_rows = self._conn.execute(
            f"""
            SELECT DISTINCT i.identity_id, i.kind
            FROM identity_signals s
            JOIN identities i ON i.identity_id = s.identity_id
            WHERE s.signal_kind = 'ssh_pubkey' AND s.signal_value IN ({placeholders})
            ORDER BY i.created_at ASC
            """,
            pubkeys,
        ).fetchall()
        return [
            self._load_profile_locked(row["identity_id"], row["kind"])
            for row in id_rows
        ]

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
                    self._upsert_signals_locked(
                        existing["identity_id"],
                        "web",
                        ObservedSignals(
                            source_ip=req.source_ip, web_cookie=req.visitor_key
                        ),
                        now_iso,
                    )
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
            self._upsert_signals_locked(
                identity_id,
                "web",
                ObservedSignals(source_ip=req.source_ip, web_cookie=req.visitor_key),
                now_iso,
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
        observed = ObservedSignals(
            source_ip=req.source_ip,
            ssh_pubkey_fingerprints=req.ssh_pubkey_fingerprints,
            web_cookie=req.visitor_key,
            hassh=req.hassh,
            tls_fingerprint=req.tls_fingerprint,
            user_agent=req.user_agent,
            timing_bucket=req.timing_bucket,
        )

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
                        profile = self._load_profile_locked(
                            row["identity_id"], "generated"
                        )
                        match = evaluate_identity_match(
                            observed,
                            [profile],
                            credential_kind="generated",
                            matched_credential_identity_id=row["identity_id"],
                        )
                        self._upsert_signals_locked(
                            row["identity_id"], req.door, observed, now_iso
                        )
                        return AuthCheckResponse(
                            allowed=True,
                            reason="matched_generated",
                            kind="generated",
                            links_identity=self._policy.generated_credentials.links_identity,
                            identity_id=row["identity_id"],
                            is_returner=match.is_returner,
                            matched_strong_signals=match.strong_matches,
                            corroborating_signals=match.corroborating_signals,
                        )

            for pair in self._policy.bait_fixed:
                if (
                    req.door in pair.doors
                    and hmac.compare_digest(pair.username, req.username)
                    and hmac.compare_digest(pair.password, req.password)
                ):
                    pubkey_candidates = self._find_candidates_by_pubkeys_locked(
                        req.ssh_pubkey_fingerprints
                    )
                    match = evaluate_identity_match(
                        observed, pubkey_candidates, credential_kind="bait_fixed"
                    )
                    if match.merged_identity_id is not None:
                        self._upsert_signals_locked(
                            match.merged_identity_id, req.door, observed, now_iso
                        )
                        return AuthCheckResponse(
                            allowed=True,
                            reason="matched_bait_fixed",
                            kind="bait_fixed",
                            links_identity=True,
                            identity_id=match.merged_identity_id,
                            is_returner=match.is_returner,
                            matched_strong_signals=match.strong_matches,
                            corroborating_signals=match.corroborating_signals,
                        )

                    identity_id = _new_id("id")
                    self._conn.execute(
                        """
                        INSERT INTO identities (identity_id, kind, source_ip, created_at)
                        VALUES (?, 'bait_fixed', ?, ?)
                        """,
                        (identity_id, req.source_ip, now_iso),
                    )
                    self._upsert_signals_locked(
                        identity_id, req.door, observed, now_iso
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

    def record_signals(
        self, identity_id: str, req: RecordSignalsRequest
    ) -> RecordSignalsResponse | None:
        """Persist Tier 0 signals against an existing identity_id."""
        now_iso = _format_ts(self._clock())
        with self._lock, self._conn:
            exists = self._conn.execute(
                "SELECT 1 FROM identities WHERE identity_id = ?",
                (identity_id,),
            ).fetchone()
            if exists is None:
                return None

            observed = ObservedSignals(
                source_ip=req.source_ip or "",
                ssh_pubkey_fingerprints=req.ssh_pubkey_fingerprints,
                web_cookie=req.visitor_key,
                hassh=req.hassh,
                tls_fingerprint=req.tls_fingerprint,
                user_agent=req.user_agent,
                timing_bucket=req.timing_bucket,
            )
            recorded = self._upsert_signals_locked(
                identity_id, req.door, observed, now_iso
            )
            return RecordSignalsResponse(
                identity_id=identity_id, recorded_count=recorded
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

            signal_rows = self._conn.execute(
                """
                SELECT signal_kind, signal_strength, signal_value, door, first_seen_at, last_seen_at
                FROM identity_signals
                WHERE identity_id = ?
                ORDER BY first_seen_at ASC, signal_kind ASC, signal_value ASC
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
                signals=[
                    IdentitySignalSummary(
                        signal_kind=row["signal_kind"],
                        signal_strength=row["signal_strength"],
                        signal_value=row["signal_value"],
                        door=row["door"],
                        first_seen_at=row["first_seen_at"],
                        last_seen_at=row["last_seen_at"],
                    )
                    for row in signal_rows
                ],
            )
