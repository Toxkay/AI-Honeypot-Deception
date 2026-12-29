"""Protocol boundaries and external contract translators for ``decoy/injector/``.

Isolates ``decoy/`` from external schemas:
- Security D's ``sessions.db`` (``SqliteSeenLedgerReader`` opened read-only)
- AI's ``brain/contracts.py`` v0.2 ``GeneratedArtifact`` (``parse_brain_v02_artifact``)
- Security B's ``POST /containers/{id}/inject`` (``build_controller_inject_payload``)
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, Self
from urllib.parse import quote

from decoy.injector.models import (
    DbRowInsertProposal,
    FileArtifactProposal,
    InjectFileResult,
    SeenLedgerEntry,
)

BRAIN_V02_SCHEMA_VERSION = "0.2"
BRAIN_V02_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "artifact_type",
        "target_path",
        "content",
        "honeytoken_kind",
        "owner",
        "group",
        "mode",
        "mtime",
        "referenced_entities",
    }
)
BRAIN_V02_ARTIFACT_TYPES: frozenset[str] = frozenset(
    {
        "aws_credentials",
        "env_backup",
        "ssh_config_or_note",
        "ops_script",
        "internal_note",
        "customer_invoice_export",
        "backup_manifest_or_log",
        "api_key_record",
    }
)
BRAIN_V02_ENTITY_KEYS: frozenset[str] = frozenset(
    {
        "staff_usernames",
        "customer_codes",
        "project_codes",
        "hosts",
    }
)
_KNOWN_CONTAINER_ACCOUNTS: frozenset[str] = frozenset(
    {
        "deploy",
        "admin",
        "backup",
        "mfahmy",
        "yadel",
        "hsherif",
        "knabil",
        "alotfy",
        "portal",
        "root",
    }
)
_DEFAULT_MODE_BY_ARTIFACT_TYPE: dict[str, str] = {
    "aws_credentials": "0600",
    "env_backup": "0600",
    "ssh_config_or_note": "0600",
    "ops_script": "0750",
    "internal_note": "0640",
    "customer_invoice_export": "0640",
    "backup_manifest_or_log": "0640",
}


class SeenLedgerReader(Protocol):
    """Read-only interface over Security D's ``seen_ledger``, ``sessions``, ``profiles``, and ``events``."""

    def list_seen(self, identity_id: str) -> list[SeenLedgerEntry]: ...

    def get_session_info(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None: ...

    def get_latest_profile(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None: ...

    def get_allocated_container(self, identity_id: str) -> dict[str, Any] | None: ...


class FileInjectorClient(Protocol):
    """Host-side container file injection client (Security B Controller)."""

    def inject_file(
        self, container_id: str, proposal: FileArtifactProposal
    ) -> InjectFileResult: ...


class DbRowInserter(Protocol):
    """Host-side portal DB row inserter (deferred Controller endpoint)."""

    def insert_row(self, container_id: str, proposal: DbRowInsertProposal) -> bool: ...


class EventPublisher(Protocol):
    """Event stream publisher (e.g. ``honeytoken_planted`` on Redis ``events``)."""

    def publish_event(self, event: Mapping[str, Any]) -> None: ...


def _extract_profile_dict(raw_value: Any) -> dict[str, Any] | None:
    """Parse a ``profiles.raw`` JSON payload into the inner ``AttackerProfile`` dict.

    ``observability/db.py`` stores Brain's wrapped ``ProfileMessage`` JSON in
    ``profiles.raw`` (``{"schema_version", "session_id", "identity_id", "ts",
    "profile": {...}}``). This unwraps the inner ``"profile"`` dict so callers
    can pass it directly as the ``"profile"`` field of ``POST /generate-artifact``.
    """
    if isinstance(raw_value, str):
        try:
            parsed = json.loads(raw_value)
        except ValueError:
            return None
    elif isinstance(raw_value, Mapping):
        parsed = dict(raw_value)
    else:
        return None

    if not isinstance(parsed, Mapping):
        return None
    inner = parsed.get("profile")
    if isinstance(inner, Mapping):
        return dict(inner)
    if "goal" in parsed or "actor_type" in parsed:
        return dict(parsed)
    return None


def _is_missing_table_error(exc: sqlite3.OperationalError) -> bool:
    return "no such table" in str(exc).lower()


class SqliteSeenLedgerReader:
    """Read-only SQLite reader for Security D's ``sessions.db``.

    Tolerates startup ordering where ``sessions.db`` (or its tables) does not
    exist yet: lazily opens ``mode=ro`` + ``PRAGMA query_only = ON`` once the
    file appears and returns empty/``None`` results while absent.
    """

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path).resolve()
        self._encoded_path = quote(self._db_path.as_posix(), safe="/")
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        if self._db_path.is_file():
            self._ensure_conn()

    def _ensure_conn(self) -> sqlite3.Connection | None:
        with self._lock:
            if self._conn is not None:
                return self._conn
            if not self._db_path.is_file():
                return None
            try:
                conn = sqlite3.connect(
                    f"file:{self._encoded_path}?mode=ro",
                    uri=True,
                    timeout=5.0,
                    check_same_thread=False,
                )
            except sqlite3.OperationalError:
                return None
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON;")
            self._conn = conn
            return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def list_seen(self, identity_id: str) -> list[SeenLedgerEntry]:
        with self._lock:
            conn = self._ensure_conn()
            if conn is None:
                return []
            try:
                rows = conn.execute(
                    """
                    SELECT id, event_id, identity_id, session_id, ts, kind,
                           method, path, abs_path, query, status_code, redirect_location
                      FROM seen_ledger
                     WHERE identity_id = ?
                     ORDER BY id ASC;
                    """,
                    (identity_id,),
                ).fetchall()
            except sqlite3.OperationalError as exc:
                if _is_missing_table_error(exc):
                    return []
                raise
        return [
            SeenLedgerEntry(
                id=int(r["id"]) if r["id"] is not None else None,
                event_id=str(r["event_id"]),
                identity_id=str(r["identity_id"]),
                session_id=r["session_id"],
                ts=str(r["ts"]),
                kind=str(r["kind"]),
                method=r["method"],
                path=str(r["path"]),
                abs_path=r["abs_path"],
                query=r["query"],
                status_code=(
                    int(r["status_code"]) if r["status_code"] is not None else None
                ),
                redirect_location=r["redirect_location"],
            )
            for r in rows
        ]

    def get_session_info(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            conn = self._ensure_conn()
            if conn is None:
                return None
            try:
                if session_id is not None:
                    row = conn.execute(
                        """
                        SELECT session_id, identity_id, door, src_ip, username,
                               credential_kind, container_id, started_at, ended_at,
                               end_reason, duration_s
                          FROM sessions
                         WHERE identity_id = ? AND session_id = ?
                         LIMIT 1;
                        """,
                        (identity_id, session_id),
                    ).fetchone()
                else:
                    row = conn.execute(
                        """
                        SELECT session_id, identity_id, door, src_ip, username,
                               credential_kind, container_id, started_at, ended_at,
                               end_reason, duration_s
                          FROM sessions
                         WHERE identity_id = ?
                         ORDER BY started_at DESC, rowid DESC
                         LIMIT 1;
                        """,
                        (identity_id,),
                    ).fetchone()
            except sqlite3.OperationalError as exc:
                if _is_missing_table_error(exc):
                    return None
                raise
        if row is None:
            return None
        info = dict(row)
        info["login_user"] = info.get("username")
        return info

    def get_latest_profile(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None:
        """Return the latest ``AttackerProfile`` dict for ``identity_id``.

        When ``session_id`` is given, prefers the latest profile matching both
        ``identity_id`` and ``session_id`` and falls back to the latest profile
        for ``identity_id`` alone. The returned dict is unwrapped from the
        ``ProfileMessage`` envelope so it can be passed directly as ``profile``
        to Brain's ``POST /generate-artifact``.
        """
        with self._lock:
            conn = self._ensure_conn()
            if conn is None:
                return None
            try:
                row = None
                if session_id is not None:
                    row = conn.execute(
                        """
                        SELECT raw
                          FROM profiles
                         WHERE identity_id = ? AND session_id = ?
                         ORDER BY id DESC
                         LIMIT 1;
                        """,
                        (identity_id, session_id),
                    ).fetchone()
                if row is None:
                    row = conn.execute(
                        """
                        SELECT raw
                          FROM profiles
                         WHERE identity_id = ?
                         ORDER BY id DESC
                         LIMIT 1;
                        """,
                        (identity_id,),
                    ).fetchone()
            except sqlite3.OperationalError as exc:
                if _is_missing_table_error(exc):
                    return None
                raise
        if row is None:
            return None
        return _extract_profile_dict(row["raw"])

    def get_allocated_container(self, identity_id: str) -> dict[str, Any] | None:
        """Return latest ``container_allocated`` metadata for ``identity_id``."""
        with self._lock:
            conn = self._ensure_conn()
            if conn is None:
                return None
            try:
                row = conn.execute(
                    """
                    SELECT payload
                      FROM events
                     WHERE identity_id = ? AND type = 'container_allocated'
                     ORDER BY ts DESC, rowid DESC
                     LIMIT 1;
                    """,
                    (identity_id,),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                if _is_missing_table_error(exc):
                    return None
                raise
        if row is None:
            return None
        try:
            payload = json.loads(str(row["payload"]))
        except ValueError:
            return None
        if not isinstance(payload, Mapping):
            return None
        container_id = payload.get("container_id")
        if not isinstance(container_id, str) or not container_id:
            return None
        raw_sync = payload.get("last_sync_at")
        last_sync_at = raw_sync if isinstance(raw_sync, str) and raw_sync else None
        return {
            "container_id": container_id,
            "reused": bool(payload.get("reused", False)),
            "last_sync_at": last_sync_at,
        }


class InMemorySeenLedgerReader:
    """Deterministic in-memory ``SeenLedgerReader`` for unit tests."""

    def __init__(
        self,
        entries_by_identity: Mapping[str, Sequence[SeenLedgerEntry]] | None = None,
        sessions_by_identity: Mapping[str, Mapping[str, Any]] | None = None,
        profiles_by_identity: Mapping[str, Mapping[str, Any]] | None = None,
        allocated_by_identity: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        self._entries: dict[str, list[SeenLedgerEntry]] = {
            k: list(v) for k, v in (entries_by_identity or {}).items()
        }
        self._sessions: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in (sessions_by_identity or {}).items()
        }
        self._sessions_by_id: dict[tuple[str, str], dict[str, Any]] = {}
        for ident, info in self._sessions.items():
            sid = info.get("session_id")
            if isinstance(sid, str) and sid:
                self._sessions_by_id[(ident, sid)] = dict(info)

        self._profiles: dict[str, dict[str, Any]] = {}
        self._profiles_by_session: dict[tuple[str, str], dict[str, Any]] = {}
        for ident, prof in (profiles_by_identity or {}).items():
            extracted = _extract_profile_dict(prof)
            if extracted is not None:
                self._profiles[ident] = extracted

        self._allocated: dict[str, dict[str, Any]] = {}
        for ident, alloc in (allocated_by_identity or {}).items():
            self.set_allocated_container(ident, alloc)

    def add_entry(self, identity_id: str, entry: SeenLedgerEntry) -> None:
        self._entries.setdefault(identity_id, []).append(entry)

    def set_session_info(self, identity_id: str, info: Mapping[str, Any]) -> None:
        data = dict(info)
        if "login_user" not in data and "username" in data:
            data["login_user"] = data["username"]
        self._sessions[identity_id] = data
        sid = data.get("session_id")
        if isinstance(sid, str) and sid:
            self._sessions_by_id[(identity_id, sid)] = dict(data)

    def set_profile(
        self,
        identity_id: str,
        profile: Mapping[str, Any],
        *,
        session_id: str | None = None,
    ) -> None:
        extracted = _extract_profile_dict(profile)
        if extracted is None:
            raise ValueError("profile must be a ProfileMessage or AttackerProfile dict")
        self._profiles[identity_id] = dict(extracted)
        if session_id is not None:
            self._profiles_by_session[(identity_id, session_id)] = dict(extracted)

    def set_allocated_container(
        self, identity_id: str, container_info: Mapping[str, Any]
    ) -> None:
        container_id = container_info.get("container_id")
        if not isinstance(container_id, str) or not container_id:
            raise ValueError("container_info must include non-empty container_id")
        raw_sync = container_info.get("last_sync_at")
        self._allocated[identity_id] = {
            "container_id": container_id,
            "reused": bool(container_info.get("reused", False)),
            "last_sync_at": (
                raw_sync if isinstance(raw_sync, str) and raw_sync else None
            ),
        }

    def list_seen(self, identity_id: str) -> list[SeenLedgerEntry]:
        return list(self._entries.get(identity_id, ()))

    def get_session_info(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None:
        if session_id is not None:
            info = self._sessions_by_id.get((identity_id, session_id))
        else:
            info = self._sessions.get(identity_id)
        if info is None:
            return None
        result = dict(info)
        if "login_user" not in result and "username" in result:
            result["login_user"] = result["username"]
        return result

    def get_latest_profile(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None:
        if session_id is not None:
            prof = self._profiles_by_session.get((identity_id, session_id))
            if prof is not None:
                return dict(prof)
        prof = self._profiles.get(identity_id)
        return dict(prof) if prof is not None else None

    def get_allocated_container(self, identity_id: str) -> dict[str, Any] | None:
        alloc = self._allocated.get(identity_id)
        return dict(alloc) if alloc is not None else None


def _infer_home_owner(target_path: str, fallback: str) -> str:
    if target_path.startswith("/home/"):
        parts = target_path.split("/")
        if len(parts) >= 3 and parts[2] in _KNOWN_CONTAINER_ACCOUNTS:
            return parts[2]
    return fallback


def _normalize_brain_mtime(raw_mtime: Any) -> str | None:
    if raw_mtime is None:
        return None
    if not isinstance(raw_mtime, str):
        raise TypeError("mtime must be an ISO-8601 string or null")
    try:
        parsed = datetime.fromisoformat(raw_mtime)
    except ValueError:
        return raw_mtime
    if parsed.tzinfo is None:
        return raw_mtime
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_brain_v02_artifact(
    payload: Mapping[str, Any],
    *,
    default_owner: str = "deploy",
    default_group: str | None = None,
    default_mode: str = "0640",
    rationale: str | None = None,
) -> FileArtifactProposal:
    """Translate an AI ``brain/contracts.py`` v0.2 ``GeneratedArtifact`` dict.

    Isolates Brain's provisional PR #24 field layout in a single function so any
    upstream schema change requires updating only this adapter.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("artifact payload must be a JSON object")

    unknown_keys = set(payload.keys()) - BRAIN_V02_ALLOWED_KEYS
    if unknown_keys:
        raise ValueError(
            f"unknown GeneratedArtifact fields: {', '.join(sorted(unknown_keys))}"
        )

    schema_version = payload.get("schema_version", BRAIN_V02_SCHEMA_VERSION)
    if schema_version != BRAIN_V02_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported GeneratedArtifact schema_version: {schema_version!r}"
        )

    artifact_type = payload.get("artifact_type")
    if (
        not isinstance(artifact_type, str)
        or artifact_type not in BRAIN_V02_ARTIFACT_TYPES
    ):
        raise ValueError(f"invalid or missing artifact_type: {artifact_type!r}")

    target_path = payload.get("target_path")
    if not isinstance(target_path, str) or len(target_path) < 2:
        raise ValueError("target_path must be a non-empty string")

    content = payload.get("content")
    if not isinstance(content, str):
        raise TypeError("content must be a string")

    honeytoken_kind = payload.get("honeytoken_kind")
    if honeytoken_kind is not None and not isinstance(honeytoken_kind, str):
        raise ValueError("honeytoken_kind must be a string or null")

    raw_owner = payload.get("owner")
    if raw_owner is not None and not isinstance(raw_owner, str):
        raise ValueError("owner must be a string or null")
    owner = (
        raw_owner
        if raw_owner is not None
        else _infer_home_owner(target_path, default_owner)
    )

    raw_group = payload.get("group")
    if raw_group is not None and not isinstance(raw_group, str):
        raise ValueError("group must be a string or null")
    group = raw_group if raw_group is not None else (default_group or owner)

    raw_mode = payload.get("mode")
    if raw_mode is not None and not isinstance(raw_mode, str):
        raise ValueError("mode must be a string or null")
    mode = (
        raw_mode
        if raw_mode is not None
        else _DEFAULT_MODE_BY_ARTIFACT_TYPE.get(artifact_type, default_mode)
    )

    mtime = _normalize_brain_mtime(payload.get("mtime"))

    raw_entities = payload.get("referenced_entities")
    entities_list: list[str] = []
    seen_entities: set[str] = set()
    if raw_entities is not None:
        if not isinstance(raw_entities, Mapping):
            raise ValueError("referenced_entities must be an object or null")
        bad_entity_keys = set(raw_entities.keys()) - BRAIN_V02_ENTITY_KEYS
        if bad_entity_keys:
            raise ValueError(
                "unknown referenced_entities keys: "
                + ", ".join(sorted(bad_entity_keys))
            )
        for key in ("staff_usernames", "customer_codes", "project_codes", "hosts"):
            vals = raw_entities.get(key, ())
            if not isinstance(vals, Sequence) or isinstance(vals, (str, bytes)):
                raise TypeError(f"referenced_entities.{key} must be a list of strings")
            for item in vals:
                if not isinstance(item, str):
                    raise TypeError(
                        f"referenced_entities.{key} entries must be strings"
                    )
                if item and item not in seen_entities:
                    seen_entities.add(item)
                    entities_list.append(item)

    return FileArtifactProposal(
        target_path=target_path,
        content=content,
        owner=owner,
        group=group,
        mode=mode,
        mtime=mtime,
        honeytoken_kind=honeytoken_kind,
        referenced_entities=tuple(entities_list),
        referenced_dates=(),
        artifact_type=artifact_type,
        rationale=rationale,
    )


def build_controller_inject_payload(proposal: FileArtifactProposal) -> dict[str, Any]:
    """Build the exact JSON body for Security B's ``POST /containers/{id}/inject``."""
    content_b64 = base64.b64encode(proposal.content.encode("utf-8")).decode("ascii")
    return {
        "path": proposal.target_path,
        "content_b64": content_b64,
        "mode": proposal.mode,
        "owner": proposal.owner,
        "group": proposal.group,
        "mtime": proposal.mtime,
    }
