"""Protocol boundaries and external contract translators for ``decoy/injector/``.

Isolates ``decoy/`` from external schemas:
- Security D's ``sessions.db`` (``SqliteSeenLedgerReader`` opened read-only)
- AI's ``brain/contracts.py`` v0.2 ``GeneratedArtifact`` (``parse_brain_v02_artifact``)
- Security B's ``POST /containers/{id}/inject`` (``build_controller_inject_payload``)
"""

from __future__ import annotations

import base64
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
    """Read-only interface over Security D's ``seen_ledger`` and ``sessions``."""

    def list_seen(self, identity_id: str) -> list[SeenLedgerEntry]: ...

    def get_session_info(
        self, identity_id: str, *, session_id: str | None = None
    ) -> dict[str, Any] | None: ...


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


class SqliteSeenLedgerReader:
    """Read-only SQLite reader for Security D's ``sessions.db``."""

    def __init__(self, db_path: str | Path) -> None:
        resolved = Path(db_path).resolve()
        encoded_path = quote(resolved.as_posix(), safe="/")
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            f"file:{encoded_path}?mode=ro",
            uri=True,
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA query_only = ON;")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def list_seen(self, identity_id: str) -> list[SeenLedgerEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, event_id, identity_id, session_id, ts, kind,
                       method, path, abs_path, query, status_code, redirect_location
                  FROM seen_ledger
                 WHERE identity_id = ?
                 ORDER BY id ASC;
                """,
                (identity_id,),
            ).fetchall()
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
            if session_id is not None:
                row = self._conn.execute(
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
                row = self._conn.execute(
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
        if row is None:
            return None
        info = dict(row)
        info["login_user"] = info.get("username")
        return info


class InMemorySeenLedgerReader:
    """Deterministic in-memory ``SeenLedgerReader`` for unit tests."""

    def __init__(
        self,
        entries_by_identity: Mapping[str, Sequence[SeenLedgerEntry]] | None = None,
        sessions_by_identity: Mapping[str, Mapping[str, Any]] | None = None,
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
