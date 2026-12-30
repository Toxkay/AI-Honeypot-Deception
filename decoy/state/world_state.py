"""Sole-owner SQLite World State store for per-attacker decoy containers.

Tracks baseline seeded files and portal database rows alongside runtime
injections and outside-the-cage honeytoken registrations, strictly partitioned
by opaque ``identity_id``.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import sqlite3
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ROOTFS_MANIFEST_PATH = REPO_ROOT / "decoy" / "image" / "rootfs_manifest.json"

ISO_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
PORTAL_TABLES: tuple[str, ...] = (
    "users",
    "customers",
    "orders",
    "invoices",
    "api_keys",
    "audit_log",
)
VALID_TABLES: frozenset[str] = frozenset(PORTAL_TABLES)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS worlds (
    identity_id   TEXT PRIMARY KEY,
    container_id  TEXT NOT NULL,
    login_user    TEXT NOT NULL,
    last_sync_at  TEXT NOT NULL,
    source_host   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS world_files (
    identity_id   TEXT NOT NULL REFERENCES worlds(identity_id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    owner         TEXT NOT NULL,
    group_name    TEXT NOT NULL,
    mode          TEXT NOT NULL,
    mtime         TEXT,
    sha256        TEXT,
    source        TEXT NOT NULL CHECK (source IN ('baseline', 'injected')),
    created_at    TEXT NOT NULL,
    PRIMARY KEY (identity_id, path)
);

CREATE TABLE IF NOT EXISTS world_db_rows (
    identity_id   TEXT NOT NULL REFERENCES worlds(identity_id) ON DELETE CASCADE,
    table_name    TEXT NOT NULL,
    pk_int        INTEGER NOT NULL,
    unique_key    TEXT,
    fk_refs_json  TEXT NOT NULL DEFAULT '{}',
    record_ts     TEXT,
    summary_json  TEXT NOT NULL DEFAULT '{}',
    source        TEXT NOT NULL CHECK (source IN ('baseline', 'injected')),
    created_at    TEXT NOT NULL,
    PRIMARY KEY (identity_id, table_name, pk_int)
);

CREATE INDEX IF NOT EXISTS idx_world_db_rows_unique
    ON world_db_rows(identity_id, table_name, unique_key);
CREATE INDEX IF NOT EXISTS idx_world_db_rows_ts
    ON world_db_rows(identity_id, table_name, record_ts);

CREATE TABLE IF NOT EXISTS world_honeytokens (
    token_id      TEXT PRIMARY KEY,
    identity_id   TEXT NOT NULL REFERENCES worlds(identity_id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    target_path   TEXT,
    db_table      TEXT,
    db_pk         INTEGER,
    planted_at    TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_world_honeytokens_identity
    ON world_honeytokens(identity_id);
"""


class WorldStateCollisionError(ValueError):
    """Raised when a file path, primary key, unique key, or token ID collides."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime(ISO_UTC_FORMAT)


def _json_dumps(value: Mapping[str, Any] | None) -> str:
    return json.dumps(
        dict(value) if value else {}, sort_keys=True, separators=(",", ":")
    )


def _load_manifest_arg(manifest: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(manifest, (str, Path)):
        return json.loads(Path(manifest).read_text(encoding="utf-8"))
    return dict(manifest)


def _validate_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"path must be absolute: {path!r}")
    if "\x00" in path:
        raise ValueError(f"path contains null byte: {path!r}")
    if ".." in path.split("/"):
        raise ValueError(f"path must not contain '..': {path!r}")
    if posixpath.normpath(path) != path:
        raise ValueError(f"path must be normalized: {path!r}")
    return path


def _validate_table_name(table_name: str) -> str:
    if table_name not in VALID_TABLES:
        raise ValueError(f"unknown portal table: {table_name!r}")
    return table_name


def _file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class WorldStateStore:
    """Sole-owner SQLite store backing ``world_state.db``."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path_str = str(db_path)
        if self._db_path_str != ":memory:":
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path_str,
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _require_world(self, identity_id: str) -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM worlds WHERE identity_id = ?;",
                (identity_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown world for identity_id: {identity_id!r}")

    def init_world(
        self,
        identity_id: str,
        *,
        container_id: str,
        login_user: str,
        last_sync_at: str | None = None,
        source_host: str | None = None,
        seed_manifest: Mapping[str, Any] | str | Path,
        rootfs_manifest: Mapping[str, Any] | str | Path = DEFAULT_ROOTFS_MANIFEST_PATH,
        repo_root: Path | None = None,
        reset_on_container_swap: bool = False,
    ) -> bool:
        """Seed baseline files and DB rows for ``identity_id`` idempotently.

        Returns ``True`` if a new world was created (or replaced when
        ``reset_on_container_swap=True`` and ``container_id`` changed), or
        ``False`` if ``identity_id`` was already initialized with the same
        container (or ``reset_on_container_swap=False``).
        """
        if not identity_id:
            raise ValueError("identity_id must be non-empty")
        if not container_id:
            raise ValueError("container_id must be non-empty")
        if not login_user:
            raise ValueError("login_user must be non-empty")

        with self._lock:
            existing = self._conn.execute(
                "SELECT container_id FROM worlds WHERE identity_id = ?;",
                (identity_id,),
            ).fetchone()
            if existing is not None:
                if (
                    reset_on_container_swap
                    and str(existing["container_id"]) != container_id
                ):
                    self.replace_container(
                        identity_id,
                        container_id=container_id,
                        login_user=login_user,
                        last_sync_at=last_sync_at,
                        source_host=source_host,
                        seed_manifest=seed_manifest,
                        rootfs_manifest=rootfs_manifest,
                        repo_root=repo_root,
                    )
                    return True
                return False

            seed_data = _load_manifest_arg(seed_manifest)
            rootfs_data = _load_manifest_arg(rootfs_manifest)
            resolved_root = repo_root or REPO_ROOT

            effective_sync_at = last_sync_at or str(seed_data["last_sync_at"])
            effective_source_host = source_host or str(seed_data["source_host"])
            now_iso = _utc_now_iso()

            baseline_files = _extract_baseline_files(
                identity_id=identity_id,
                rootfs_data=rootfs_data,
                default_mtime=effective_sync_at,
                created_at=now_iso,
                repo_root=resolved_root,
            )
            baseline_db_rows = _extract_baseline_db_rows(
                identity_id=identity_id,
                seed_data=seed_data,
                created_at=now_iso,
            )

            with self._conn:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO worlds (
                        identity_id, container_id, login_user,
                        last_sync_at, source_host, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        identity_id,
                        container_id,
                        login_user,
                        effective_sync_at,
                        effective_source_host,
                        now_iso,
                        now_iso,
                    ),
                )
                if cur.rowcount == 0:
                    return False

                self._conn.executemany(
                    """
                    INSERT INTO world_files (
                        identity_id, path, owner, group_name, mode,
                        mtime, sha256, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    baseline_files,
                )
                self._conn.executemany(
                    """
                    INSERT INTO world_db_rows (
                        identity_id, table_name, pk_int, unique_key,
                        fk_refs_json, record_ts, summary_json, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    baseline_db_rows,
                )
            return True

    def replace_container(
        self,
        identity_id: str,
        *,
        container_id: str,
        login_user: str,
        last_sync_at: str | None = None,
        source_host: str | None = None,
        seed_manifest: Mapping[str, Any] | str | Path,
        rootfs_manifest: Mapping[str, Any] | str | Path = DEFAULT_ROOTFS_MANIFEST_PATH,
        repo_root: Path | None = None,
    ) -> None:
        """Atomically replace a stale/dead container's world state with fresh baseline."""
        if not identity_id:
            raise ValueError("identity_id must be non-empty")
        if not container_id:
            raise ValueError("container_id must be non-empty")
        if not login_user:
            raise ValueError("login_user must be non-empty")

        seed_data = _load_manifest_arg(seed_manifest)
        rootfs_data = _load_manifest_arg(rootfs_manifest)
        resolved_root = repo_root or REPO_ROOT

        effective_sync_at = last_sync_at or str(seed_data["last_sync_at"])
        effective_source_host = source_host or str(seed_data["source_host"])
        now_iso = _utc_now_iso()

        baseline_files = _extract_baseline_files(
            identity_id=identity_id,
            rootfs_data=rootfs_data,
            default_mtime=effective_sync_at,
            created_at=now_iso,
            repo_root=resolved_root,
        )
        baseline_db_rows = _extract_baseline_db_rows(
            identity_id=identity_id,
            seed_data=seed_data,
            created_at=now_iso,
        )

        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM worlds WHERE identity_id = ?;",
                (identity_id,),
            )
            self._conn.execute(
                """
                INSERT INTO worlds (
                    identity_id, container_id, login_user,
                    last_sync_at, source_host, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    identity_id,
                    container_id,
                    login_user,
                    effective_sync_at,
                    effective_source_host,
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.executemany(
                """
                INSERT INTO world_files (
                    identity_id, path, owner, group_name, mode,
                    mtime, sha256, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                baseline_files,
            )
            self._conn.executemany(
                """
                INSERT INTO world_db_rows (
                    identity_id, table_name, pk_int, unique_key,
                    fk_refs_json, record_ts, summary_json, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                baseline_db_rows,
            )

    def record_injected_file(
        self,
        identity_id: str,
        *,
        path: str,
        owner: str,
        group_name: str,
        mode: str,
        mtime: str | None = None,
        sha256: str | None = None,
        content: bytes | str | None = None,
        created_at: str | None = None,
    ) -> None:
        """Record a newly injected container file; refuses collisions."""
        norm_path = _validate_path(path)
        self._require_world(identity_id)

        if sha256 is None and content is not None:
            raw = content.encode("utf-8") if isinstance(content, str) else content
            sha256 = hashlib.sha256(raw).hexdigest()

        ts = created_at or _utc_now_iso()
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO world_files (
                        identity_id, path, owner, group_name, mode,
                        mtime, sha256, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'injected', ?);
                    """,
                    (
                        identity_id,
                        norm_path,
                        owner,
                        group_name,
                        mode,
                        mtime,
                        sha256,
                        ts,
                    ),
                )
                self._conn.execute(
                    "UPDATE worlds SET updated_at = ? WHERE identity_id = ?;",
                    (ts, identity_id),
                )
        except sqlite3.IntegrityError as exc:
            raise WorldStateCollisionError(
                f"file path already exists for {identity_id!r}: {norm_path}"
            ) from exc

    def record_injected_file_with_honeytoken(
        self,
        identity_id: str,
        *,
        path: str,
        owner: str,
        group_name: str,
        mode: str,
        token_id: str,
        kind: str,
        mtime: str | None = None,
        sha256: str | None = None,
        content: bytes | str | None = None,
        created_at: str | None = None,
        planted_at: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Atomically record an injected file and its honeytoken in one transaction."""
        norm_path = _validate_path(path)
        if not token_id:
            raise ValueError("token_id must be non-empty")
        if not kind:
            raise ValueError("kind must be non-empty")
        self._require_world(identity_id)

        if sha256 is None and content is not None:
            raw = content.encode("utf-8") if isinstance(content, str) else content
            sha256 = hashlib.sha256(raw).hexdigest()

        ts = created_at or _utc_now_iso()
        ht_ts = planted_at or ts
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO world_files (
                        identity_id, path, owner, group_name, mode,
                        mtime, sha256, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'injected', ?);
                    """,
                    (
                        identity_id,
                        norm_path,
                        owner,
                        group_name,
                        mode,
                        mtime,
                        sha256,
                        ts,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO world_honeytokens (
                        token_id, identity_id, kind, target_path,
                        db_table, db_pk, planted_at, metadata_json
                    ) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?);
                    """,
                    (
                        token_id,
                        identity_id,
                        kind,
                        norm_path,
                        ht_ts,
                        _json_dumps(metadata),
                    ),
                )
                self._conn.execute(
                    "UPDATE worlds SET updated_at = ? WHERE identity_id = ?;",
                    (ht_ts, identity_id),
                )
        except sqlite3.IntegrityError as exc:
            raise WorldStateCollisionError(
                f"atomic file/honeytoken collision for {identity_id!r}: {norm_path} / {token_id!r}"
            ) from exc

    def record_injected_db_row(
        self,
        identity_id: str,
        *,
        table_name: str,
        pk_int: int,
        unique_key: str | None = None,
        fk_refs: Mapping[str, Any] | None = None,
        record_ts: str | None = None,
        summary: Mapping[str, Any] | None = None,
        created_at: str | None = None,
    ) -> None:
        """Record a newly injected portal DB row; refuses PK or unique_key collisions."""
        table = _validate_table_name(table_name)
        if not isinstance(pk_int, int) or isinstance(pk_int, bool) or pk_int <= 0:
            raise ValueError(f"pk_int must be a positive integer: {pk_int!r}")
        self._require_world(identity_id)

        ts = created_at or _utc_now_iso()
        try:
            with self._lock, self._conn:
                if unique_key is not None and self.unique_key_exists(
                    identity_id, table, unique_key
                ):
                    raise WorldStateCollisionError(
                        f"unique_key {unique_key!r} already exists in {table} for {identity_id!r}"
                    )
                self._conn.execute(
                    """
                    INSERT INTO world_db_rows (
                        identity_id, table_name, pk_int, unique_key,
                        fk_refs_json, record_ts, summary_json, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'injected', ?);
                    """,
                    (
                        identity_id,
                        table,
                        pk_int,
                        unique_key,
                        _json_dumps(fk_refs),
                        record_ts,
                        _json_dumps(summary),
                        ts,
                    ),
                )
                self._conn.execute(
                    "UPDATE worlds SET updated_at = ? WHERE identity_id = ?;",
                    (ts, identity_id),
                )
        except sqlite3.IntegrityError as exc:
            raise WorldStateCollisionError(
                f"primary key {pk_int} already exists in {table} for {identity_id!r}"
            ) from exc

    def record_injected_db_rows_with_honeytoken(
        self,
        identity_id: str,
        *,
        table_name: str,
        pk_int: int,
        token_id: str,
        kind: str,
        unique_key: str | None = None,
        fk_refs: Mapping[str, Any] | None = None,
        record_ts: str | None = None,
        summary: Mapping[str, Any] | None = None,
        audit_entry: Mapping[str, Any] | None = None,
        created_at: str | None = None,
        planted_at: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Atomically record DB row, optional paired audit_log row, and honeytoken."""
        table = _validate_table_name(table_name)
        if not isinstance(pk_int, int) or isinstance(pk_int, bool) or pk_int <= 0:
            raise ValueError(f"pk_int must be a positive integer: {pk_int!r}")
        if not token_id:
            raise ValueError("token_id must be non-empty")
        if not kind:
            raise ValueError("kind must be non-empty")
        self._require_world(identity_id)

        ts = created_at or _utc_now_iso()
        ht_ts = planted_at or ts
        try:
            with self._lock, self._conn:
                if unique_key is not None and self.unique_key_exists(
                    identity_id, table, unique_key
                ):
                    raise WorldStateCollisionError(
                        f"unique_key {unique_key!r} already exists in {table} for {identity_id!r}"
                    )
                self._conn.execute(
                    """
                    INSERT INTO world_db_rows (
                        identity_id, table_name, pk_int, unique_key,
                        fk_refs_json, record_ts, summary_json, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'injected', ?);
                    """,
                    (
                        identity_id,
                        table,
                        pk_int,
                        unique_key,
                        _json_dumps(fk_refs),
                        record_ts,
                        _json_dumps(summary),
                        ts,
                    ),
                )
                if audit_entry is not None:
                    next_audit_pk = self.get_max_pk(identity_id, "audit_log") + 1
                    audit_ts = str(audit_entry["ts"])
                    audit_summary = {
                        "id": next_audit_pk,
                        "ts": audit_ts,
                        "username": str(audit_entry["username"]),
                        "action": str(audit_entry["action"]),
                    }
                    self._conn.execute(
                        """
                        INSERT INTO world_db_rows (
                            identity_id, table_name, pk_int, unique_key,
                            fk_refs_json, record_ts, summary_json, source, created_at
                        ) VALUES (?, 'audit_log', ?, NULL, '{}', ?, ?, 'injected', ?);
                        """,
                        (
                            identity_id,
                            next_audit_pk,
                            audit_ts,
                            _json_dumps(audit_summary),
                            ts,
                        ),
                    )
                self._conn.execute(
                    """
                    INSERT INTO world_honeytokens (
                        token_id, identity_id, kind, target_path,
                        db_table, db_pk, planted_at, metadata_json
                    ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?);
                    """,
                    (
                        token_id,
                        identity_id,
                        kind,
                        table,
                        pk_int,
                        ht_ts,
                        _json_dumps(metadata),
                    ),
                )
                self._conn.execute(
                    "UPDATE worlds SET updated_at = ? WHERE identity_id = ?;",
                    (ht_ts, identity_id),
                )
        except sqlite3.IntegrityError as exc:
            raise WorldStateCollisionError(
                f"atomic DB/honeytoken collision for {identity_id!r}: {table}#{pk_int} / {token_id!r}"
            ) from exc

    def record_honeytoken(
        self,
        identity_id: str,
        *,
        token_id: str,
        kind: str,
        target_path: str | None = None,
        db_table: str | None = None,
        db_pk: int | None = None,
        planted_at: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Record an outside-the-cage honeytoken mapping for ``identity_id``."""
        if not token_id:
            raise ValueError("token_id must be non-empty")
        if not kind:
            raise ValueError("kind must be non-empty")
        if target_path is not None:
            target_path = _validate_path(target_path)
        if db_table is not None:
            db_table = _validate_table_name(db_table)
        self._require_world(identity_id)

        ts = planted_at or _utc_now_iso()
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO world_honeytokens (
                        token_id, identity_id, kind, target_path,
                        db_table, db_pk, planted_at, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        token_id,
                        identity_id,
                        kind,
                        target_path,
                        db_table,
                        db_pk,
                        ts,
                        _json_dumps(metadata),
                    ),
                )
                self._conn.execute(
                    "UPDATE worlds SET updated_at = ? WHERE identity_id = ?;",
                    (ts, identity_id),
                )
        except sqlite3.IntegrityError as exc:
            raise WorldStateCollisionError(
                f"honeytoken token_id already recorded: {token_id!r}"
            ) from exc

    def token_id_exists(self, token_id: str) -> bool:
        """Return True if ``token_id`` is already recorded in ``world_honeytokens``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM world_honeytokens WHERE token_id = ?;",
                (token_id,),
            ).fetchone()
        return row is not None

    def update_sync_status(
        self,
        identity_id: str,
        *,
        last_sync_at: str,
        source_host: str | None = None,
    ) -> None:
        """Update the recorded sync timestamp (and optional source host) for a world."""
        self._require_world(identity_id)
        now_iso = _utc_now_iso()
        with self._lock, self._conn:
            if source_host is not None:
                self._conn.execute(
                    """
                    UPDATE worlds
                       SET last_sync_at = ?, source_host = ?, updated_at = ?
                     WHERE identity_id = ?;
                    """,
                    (last_sync_at, source_host, now_iso, identity_id),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE worlds
                       SET last_sync_at = ?, updated_at = ?
                     WHERE identity_id = ?;
                    """,
                    (last_sync_at, now_iso, identity_id),
                )

    def path_exists(self, identity_id: str, path: str) -> bool:
        norm_path = posixpath.normpath(path) if path.startswith("/") else path
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM world_files WHERE identity_id = ? AND path = ?;",
                (identity_id, norm_path),
            ).fetchone()
        return row is not None

    def list_paths(self, identity_id: str, *, source: str | None = None) -> list[str]:
        with self._lock:
            if source is not None:
                if source not in ("baseline", "injected"):
                    raise ValueError(f"invalid file source: {source!r}")
                rows = self._conn.execute(
                    """
                    SELECT path FROM world_files
                     WHERE identity_id = ? AND source = ?
                     ORDER BY path ASC;
                    """,
                    (identity_id, source),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT path FROM world_files
                     WHERE identity_id = ?
                     ORDER BY path ASC;
                    """,
                    (identity_id,),
                ).fetchall()
        return [str(r["path"]) for r in rows]

    def list_files(
        self, identity_id: str, *, source: str | None = None
    ) -> list[dict[str, Any]]:
        """Return all ``world_files`` rows for ``identity_id`` ordered by path."""
        with self._lock:
            if source is not None:
                if source not in ("baseline", "injected"):
                    raise ValueError(f"invalid file source: {source!r}")
                rows = self._conn.execute(
                    """
                    SELECT identity_id, path, owner, group_name, mode,
                           mtime, sha256, source, created_at
                      FROM world_files
                     WHERE identity_id = ? AND source = ?
                     ORDER BY path ASC;
                    """,
                    (identity_id, source),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT identity_id, path, owner, group_name, mode,
                           mtime, sha256, source, created_at
                      FROM world_files
                     WHERE identity_id = ?
                     ORDER BY path ASC;
                    """,
                    (identity_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_file(self, identity_id: str, path: str) -> dict[str, Any] | None:
        norm_path = posixpath.normpath(path) if path.startswith("/") else path
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM world_files WHERE identity_id = ? AND path = ?;",
                (identity_id, norm_path),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_max_pk(self, identity_id: str, table_name: str) -> int:
        table = _validate_table_name(table_name)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT MAX(pk_int) AS max_pk FROM world_db_rows
                 WHERE identity_id = ? AND table_name = ?;
                """,
                (identity_id, table),
            ).fetchone()
        return (
            int(row["max_pk"]) if row is not None and row["max_pk"] is not None else 0
        )

    def get_table_max_pks(self, identity_id: str) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT table_name, MAX(pk_int) AS max_pk
                  FROM world_db_rows
                 WHERE identity_id = ?
                 GROUP BY table_name;
                """,
                (identity_id,),
            ).fetchall()
        max_by_table = {str(r["table_name"]): int(r["max_pk"]) for r in rows}
        return {table: max_by_table.get(table, 0) for table in PORTAL_TABLES}

    def pk_exists(self, identity_id: str, table_name: str, pk_int: int) -> bool:
        table = _validate_table_name(table_name)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM world_db_rows
                 WHERE identity_id = ? AND table_name = ? AND pk_int = ?;
                """,
                (identity_id, table, pk_int),
            ).fetchone()
        return row is not None

    def unique_key_exists(
        self, identity_id: str, table_name: str, unique_key: str
    ) -> bool:
        table = _validate_table_name(table_name)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM world_db_rows
                 WHERE identity_id = ? AND table_name = ? AND unique_key = ?;
                """,
                (identity_id, table, unique_key),
            ).fetchone()
        return row is not None

    def get_max_timestamp(self, identity_id: str, table_name: str) -> str | None:
        table = _validate_table_name(table_name)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT MAX(record_ts) AS max_ts FROM world_db_rows
                 WHERE identity_id = ? AND table_name = ? AND record_ts IS NOT NULL;
                """,
                (identity_id, table),
            ).fetchone()
        if row is None or row["max_ts"] is None:
            return None
        return str(row["max_ts"])

    def list_db_rows(
        self,
        identity_id: str,
        table_name: str,
        *,
        limit: int | None = None,
        descending: bool = False,
    ) -> list[dict[str, Any]]:
        table = _validate_table_name(table_name)
        order = "DESC" if descending else "ASC"
        sql = (
            "SELECT table_name, pk_int, unique_key, fk_refs_json, record_ts, "
            "summary_json, source, created_at "
            "FROM world_db_rows "
            f"WHERE identity_id = ? AND table_name = ? ORDER BY pk_int {order}"
        )
        params: list[Any] = [identity_id, table]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [
            {
                "table_name": str(r["table_name"]),
                "pk_int": int(r["pk_int"]),
                "unique_key": r["unique_key"],
                "fk_refs": json.loads(r["fk_refs_json"]),
                "record_ts": r["record_ts"],
                "summary": json.loads(r["summary_json"]),
                "source": str(r["source"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def get_world(self, identity_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM worlds WHERE identity_id = ?;",
                (identity_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_honeytokens(self, identity_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT token_id, identity_id, kind, target_path, db_table, db_pk,
                       planted_at, metadata_json
                  FROM world_honeytokens
                 WHERE identity_id = ?
                 ORDER BY planted_at ASC, token_id ASC;
                """,
                (identity_id,),
            ).fetchall()
        return [
            {
                "token_id": str(r["token_id"]),
                "identity_id": str(r["identity_id"]),
                "kind": str(r["kind"]),
                "target_path": r["target_path"],
                "db_table": r["db_table"],
                "db_pk": r["db_pk"],
                "planted_at": str(r["planted_at"]),
                "metadata": json.loads(r["metadata_json"]),
            }
            for r in rows
        ]


def _extract_baseline_files(
    *,
    identity_id: str,
    rootfs_data: Mapping[str, Any],
    default_mtime: str,
    created_at: str,
    repo_root: Path,
) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    seen_paths: set[str] = set()
    manifest_mtime = str(rootfs_data.get("last_sync_at") or default_mtime)

    for entry in rootfs_data.get("files", ()):
        dest = _validate_path(str(entry["dest"]))
        if dest in seen_paths:
            raise WorldStateCollisionError(f"duplicate baseline file path: {dest}")
        seen_paths.add(dest)
        src_rel = entry.get("src")
        sha256 = _file_sha256(repo_root / str(src_rel)) if src_rel else None
        rows.append(
            (
                identity_id,
                dest,
                str(entry["owner"]),
                str(entry["group"]),
                str(entry["mode"]),
                str(entry.get("mtime") or manifest_mtime),
                sha256,
                "baseline",
                created_at,
            )
        )

    portal = rootfs_data.get("portal_deploy_allowlist")
    if isinstance(portal, Mapping):
        src_root = str(portal.get("src_root", "decoy/app"))
        dest_root = str(portal.get("dest_root", "/opt/portal"))
        portal_owner = str(portal.get("owner", "portal"))
        portal_group = str(portal.get("group", "portal"))

        for rel_path in portal.get("include", ()):
            dest = _validate_path(posixpath.join(dest_root, str(rel_path)))
            if dest in seen_paths:
                raise WorldStateCollisionError(
                    f"duplicate baseline portal path: {dest}"
                )
            seen_paths.add(dest)
            sha256 = _file_sha256(repo_root / src_root / str(rel_path))
            rows.append(
                (
                    identity_id,
                    dest,
                    portal_owner,
                    portal_group,
                    "0644",
                    manifest_mtime,
                    sha256,
                    "baseline",
                    created_at,
                )
            )

        for data_entry in portal.get("data_files", ()):
            dest = _validate_path(str(data_entry["dest"]))
            if dest in seen_paths:
                raise WorldStateCollisionError(f"duplicate baseline data path: {dest}")
            seen_paths.add(dest)
            rows.append(
                (
                    identity_id,
                    dest,
                    str(data_entry["owner"]),
                    str(data_entry["group"]),
                    str(data_entry["mode"]),
                    default_mtime,
                    None,
                    "baseline",
                    created_at,
                )
            )

    return rows


def _extract_baseline_db_rows(
    *,
    identity_id: str,
    seed_data: Mapping[str, Any],
    created_at: str,
) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []

    for u in seed_data.get("users", ()):
        summary = {
            "id": int(u["id"]),
            "username": str(u["username"]),
            "is_admin": bool(u["is_admin"]),
            "created_at": str(u["created_at"]),
        }
        rows.append(
            (
                identity_id,
                "users",
                int(u["id"]),
                str(u["username"]),
                _json_dumps(None),
                str(u["created_at"]),
                _json_dumps(summary),
                "baseline",
                created_at,
            )
        )

    for c in seed_data.get("customers", ()):
        summary = {
            "id": int(c["id"]),
            "code": str(c["code"]),
            "name": str(c["name"]),
            "domain": str(c["domain"]),
            "tier": str(c["tier"]),
            "is_anchor": bool(c.get("is_anchor", False)),
            "created_at": str(c["created_at"]),
        }
        rows.append(
            (
                identity_id,
                "customers",
                int(c["id"]),
                str(c["code"]),
                _json_dumps(None),
                str(c["created_at"]),
                _json_dumps(summary),
                "baseline",
                created_at,
            )
        )

    for o in seed_data.get("orders", ()):
        fk_refs: dict[str, Any] = {"customer_id": int(o["customer_id"])}
        if "created_by" in o and o["created_by"] is not None:
            fk_refs["created_by"] = int(o["created_by"])
        summary = {
            "id": int(o["id"]),
            "ref": str(o["ref"]),
            "customer_id": int(o["customer_id"]),
            "status": str(o["status"]),
            "booked_at": str(o["booked_at"]),
            "delivered_at": o.get("delivered_at"),
        }
        rows.append(
            (
                identity_id,
                "orders",
                int(o["id"]),
                str(o["ref"]),
                _json_dumps(fk_refs),
                str(o["booked_at"]),
                _json_dumps(summary),
                "baseline",
                created_at,
            )
        )

    for inv in seed_data.get("invoices", ()):
        fk_refs = {"order_id": int(inv["order_id"])}
        summary = {
            "id": int(inv["id"]),
            "invoice_no": str(inv["invoice_no"]),
            "order_id": int(inv["order_id"]),
            "amount_minor": int(inv["amount_minor"]),
            "currency": str(inv["currency"]),
            "status": str(inv["status"]),
            "issued_at": str(inv["issued_at"]),
            "paid_at": inv.get("paid_at"),
        }
        rows.append(
            (
                identity_id,
                "invoices",
                int(inv["id"]),
                str(inv["invoice_no"]),
                _json_dumps(fk_refs),
                str(inv["issued_at"]),
                _json_dumps(summary),
                "baseline",
                created_at,
            )
        )

    for k in seed_data.get("api_keys", ()):
        fk_refs = {"owner_user_id": int(k["owner_user_id"])}
        summary = {
            "id": int(k["id"]),
            "label": str(k["label"]),
            "service": str(k["service"]),
            "owner_user_id": int(k["owner_user_id"]),
            "key_last4": str(k["key_last4"]),
            "created_at": str(k["created_at"]),
            "is_revoked": bool(k["is_revoked"]),
        }
        rows.append(
            (
                identity_id,
                "api_keys",
                int(k["id"]),
                str(k["label"]),
                _json_dumps(fk_refs),
                str(k["created_at"]),
                _json_dumps(summary),
                "baseline",
                created_at,
            )
        )

    audit_entries = seed_data.get("audit_log")
    if isinstance(audit_entries, list):
        for entry in audit_entries:
            fk_refs = {}
            if entry.get("user_id") is not None:
                fk_refs["user_id"] = int(entry["user_id"])
            summary = {
                "id": int(entry["id"]),
                "ts": str(entry["ts"]),
                "username": str(entry.get("username", "")),
                "action": str(entry.get("action", "")),
            }
            rows.append(
                (
                    identity_id,
                    "audit_log",
                    int(entry["id"]),
                    None,
                    _json_dumps(fk_refs),
                    str(entry["ts"]),
                    _json_dumps(summary),
                    "baseline",
                    created_at,
                )
            )
    else:
        max_ids = seed_data.get("max_ids") or {}
        audit_max_id = int(max_ids.get("audit_log", 0))
        audit_max_ts = seed_data.get("audit_log_max_ts")
        for pk in range(1, audit_max_id + 1):
            rec_ts = (
                str(audit_max_ts)
                if pk == audit_max_id and audit_max_ts is not None
                else None
            )
            rows.append(
                (
                    identity_id,
                    "audit_log",
                    pk,
                    None,
                    _json_dumps(None),
                    rec_ts,
                    _json_dumps({"id": pk}),
                    "baseline",
                    created_at,
                )
            )

    return rows
