"""Canonical decoy-owned data models for validation, freeze checks, and injection.

Kept strictly independent of ``brain/``, ``controller/``, and ``observability/``
so external contract changes stay isolated inside ``decoy/injector/adapters.py``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class FileArtifactProposal:
    """Canonical proposal for injecting a single file into a decoy container."""

    target_path: str
    content: str
    owner: str
    group: str
    mode: str
    mtime: str | None = None
    honeytoken_kind: str | None = None
    referenced_entities: tuple[str, ...] | Mapping[str, Sequence[str]] = ()
    referenced_dates: tuple[str, ...] = ()
    artifact_type: str | None = None
    rationale: str | None = None


@dataclass(frozen=True)
class AuditLogProposal:
    """Paired ``audit_log`` row required alongside transactional/honeytoken DB inserts."""

    actor: str
    action: str
    target: str
    source_ip: str
    ts: str
    details: str | None = None


@dataclass(frozen=True)
class DbRowInsertProposal:
    """Canonical proposal for inserting a single row into the portal database."""

    table_name: str
    pk_int: int
    row: Mapping[str, Any]
    audit_log: AuditLogProposal | None
    unique_key: str | None = None
    fk_refs: Mapping[str, Any] | None = None
    record_ts: str | None = None


@dataclass(frozen=True)
class SeenLedgerEntry:
    """Mirrors Security D's ``seen_ledger`` table columns in ``sessions.db``."""

    kind: str
    path: str
    id: int | None = None
    event_id: str = ""
    identity_id: str = ""
    session_id: str | None = None
    ts: str = ""
    method: str | None = None
    abs_path: str | None = None
    query: str | None = None
    status_code: int | None = None
    redirect_location: str | None = None


@dataclass(frozen=True)
class FrozenDbScope:
    """Immutable database freeze unit derived from observed web traffic."""

    table: str
    scope: str
    key: str | int | None = None
    reason: str = ""
    column: str | None = None


@dataclass(frozen=True)
class FreezeState:
    """Aggregated file, web-URL, and database freeze state for one attacker identity."""

    frozen_paths: frozenset[str] = field(default_factory=frozenset)
    frozen_dirs: frozenset[str] = field(default_factory=frozenset)
    frozen_suffixes: frozenset[str] = field(default_factory=frozenset)
    frozen_db_scopes: tuple[FrozenDbScope, ...] = ()
    whole_datastore_frozen: bool = False
    frozen_web_paths: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class ValidationIssue:
    """Single deterministic validation error returned by ``validator.py``."""

    code: str
    field: str
    message: str


@dataclass(frozen=True)
class ValidationResult:
    """Aggregate result of validating a file or DB row proposal."""

    ok: bool
    issues: tuple[ValidationIssue, ...] = ()


@dataclass(frozen=True)
class InjectFileResult:
    """Response mirrored from Security B's ``POST /containers/{id}/inject``."""

    ok: bool
    path: str
    mtime_set: bool | None = None
