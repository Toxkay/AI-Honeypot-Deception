"""Host-side Injector Engine and Redis Streams consumer service.

Consumes Brain v0.2 ``profiles`` and ``actions`` streams, enforces two-phase
TOCTOU freeze checks against Security D's read-only ``sessions.db`` +
``decoy/app/observables.py``, calls Brain's ``POST /generate-artifact``,
validates every proposal, enforces register-before-plant for honeytokens,
injects via Security B's Controller, and updates ``world_state.db``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import signal
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Self

from decoy.app.observables import match_route
from decoy.image.build_seed import build_seed_manifest
from decoy.injector.adapters import (
    BRAIN_V02_SCHEMA_VERSION,
    DbRowInserter,
    EventPublisher,
    FileInjectorClient,
    SeenLedgerReader,
    SqliteSeenLedgerReader,
    parse_brain_v02_artifact,
)
from decoy.injector.clients import (
    BRAIN_ALLOWED_LOGIN_USERS,
    BrainArtifactClient,
    BrainClientError,
    ControllerInjectError,
    HttpControllerInjectorClient,
    RedisEventPublisher,
)
from decoy.injector.freeze import evaluate_freeze_state
from decoy.injector.honeytokens import plant_file_honeytoken
from decoy.injector.models import (
    FileArtifactProposal,
    SeenLedgerEntry,
    ValidationIssue,
)
from decoy.injector.validator import (
    ALLOWED_CONTAINER_ACCOUNTS,
    INLINE_ISO_DATE_RE,
    validate_file_proposal,
)
from decoy.state.context import build_world_state_slice
from decoy.state.world_state import DEFAULT_ROOTFS_MANIFEST_PATH, WorldStateStore
from decoy.universe.context import build_universe_slice

log = logging.getLogger("decoy.injector")

ISO_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {"add_file", "plant_honeytoken", "raise_realism", "flag_for_soc"}
)
DEFERRED_DB_ARTIFACT_TYPES: frozenset[str] = frozenset({"api_key_record"})
MAX_CACHED_IDENTITIES = 256
MAX_SEEN_ACTION_HASHES = 2048
_DEFAULT_SYNTH_WINDOW_DAYS = 30

ActionStatus = Literal[
    "injected",
    "planted",
    "skipped",
    "rejected",
    "duplicate",
    "invalid_message",
    "error",
]


@dataclass(frozen=True)
class ActionExecutionResult:
    """Structured outcome of processing one Brain ``ActionMessage``."""

    status: ActionStatus
    reason: str | None
    action: str | None = None
    artifact_type: str | None = None
    identity_id: str | None = None
    session_id: str | None = None
    container_id: str | None = None
    target_path: str | None = None
    token_id: str | None = None
    used_fallback: bool = False
    validation_issues: tuple[ValidationIssue, ...] = ()
    retryable: bool = False


@dataclass(frozen=True)
class InjectorConfig:
    """Runtime configuration for the host-side injector service."""

    redis_url: str = "redis://127.0.0.1:6379/0"
    sessions_db_path: str = "sessions.db"
    world_state_db_path: str = "world_state.db"
    brain_url: str = "http://127.0.0.1:8100"
    controller_url: str = "http://127.0.0.1:8000"
    callback_base_url: str | None = None
    seed_manifest_path: str | None = None
    profiles_stream: str = "profiles"
    actions_stream: str = "actions"
    events_stream: str = "events"
    consumer_group: str = "injector"
    consumer_name: str = "injector-1"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Self:
        source = os.environ if env is None else env

        def _opt_str(key: str) -> str | None:
            raw = source.get(key)
            if raw is None:
                return None
            stripped = raw.strip()
            return stripped if stripped else None

        return cls(
            redis_url=source.get("REDIS_URL", "redis://127.0.0.1:6379/0"),
            sessions_db_path=source.get("SESSIONS_DB", "sessions.db"),
            world_state_db_path=source.get("WORLD_STATE_DB", "world_state.db"),
            brain_url=source.get("BRAIN_URL", "http://127.0.0.1:8100"),
            controller_url=source.get("CONTROLLER_URL", "http://127.0.0.1:8000"),
            callback_base_url=_opt_str("CALLBACK_BASE_URL"),
            seed_manifest_path=_opt_str("SEED_MANIFEST_PATH"),
            profiles_stream=source.get("PROFILES_STREAM", "profiles"),
            actions_stream=source.get("ACTIONS_STREAM", "actions"),
            events_stream=source.get("EVENTS_STREAM", "events"),
            consumer_group=source.get("INJECTOR_GROUP", "injector"),
            consumer_name=source.get("INJECTOR_CONSUMER", "injector-1"),
        )


def _parse_aware_iso(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _parse_date_or_iso(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        try:
            return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError:
            return None
    return _parse_aware_iso(text)


def _ensure_shared_parent_traversal(
    proposal: FileArtifactProposal,
    *,
    login_user: str,
) -> FileArtifactProposal:
    """Prevent ``0750 owner:owner`` missing parents outside ``/home/`` locking out ``login_user``.

    Security B's Incus backend creates missing parent directories with
    ``install -d -m 0750 -o <owner> -g <group>``. When an artifact outside
    ``/home/`` is owned by another service account (e.g. ``backup:backup`` at
    ``/srv/exports/...``) yet intended to be group- or world-readable
    (``mode & 0o044 != 0``), switching ``group`` to ``login_user`` yields
    ``0750 <owner>:<login_user>`` so the non-root SSH session can traverse it.
    """
    if proposal.target_path.startswith("/home/"):
        return proposal
    if proposal.owner == login_user or proposal.group != proposal.owner:
        return proposal
    if login_user not in ALLOWED_CONTAINER_ACCOUNTS:
        return proposal
    if not isinstance(proposal.mode, str) or not proposal.mode.isdigit():
        return proposal
    try:
        mode_int = int(proposal.mode, 8)
    except ValueError:
        return proposal
    if (mode_int & 0o044) == 0:
        return proposal
    return dataclasses.replace(proposal, group=login_user)


def _synthesize_coherent_mtime(
    *,
    identity_id: str,
    target_path: str,
    content: str,
    referenced_dates: tuple[str, ...],
    last_sync_at: str,
    founded_str: str,
) -> str:
    """Deterministically synthesize a UTC ``mtime`` <= ``last_sync_at``.

    Guarantees ``mtime`` is >= ``founded`` and >= every inline/referenced date
    (clamped to ``last_sync_at`` if a date exceeds ``last_sync_at`` so validator
    handles the inline-date error cleanly without raising here).
    """
    last_sync_dt = _parse_aware_iso(last_sync_at)
    if last_sync_dt is None:
        return last_sync_at

    founded_dt = _parse_date_or_iso(founded_str) or datetime(2016, 3, 14, tzinfo=UTC)
    lower_bound = founded_dt

    all_date_strs = list(referenced_dates) + list(INLINE_ISO_DATE_RE.findall(content))
    for date_str in all_date_strs:
        dt = _parse_date_or_iso(date_str)
        if dt is not None and dt <= last_sync_dt and dt > lower_bound:
            lower_bound = dt

    # Keep synthesized mtimes in a realistic recent window when no newer date anchors it.
    recent_floor = last_sync_dt - timedelta(days=_DEFAULT_SYNTH_WINDOW_DAYS)
    effective_lower = max(lower_bound, recent_floor)
    if effective_lower >= last_sync_dt:
        return last_sync_dt.strftime(ISO_UTC_FORMAT)

    span_seconds = int((last_sync_dt - effective_lower).total_seconds())
    digest = hashlib.sha256(f"{identity_id}:{target_path}".encode()).digest()
    offset = int.from_bytes(digest[:8], "big") % (span_seconds + 1)
    synth_dt = effective_lower + timedelta(seconds=offset)
    return synth_dt.astimezone(UTC).strftime(ISO_UTC_FORMAT)


def make_world_entity_ids_resolver(
    world_state: WorldStateStore,
    identity_id: str,
) -> Callable[[SeenLedgerEntry], Mapping[str, Any] | None]:
    """Build an ``entity_ids_resolver`` backed by ``WorldStateStore`` for one snapshot.

    Resolves ``customer_detail``, ``order_detail``, and ``invoice_detail`` ``200``
    observations to exact PKs/FKs so ``observables.py`` freezes bounded slices
    instead of falling back to full tables. Returns ``None`` whenever a lookup
    key is unknown so ``observables.py`` fails closed.
    """
    cache: dict[str, list[dict[str, Any]]] = {}

    def _rows(table_name: str) -> list[dict[str, Any]]:
        if table_name not in cache:
            cache[table_name] = world_state.list_db_rows(identity_id, table_name)
        return cache[table_name]

    def _resolve(entry: SeenLedgerEntry) -> Mapping[str, Any] | None:
        if entry.kind != "web_page":
            return None
        if entry.status_code is not None and entry.status_code != 200:
            return None

        spec, params = match_route(entry.method or "GET", entry.path)
        if spec is None:
            return None

        if spec.name == "customer_detail":
            code = params.get("code")
            if not code:
                return None
            cust = next(
                (r for r in _rows("customers") if r.get("unique_key") == code),
                None,
            )
            if cust is None:
                return None
            cid = int(cust["pk_int"])
            order_ids = [
                int(o["pk_int"])
                for o in _rows("orders")
                if _extract_fk_int(o, "customer_id") == cid
            ]
            return {"customer_id": cid, "order_ids": order_ids}

        if spec.name == "order_detail":
            ref = params.get("ref")
            if not ref:
                return None
            order = next(
                (r for r in _rows("orders") if r.get("unique_key") == ref),
                None,
            )
            if order is None:
                return None
            cid = _extract_fk_int(order, "customer_id")
            if cid is None:
                return None
            return {"customer_id": cid}

        if spec.name == "invoice_detail":
            invoice_no = params.get("invoice_no")
            if not invoice_no:
                return None
            inv = next(
                (r for r in _rows("invoices") if r.get("unique_key") == invoice_no),
                None,
            )
            if inv is None:
                return None
            oid = _extract_fk_int(inv, "order_id")
            if oid is None:
                return None
            order = next(
                (r for r in _rows("orders") if int(r["pk_int"]) == oid),
                None,
            )
            if order is None:
                return {"order_id": oid}
            cid = _extract_fk_int(order, "customer_id")
            if cid is None:
                return {"order_id": oid}
            return {"order_id": oid, "customer_id": cid}

        return None

    return _resolve


def _extract_fk_int(row: Mapping[str, Any], field: str) -> int | None:
    fk_refs = row.get("fk_refs")
    if isinstance(fk_refs, Mapping) and fk_refs.get(field) is not None:
        return int(fk_refs[field])
    summary = row.get("summary")
    if isinstance(summary, Mapping) and summary.get(field) is not None:
        return int(summary[field])
    return None


def _lru_put(cache: OrderedDict[Any, Any], key: Any, value: Any, max_size: int) -> None:
    if key in cache:
        cache.move_to_end(key)
    cache[key] = value
    while len(cache) > max_size:
        cache.popitem(last=False)


class InjectorEngine:
    """Deterministic host-side decoy injection engine."""

    def __init__(
        self,
        *,
        world_state: WorldStateStore,
        seen_reader: SeenLedgerReader,
        brain_client: BrainArtifactClient,
        file_injector: FileInjectorClient,
        event_publisher: EventPublisher,
        db_inserter: DbRowInserter | None = None,
        universe_slice: Mapping[str, Any] | None = None,
        seed_manifest: Mapping[str, Any] | None = None,
        callback_base_url: str | None = None,
        session_lookup_retries: int = 3,
        session_lookup_delay_s: float = 0.05,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_cached_identities: int = MAX_CACHED_IDENTITIES,
        max_seen_action_hashes: int = MAX_SEEN_ACTION_HASHES,
    ) -> None:
        self._world_state = world_state
        self._seen_reader = seen_reader
        self._brain_client = brain_client
        self._file_injector = file_injector
        self._event_publisher = event_publisher
        self._db_inserter = db_inserter
        self._universe_slice: dict[str, Any] = (
            dict(universe_slice)
            if universe_slice is not None
            else build_universe_slice()
        )
        self._seed_manifest: dict[str, Any] = (
            dict(seed_manifest) if seed_manifest is not None else build_seed_manifest()
        )
        self._callback_base_url = (
            callback_base_url.strip()
            if isinstance(callback_base_url, str) and callback_base_url.strip()
            else None
        )
        self._session_lookup_retries = max(1, int(session_lookup_retries))
        self._session_lookup_delay_s = max(0.0, float(session_lookup_delay_s))
        self._sleep_fn = sleep_fn
        self._max_cached_identities = max(1, int(max_cached_identities))
        self._max_seen_action_hashes = max(1, int(max_seen_action_hashes))

        self._profile_by_session: OrderedDict[tuple[str, str], dict[str, Any]] = (
            OrderedDict()
        )
        self._profile_by_identity: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._seen_action_hashes: OrderedDict[str, None] = OrderedDict()

    def handle_profile_payload(self, raw_json: str) -> bool:
        """Parse and cache a Brain v0.2 ``ProfileMessage`` JSON string."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            log.warning("ignoring empty profile payload")
            return False
        try:
            data = json.loads(raw_json)
        except ValueError:
            log.warning("ignoring malformed JSON on profiles stream")
            return False

        if not isinstance(data, Mapping):
            log.warning("ignoring non-object payload on profiles stream")
            return False

        schema_version = data.get("schema_version")
        if schema_version != BRAIN_V02_SCHEMA_VERSION:
            log.warning(
                "ignoring profile with unsupported schema_version=%r",
                schema_version,
            )
            return False

        identity_id = data.get("identity_id")
        session_id = data.get("session_id")
        ts = _parse_aware_iso(data.get("ts"))
        profile = data.get("profile")

        if (
            not isinstance(identity_id, str)
            or not identity_id.strip()
            or not isinstance(session_id, str)
            or not session_id.strip()
            or ts is None
            or not isinstance(profile, Mapping)
            or not profile
        ):
            log.warning("ignoring invalid ProfileMessage fields")
            return False

        profile_copy = dict(profile)
        _lru_put(
            self._profile_by_session,
            (identity_id, session_id),
            profile_copy,
            self._max_cached_identities,
        )
        _lru_put(
            self._profile_by_identity,
            identity_id,
            dict(profile_copy),
            self._max_cached_identities,
        )
        return True

    def _get_cached_profile(
        self, identity_id: str, session_id: str
    ) -> dict[str, Any] | None:
        key = (identity_id, session_id)
        if key in self._profile_by_session:
            self._profile_by_session.move_to_end(key)
            return dict(self._profile_by_session[key])
        if identity_id in self._profile_by_identity:
            self._profile_by_identity.move_to_end(identity_id)
            return dict(self._profile_by_identity[identity_id])
        return None

    def _resolve_session_and_container(
        self, identity_id: str, session_id: str
    ) -> tuple[dict[str, Any] | None, str | None, str | None]:
        """Resolve session info, container_id, and optional allocated last_sync_at."""
        session_info: dict[str, Any] | None = None
        container_id: str | None = None
        allocated_last_sync_at: str | None = None

        for attempt in range(self._session_lookup_retries):
            session_info = self._seen_reader.get_session_info(
                identity_id, session_id=session_id
            )
            if session_info is None:
                session_info = self._seen_reader.get_session_info(identity_id)

            if session_info is not None:
                cid = session_info.get("container_id")
                if isinstance(cid, str) and cid.strip():
                    container_id = cid.strip()

            alloc = self._seen_reader.get_allocated_container(identity_id)
            if alloc is not None:
                if not container_id:
                    alloc_cid = alloc.get("container_id")
                    if isinstance(alloc_cid, str) and alloc_cid.strip():
                        container_id = alloc_cid.strip()
                raw_sync = alloc.get("last_sync_at")
                if isinstance(raw_sync, str) and raw_sync.strip():
                    allocated_last_sync_at = raw_sync.strip()

            if session_info is not None and container_id is not None:
                break
            if attempt + 1 < self._session_lookup_retries:
                self._sleep_fn(self._session_lookup_delay_s)

        return session_info, container_id, allocated_last_sync_at

    def handle_action_payload(self, raw_json: str) -> ActionExecutionResult:
        """Process one Brain v0.2 ``ActionMessage`` JSON string end-to-end."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            return ActionExecutionResult(
                status="invalid_message",
                reason="empty_action_payload",
            )
        try:
            data = json.loads(raw_json)
        except ValueError:
            return ActionExecutionResult(
                status="invalid_message",
                reason="invalid_json",
            )
        if not isinstance(data, Mapping):
            return ActionExecutionResult(
                status="invalid_message",
                reason="action_payload_not_object",
            )

        schema_version = data.get("schema_version")
        if schema_version != BRAIN_V02_SCHEMA_VERSION:
            return ActionExecutionResult(
                status="invalid_message",
                reason=f"unsupported_schema_version:{schema_version}",
            )

        identity_id = data.get("identity_id")
        session_id = data.get("session_id")
        ts = _parse_aware_iso(data.get("ts"))
        proposal = data.get("proposal")

        if (
            not isinstance(identity_id, str)
            or not identity_id.strip()
            or not isinstance(session_id, str)
            or not session_id.strip()
            or ts is None
            or not isinstance(proposal, Mapping)
        ):
            return ActionExecutionResult(
                status="invalid_message",
                reason="invalid_action_envelope",
            )

        action = proposal.get("action")
        if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
            return ActionExecutionResult(
                status="invalid_message",
                reason=f"invalid_action:{action!r}",
                identity_id=identity_id,
                session_id=session_id,
            )

        raw_artifact_type = proposal.get("artifact_type")
        artifact_type = (
            raw_artifact_type
            if isinstance(raw_artifact_type, str) and raw_artifact_type.strip()
            else None
        )
        if action != "flag_for_soc" and artifact_type is None:
            return ActionExecutionResult(
                status="invalid_message",
                reason="missing_artifact_type",
                action=action,
                identity_id=identity_id,
                session_id=session_id,
            )

        raw_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
        if raw_hash in self._seen_action_hashes:
            self._seen_action_hashes.move_to_end(raw_hash)
            return ActionExecutionResult(
                status="duplicate",
                reason="duplicate_action_message",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
            )

        result = self._execute_action(
            identity_id=identity_id,
            session_id=session_id,
            action=action,
            artifact_type=artifact_type,
            proposal=proposal,
        )
        if not result.retryable:
            _lru_put(
                self._seen_action_hashes,
                raw_hash,
                None,
                self._max_seen_action_hashes,
            )
        return result

    def _execute_action(
        self,
        *,
        identity_id: str,
        session_id: str,
        action: str,
        artifact_type: str | None,
        proposal: Mapping[str, Any],
    ) -> ActionExecutionResult:
        if action == "flag_for_soc":
            return ActionExecutionResult(
                status="skipped",
                reason="flag_for_soc_noop",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
            )

        if artifact_type in DEFERRED_DB_ARTIFACT_TYPES and self._db_inserter is None:
            return ActionExecutionResult(
                status="skipped",
                reason="deferred_db_artifact_type",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
            )

        # 1. Resolve profile (in-memory cache -> sessions.db fallback).
        profile = self._get_cached_profile(identity_id, session_id)
        if profile is None:
            profile = self._seen_reader.get_latest_profile(
                identity_id, session_id=session_id
            )
        if profile is None:
            return ActionExecutionResult(
                status="skipped",
                reason="missing_profile",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
            )

        # 2. Resolve session & container (sessions.db -> Controller fallback).
        session_info, container_id, allocated_last_sync_at = (
            self._resolve_session_and_container(identity_id, session_id)
        )
        if container_id is None and hasattr(
            self._file_injector, "find_container_for_identity"
        ):
            try:
                found = self._file_injector.find_container_for_identity(identity_id)
            except ControllerInjectError as exc:
                return ActionExecutionResult(
                    status="error",
                    reason=f"controller_{exc.code}",
                    action=action,
                    artifact_type=artifact_type,
                    identity_id=identity_id,
                    session_id=session_id,
                    retryable=exc.retryable,
                )
            if isinstance(found, Mapping):
                found_cid = found.get("container_id")
                if isinstance(found_cid, str) and found_cid.strip():
                    container_id = found_cid.strip()

        if container_id is None:
            return ActionExecutionResult(
                status="skipped",
                reason="missing_container",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
            )

        raw_username: str | None = None
        if session_info is not None:
            candidate = session_info.get("login_user") or session_info.get("username")
            if isinstance(candidate, str) and candidate.strip():
                raw_username = candidate.strip()

        brain_login_user = (
            raw_username if raw_username in BRAIN_ALLOWED_LOGIN_USERS else "deploy"
        )
        seen_login_user = raw_username or brain_login_user

        # 3. Ensure WorldStateStore is initialized and matches container_id.
        world = self._world_state.get_world(identity_id)
        if world is None or str(world["container_id"]) != container_id:
            self._world_state.init_world(
                identity_id,
                container_id=container_id,
                login_user=brain_login_user,
                last_sync_at=allocated_last_sync_at
                or str(self._seed_manifest["last_sync_at"]),
                source_host=str(self._seed_manifest["source_host"]),
                seed_manifest=self._seed_manifest,
                rootfs_manifest=DEFAULT_ROOTFS_MANIFEST_PATH,
                reset_on_container_swap=True,
            )
            world = self._world_state.get_world(identity_id)
            assert world is not None

        # 4. Snapshot 1 (pre-generation freeze state + context slice).
        resolver_before = make_world_entity_ids_resolver(self._world_state, identity_id)
        freeze_before = evaluate_freeze_state(
            self._seen_reader.list_seen(identity_id),
            login_user=seen_login_user,
            entity_ids_resolver=resolver_before,
        )
        world_state_slice = build_world_state_slice(
            self._world_state,
            identity_id,
            freeze_state=freeze_before,
            include_internal_ids=False,
        )

        # 5. Request artifact generation from Brain.
        try:
            brain_res = self._brain_client.generate_artifact(
                session_id=session_id,
                identity_id=identity_id,
                login_user=brain_login_user,
                profile=profile,
                proposal=proposal,
                universe_slice=self._universe_slice,
                world_state_slice=world_state_slice,
                honeytoken_kind=None,
            )
        except BrainClientError as exc:
            return ActionExecutionResult(
                status="error",
                reason="brain_client_error",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                retryable=exc.retryable,
            )

        if brain_res.status == "skipped" or brain_res.artifact is None:
            return ActionExecutionResult(
                status="skipped",
                reason="brain_skipped",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                used_fallback=brain_res.used_fallback,
            )

        rationale_raw = proposal.get("rationale")
        rationale = str(rationale_raw) if isinstance(rationale_raw, str) else None
        try:
            file_proposal = parse_brain_v02_artifact(
                brain_res.artifact,
                default_owner=brain_login_user,
                rationale=rationale,
            )
        except (ValueError, TypeError):
            return ActionExecutionResult(
                status="rejected",
                reason="invalid_artifact_schema",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                used_fallback=brain_res.used_fallback,
            )

        file_proposal = _ensure_shared_parent_traversal(
            file_proposal,
            login_user=seen_login_user,
        )

        # 6. Action vs honeytoken_kind consistency.
        if action == "plant_honeytoken" and file_proposal.honeytoken_kind is None:
            return ActionExecutionResult(
                status="rejected",
                reason="missing_honeytoken_kind",
                action=action,
                artifact_type=file_proposal.artifact_type or artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=brain_res.used_fallback,
            )
        if (
            action in ("add_file", "raise_realism")
            and file_proposal.honeytoken_kind is not None
        ):
            return ActionExecutionResult(
                status="rejected",
                reason="unexpected_honeytoken_kind",
                action=action,
                artifact_type=file_proposal.artifact_type or artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=brain_res.used_fallback,
            )

        # 7. Synthesize coherent UTC mtime when omitted by Brain.
        if file_proposal.mtime is None:
            founded_str = str(
                (self._universe_slice.get("identity") or {}).get(
                    "founded", "2016-03-14"
                )
            )
            synth_mtime = _synthesize_coherent_mtime(
                identity_id=identity_id,
                target_path=file_proposal.target_path,
                content=file_proposal.content,
                referenced_dates=file_proposal.referenced_dates,
                last_sync_at=str(world["last_sync_at"]),
                founded_str=founded_str,
            )
            file_proposal = dataclasses.replace(file_proposal, mtime=synth_mtime)

        # 8. Snapshot 2 (pre-write TOCTOU freeze re-check).
        resolver_after = make_world_entity_ids_resolver(self._world_state, identity_id)
        freeze_after = evaluate_freeze_state(
            self._seen_reader.list_seen(identity_id),
            login_user=seen_login_user,
            entity_ids_resolver=resolver_after,
        )

        # 9. Validate and execute according to action type.
        if action == "plant_honeytoken":
            return self._execute_plant_honeytoken(
                file_proposal=file_proposal,
                action=action,
                artifact_type=file_proposal.artifact_type or artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                freeze_after=freeze_after,
                used_fallback=brain_res.used_fallback,
            )

        return self._execute_file_inject(
            file_proposal=file_proposal,
            action=action,
            artifact_type=file_proposal.artifact_type or artifact_type,
            identity_id=identity_id,
            session_id=session_id,
            container_id=container_id,
            freeze_after=freeze_after,
            used_fallback=brain_res.used_fallback,
        )

    def _execute_file_inject(
        self,
        *,
        file_proposal: FileArtifactProposal,
        action: str,
        artifact_type: str | None,
        identity_id: str,
        session_id: str,
        container_id: str,
        freeze_after: Any,
        used_fallback: bool,
    ) -> ActionExecutionResult:
        val = validate_file_proposal(
            file_proposal,
            world_state=self._world_state,
            identity_id=identity_id,
            universe=self._universe_slice,
            freeze_state=freeze_after,
            allowed_callback_base_url=self._callback_base_url,
        )
        if not val.ok:
            return ActionExecutionResult(
                status="rejected",
                reason=val.issues[0].code if val.issues else "validation_failed",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=used_fallback,
                validation_issues=val.issues,
            )

        try:
            inject_res = self._file_injector.inject_file(container_id, file_proposal)
        except ControllerInjectError as exc:
            if exc.code == "path_exists":
                return ActionExecutionResult(
                    status="rejected",
                    reason="controller_path_exists",
                    action=action,
                    artifact_type=artifact_type,
                    identity_id=identity_id,
                    session_id=session_id,
                    container_id=container_id,
                    target_path=file_proposal.target_path,
                    used_fallback=used_fallback,
                    retryable=False,
                )
            return ActionExecutionResult(
                status="error",
                reason=f"controller_{exc.code}",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=used_fallback,
                retryable=exc.retryable,
            )
        except Exception:  # noqa: BLE001
            return ActionExecutionResult(
                status="error",
                reason="controller_inject_failed",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=used_fallback,
                retryable=True,
            )

        if not inject_res.ok:
            return ActionExecutionResult(
                status="error",
                reason="controller_inject_returned_false",
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=file_proposal.target_path,
                used_fallback=used_fallback,
                retryable=True,
            )

        self._world_state.record_injected_file(
            identity_id,
            path=file_proposal.target_path,
            owner=file_proposal.owner,
            group_name=file_proposal.group,
            mode=file_proposal.mode,
            mtime=file_proposal.mtime,
            content=file_proposal.content,
        )
        return ActionExecutionResult(
            status="injected",
            reason=None,
            action=action,
            artifact_type=artifact_type,
            identity_id=identity_id,
            session_id=session_id,
            container_id=container_id,
            target_path=file_proposal.target_path,
            used_fallback=used_fallback,
        )

    def _execute_plant_honeytoken(
        self,
        *,
        file_proposal: FileArtifactProposal,
        action: str,
        artifact_type: str | None,
        identity_id: str,
        session_id: str,
        container_id: str,
        freeze_after: Any,
        used_fallback: bool,
    ) -> ActionExecutionResult:
        res = plant_file_honeytoken(
            file_proposal,
            identity_id=identity_id,
            session_id=session_id,
            world_state=self._world_state,
            universe=self._universe_slice,
            freeze_state=freeze_after,
            event_publisher=self._event_publisher,
            file_injector=self._file_injector,
            callback_base_url=self._callback_base_url,
        )
        if res.ok:
            return ActionExecutionResult(
                status="planted",
                reason=None,
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=res.target_path,
                token_id=res.token_id,
                used_fallback=used_fallback,
            )
        if res.validation_issues:
            return ActionExecutionResult(
                status="rejected",
                reason=res.validation_issues[0].code,
                action=action,
                artifact_type=artifact_type,
                identity_id=identity_id,
                session_id=session_id,
                container_id=container_id,
                target_path=res.target_path,
                token_id=res.token_id,
                used_fallback=used_fallback,
                validation_issues=res.validation_issues,
            )
        return ActionExecutionResult(
            status="error",
            reason=res.error or "honeytoken_plant_failed",
            action=action,
            artifact_type=artifact_type,
            identity_id=identity_id,
            session_id=session_id,
            container_id=container_id,
            target_path=res.target_path,
            token_id=res.token_id,
            used_fallback=used_fallback,
        )


def _decode_str(value: str | bytes) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else str(value)


def ensure_group(redis_client: Any, stream: str, group: str) -> None:
    """Create a Redis consumer group idempotently (ignoring ``BUSYGROUP``)."""
    try:
        redis_client.xgroup_create(stream, group, id="0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def _deliver_stream_messages(
    redis_client: Any,
    engine: InjectorEngine,
    *,
    stream: str,
    profiles_stream: str,
    group: str,
    messages: list[Any],
    stop: Callable[[], bool],
) -> None:
    for msg_id, fields in messages:
        if stop():
            break
        raw = (fields or {}).get("data")
        if raw is None and isinstance(fields, Mapping):
            raw = fields.get(b"data")
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")

        if isinstance(raw, str):
            if stream == profiles_stream:
                engine.handle_profile_payload(raw)
            else:
                res = engine.handle_action_payload(raw)
                log.info(
                    "action result: status=%s reason=%s action=%s identity=%s path=%s",
                    res.status,
                    res.reason,
                    res.action,
                    res.identity_id,
                    res.target_path,
                )
        redis_client.xack(stream, group, msg_id)


def run_consumer(
    redis_client: Any,
    engine: InjectorEngine,
    *,
    profiles_stream: str = "profiles",
    actions_stream: str = "actions",
    group: str = "injector",
    consumer: str = "injector-1",
    stop: Callable[[], bool] = lambda: False,
    block_ms: int = 2000,
    batch: int = 100,
) -> None:
    """Recover pending messages, then consume ``profiles`` and ``actions`` streams.

    Always processes ``profiles`` before ``actions`` during both pending
    recovery and each live ``XREADGROUP`` batch so profiles emitted immediately
    prior to an action are cached before artifact generation runs.
    """
    ensure_group(redis_client, profiles_stream, group)
    ensure_group(redis_client, actions_stream, group)

    # 1. Drain pending unacknowledged messages: profiles first, then actions.
    for stream in (profiles_stream, actions_stream):
        while not stop():
            resp = redis_client.xreadgroup(group, consumer, {stream: "0"}, count=batch)
            messages = resp[0][1] if resp else []
            if not messages:
                break
            _deliver_stream_messages(
                redis_client,
                engine,
                stream=stream,
                profiles_stream=profiles_stream,
                group=group,
                messages=messages,
                stop=stop,
            )

    # 2. Live consume loop with deterministic profiles-before-actions batch ordering.
    while not stop():
        resp = redis_client.xreadgroup(
            group,
            consumer,
            {profiles_stream: ">", actions_stream: ">"},
            count=batch,
            block=block_ms,
        )
        if not resp:
            continue
        ordered = sorted(
            resp,
            key=lambda item: 0 if _decode_str(item[0]) == profiles_stream else 1,
        )
        for stream_name, messages in ordered:
            if stop():
                break
            _deliver_stream_messages(
                redis_client,
                engine,
                stream=_decode_str(stream_name),
                profiles_stream=profiles_stream,
                group=group,
                messages=messages,
                stop=stop,
            )


def _load_seed_manifest(config: InjectorConfig) -> dict[str, Any]:
    if config.seed_manifest_path:
        return json.loads(Path(config.seed_manifest_path).read_text(encoding="utf-8"))
    return build_seed_manifest()


def main(config: InjectorConfig | None = None) -> None:
    """CLI entrypoint for ``python -m decoy.injector``."""
    import redis

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    cfg = config or InjectorConfig.from_env()
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    seed_manifest = _load_seed_manifest(cfg)
    world_state = WorldStateStore(cfg.world_state_db_path)
    seen_reader = SqliteSeenLedgerReader(cfg.sessions_db_path)
    brain_client = BrainArtifactClient(cfg.brain_url)
    controller_client = HttpControllerInjectorClient(cfg.controller_url)
    event_publisher = RedisEventPublisher.from_url(
        cfg.redis_url, stream=cfg.events_stream
    )

    engine = InjectorEngine(
        world_state=world_state,
        seen_reader=seen_reader,
        brain_client=brain_client,
        file_injector=controller_client,
        event_publisher=event_publisher,
        seed_manifest=seed_manifest,
        callback_base_url=cfg.callback_base_url,
    )

    log.info(
        "injector started: redis=%s sessions_db=%s world_state_db=%s brain=%s controller=%s",
        cfg.redis_url,
        cfg.sessions_db_path,
        cfg.world_state_db_path,
        cfg.brain_url,
        cfg.controller_url,
    )
    try:
        while not stop_event.is_set():
            r = None
            try:
                r = redis.Redis.from_url(
                    cfg.redis_url,
                    decode_responses=True,
                    socket_connect_timeout=5.0,
                    socket_timeout=5.0,
                )
                r.ping()
                run_consumer(
                    r,
                    engine,
                    profiles_stream=cfg.profiles_stream,
                    actions_stream=cfg.actions_stream,
                    group=cfg.consumer_group,
                    consumer=cfg.consumer_name,
                    stop=stop_event.is_set,
                )
            except redis.RedisError as exc:
                log.warning("redis problem: %s. Retrying in 2 seconds.", exc)
                stop_event.wait(2.0)
            finally:
                if r is not None:
                    r.close()
    finally:
        event_publisher.close()
        controller_client.close()
        brain_client.close()
        seen_reader.close()
        world_state.close()
        log.info("injector stopped")
