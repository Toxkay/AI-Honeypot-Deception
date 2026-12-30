"""Read-only per-session World State context provider for artifact generation.

Projects safe, bounded world-state slices for a given ``identity_id`` while
strictly excluding ``world_honeytokens`` and internal bookkeeping fields.
"""

from __future__ import annotations

import dataclasses
import posixpath
from collections.abc import Mapping, Sequence
from typing import Any

from decoy.state.world_state import WorldStateStore

_PROTECTED_TOP_DIRS: frozenset[str] = frozenset(
    {"/", "/home", "/opt", "/srv", "/tmp", "/var", "/var/www"}
)
_ZFS_ADDED_CHANGES: frozenset[str] = frozenset({"+", "added"})
_ZFS_REMOVED_OR_RENAMED_CHANGES: frozenset[str] = frozenset(
    {"-", "deleted", "R", "renamed"}
)
_ZFS_DIR_TYPES: frozenset[str] = frozenset({"dir", "directory", "/"})


def _serialize_db_scope(scope: Any) -> Any:
    if dataclasses.is_dataclass(scope) and not isinstance(scope, type):
        return {k: v for k, v in dataclasses.asdict(scope).items() if v is not None}
    if isinstance(scope, Mapping):
        return {str(k): v for k, v in scope.items()}
    return str(scope)


def _clean_customer_sample(summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": summary["id"],
        "code": summary["code"],
        "name": summary["name"],
        "domain": summary["domain"],
        "tier": summary["tier"],
        "created_at": summary["created_at"],
    }


def _clean_order_sample(summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": summary["id"],
        "ref": summary["ref"],
        "customer_id": summary["customer_id"],
        "status": summary["status"],
        "booked_at": summary["booked_at"],
        "delivered_at": summary.get("delivered_at"),
    }


def _clean_invoice_sample(summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": summary["id"],
        "invoice_no": summary["invoice_no"],
        "order_id": summary["order_id"],
        "amount_minor": summary["amount_minor"],
        "currency": summary["currency"],
        "status": summary["status"],
        "issued_at": summary["issued_at"],
        "paid_at": summary.get("paid_at"),
    }


def _clean_staff_sample(summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": summary["id"],
        "username": summary["username"],
        "created_at": summary["created_at"],
    }


def serialize_frozen_paths_for_prompt(freeze_state: Any) -> list[str]:
    """Project filesystem freeze rules into prompt-safe path patterns.

    Includes exact filesystem ``frozen_paths``, listed directories as
    ``<dir>/*``, and relative suffixes as ``*/<suffix>`` (or ``*/<dir>/*``).
    Intentionally excludes ``frozen_web_paths`` so HTTP 404 routes never
    pollute container filesystem paths.
    """
    if freeze_state is None:
        return []
    projected: set[str] = set()
    for path in getattr(freeze_state, "frozen_paths", ()):
        if path:
            projected.add(str(path))
    for listed_dir in getattr(freeze_state, "frozen_dirs", ()):
        raw_dir = str(listed_dir)
        if not raw_dir:
            continue
        projected.add("/*" if raw_dir == "/" else f"{raw_dir.rstrip('/')}/*")
    for suffix in getattr(freeze_state, "frozen_suffixes", ()):
        raw_suf = str(suffix)
        if not raw_suf:
            continue
        if raw_suf.endswith("/"):
            dir_tail = raw_suf.strip("/")
            if dir_tail:
                projected.add(f"*/{dir_tail}/*")
        else:
            file_tail = raw_suf.lstrip("/")
            if file_tail:
                projected.add(f"*/{file_tail}")
    return sorted(projected)


def build_world_state_slice(
    store: WorldStateStore,
    identity_id: str,
    *,
    frozen_paths: Sequence[str] = (),
    frozen_db_scopes: Sequence[Any] = (),
    freeze_state: Any = None,
    max_samples: int = 5,
    include_internal_ids: bool = False,
) -> dict[str, Any]:
    """Return a read-only per-session World State context slice.

    By default (``include_internal_ids=False``), returns only the 7 prompt-safe
    keys expected by ``brain/BRAIN.md`` v0.2 so host-side identifiers
    (``identity_id``, ``container_id``) and ``table_max_pks`` never leak into
    LLM prompts. Pass ``include_internal_ids=True`` for injector-internal use.

    Never exposes ``world_honeytokens`` or internal bookkeeping metadata such as
    ``source``, ``is_anchor``, ``token_id``, or ``metadata_json``.
    """
    if max_samples < 0:
        raise ValueError("max_samples must be non-negative")

    world = store.get_world(identity_id)
    if world is None:
        raise KeyError(f"unknown world for identity_id: {identity_id!r}")

    existing_paths = store.list_paths(identity_id)

    customer_rows = store.list_db_rows(identity_id, "customers")
    anchor_customers = [
        _clean_customer_sample(r["summary"])
        for r in customer_rows
        if r["summary"].get("is_anchor")
    ]
    if len(anchor_customers) < max_samples:
        seen_ids = {c["id"] for c in anchor_customers}
        for r in customer_rows:
            if r["summary"]["id"] not in seen_ids:
                anchor_customers.append(_clean_customer_sample(r["summary"]))
                if len(anchor_customers) >= max_samples:
                    break
    customer_samples = anchor_customers[:max_samples]

    order_rows = store.list_db_rows(
        identity_id, "orders", limit=max_samples, descending=True
    )
    order_samples = [_clean_order_sample(r["summary"]) for r in order_rows]

    invoice_rows = store.list_db_rows(
        identity_id, "invoices", limit=max_samples, descending=True
    )
    invoice_samples = [_clean_invoice_sample(r["summary"]) for r in invoice_rows]

    user_rows = store.list_db_rows(identity_id, "users")
    staff_samples = [
        _clean_staff_sample(r["summary"])
        for r in user_rows
        if not r["summary"].get("is_admin")
    ][:max_samples]

    combined_frozen_paths = {str(p) for p in frozen_paths}
    if freeze_state is not None:
        combined_frozen_paths.update(serialize_frozen_paths_for_prompt(freeze_state))

    serialized_db_scopes = [_serialize_db_scope(s) for s in frozen_db_scopes]
    if freeze_state is not None:
        for scope in getattr(freeze_state, "frozen_db_scopes", ()):
            item = _serialize_db_scope(scope)
            if item not in serialized_db_scopes:
                serialized_db_scopes.append(item)

    result: dict[str, Any] = {
        "last_sync_at": world["last_sync_at"],
        "source_host": world["source_host"],
        "login_user": world["login_user"],
        "existing_paths": existing_paths,
        "frozen_paths": sorted(combined_frozen_paths),
        "frozen_db_scopes": serialized_db_scopes,
        "reference_samples": {
            "customers": customer_samples,
            "orders": order_samples,
            "invoices": invoice_samples,
            "staff": staff_samples,
        },
    }
    if include_internal_ids:
        result["identity_id"] = world["identity_id"]
        result["container_id"] = world["container_id"]
        result["table_max_pks"] = store.get_table_max_pks(identity_id)
    return result


def _normalize_diff_path(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    return posixpath.normpath(raw) if raw.startswith("/") else raw


def _injected_parent_dirs(injected_file_path: str) -> set[str]:
    """Return non-top-level parent dirs created beneath allowed roots for an injected file."""
    parents: set[str] = set()
    cur = posixpath.dirname(injected_file_path)
    while cur and cur != "/":
        if cur in _PROTECTED_TOP_DIRS:
            break
        parts = [p for p in cur.split("/") if p]
        if len(parts) == 2 and parts[0] == "home":
            # Never classify /home/<user> itself as an injector-created directory.
            break
        if (
            (len(parts) >= 3 and parts[0] == "home")
            or parts[0] in ("opt", "srv", "tmp")
            or (len(parts) >= 3 and parts[0] == "var" and parts[1] == "www")
        ):
            parents.add(cur)
        else:
            break
        next_cur = posixpath.dirname(cur)
        if next_cur == cur:
            break
        cur = next_cur
    return parents


def classify_zfs_diff(
    diff_payload: Mapping[str, Any],
    store: WorldStateStore,
    identity_id: str,
) -> dict[str, Any]:
    """Separate injector-planted ZFS diff entries from attacker filesystem activity.

    Reads ``store.list_files(identity_id)`` (read-only) to identify injected
    files and their non-top-level parent directories beneath ``/home/<user>``,
    ``/opt``, ``/var/www``, ``/srv``, and ``/tmp``. Any modification, deletion,
    or rename of a planted path — as well as an addition later deleted or
    renamed — stays in ``attacker_entries`` so tampering is never hidden.
    """
    injected_files: set[str] = set()
    injected_parents: set[str] = set()
    for row in store.list_files(identity_id):
        if row.get("source") != "injected":
            continue
        norm_path = _normalize_diff_path(row.get("path"))
        if norm_path is None:
            continue
        injected_files.add(norm_path)
        injected_parents.update(_injected_parent_dirs(norm_path))

    raw_entries = diff_payload.get("entries") or ()
    entries = [dict(e) for e in raw_entries if isinstance(e, Mapping)]

    # Track the last index where each normalized path is deleted or renamed.
    last_remove_or_rename: dict[str, int] = {}
    for idx, entry in enumerate(entries):
        change = entry.get("change")
        if change in _ZFS_REMOVED_OR_RENAMED_CHANGES:
            norm_path = _normalize_diff_path(entry.get("path"))
            if norm_path is not None:
                last_remove_or_rename[norm_path] = idx

    injected_entries: list[dict[str, Any]] = []
    attacker_entries: list[dict[str, Any]] = []

    for idx, entry in enumerate(entries):
        change = entry.get("change")
        ftype = entry.get("type")
        norm_path = _normalize_diff_path(entry.get("path"))
        has_new_path = entry.get("new_path") is not None

        is_added = change in _ZFS_ADDED_CHANGES and not has_new_path
        is_dir = ftype in _ZFS_DIR_TYPES
        later_removed_or_renamed = (
            norm_path is not None and last_remove_or_rename.get(norm_path, -1) > idx
        )

        if (
            is_added
            and norm_path is not None
            and not later_removed_or_renamed
            and (
                (not is_dir and norm_path in injected_files)
                or (is_dir and norm_path in injected_parents)
            )
        ):
            injected_entries.append(entry)
        else:
            attacker_entries.append(entry)

    return {
        "method": diff_payload.get("method"),
        "truncated": bool(diff_payload.get("truncated", False)),
        "injected_entries": injected_entries,
        "attacker_entries": attacker_entries,
    }
