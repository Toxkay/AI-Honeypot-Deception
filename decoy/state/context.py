"""Read-only per-session World State context provider for artifact generation.

Projects safe, bounded world-state slices for a given ``identity_id`` while
strictly excluding ``world_honeytokens`` and internal bookkeeping fields.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from typing import Any

from decoy.state.world_state import WorldStateStore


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


def build_world_state_slice(
    store: WorldStateStore,
    identity_id: str,
    *,
    frozen_paths: Sequence[str] = (),
    frozen_db_scopes: Sequence[Any] = (),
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

    result: dict[str, Any] = {
        "last_sync_at": world["last_sync_at"],
        "source_host": world["source_host"],
        "login_user": world["login_user"],
        "existing_paths": existing_paths,
        "frozen_paths": sorted({str(p) for p in frozen_paths}),
        "frozen_db_scopes": [_serialize_db_scope(s) for s in frozen_db_scopes],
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
