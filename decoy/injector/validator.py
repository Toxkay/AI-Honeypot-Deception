"""Pre-injection validator for file artifacts and portal database row proposals.

Enforces Controller path/mode/account/size limits, Universe consistency,
World State collision/PK/FK/timeline invariants, freeze-rule safety, and
anti-leakage realism hygiene.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from decoy.injector.freeze import is_db_insert_frozen, is_file_path_frozen
from decoy.injector.models import (
    DbRowInsertProposal,
    FileArtifactProposal,
    FreezeState,
    ValidationIssue,
    ValidationResult,
)
from decoy.state.world_state import VALID_TABLES, WorldStateStore

ALLOWED_ROOTS: tuple[str, ...] = ("/home", "/opt", "/var/www", "/srv", "/tmp")
MAX_INJECT_BYTES = 5 * 1024 * 1024  # 5 MiB (matches controller/app/models.py)
HONEYTOKEN_PLACEHOLDER = "{{HONEYTOKEN}}"

ALLOWED_CONTAINER_ACCOUNTS: frozenset[str] = frozenset(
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
OCTAL_MODE_RE = re.compile(r"^[0-7]{3,4}$")
SAFE_MODE_RE = re.compile(r"^0?[0-7]{3}$")

# Secret, realism, host-ID, and local DB engine leakage patterns.
REAL_PROVIDER_PREFIX_RE = re.compile(r"(?:\bAKIA|ghp_|(?<![A-Za-z0-9_])sk-|xoxb-)")
SELF_REVEALING_RE = re.compile(
    r"\b(?:fake|decoy|honeypot|canary|placeholder)\b", re.IGNORECASE
)
HOST_SIDE_ID_RE = re.compile(r"\b(?:decoy-[0-9a-f]{8}|id-[0-9a-f]{8,})\b")
SQLITE_LEAK_RE = re.compile(r"\bsqlite3?\b|\.sqlite\b", re.IGNORECASE)
LOCAL_ENGINE_LEAK_RE = re.compile(
    r"(?:alex-app01|portal\s+database)[^\n]{0,120}\b(?:postgres(?:ql)?|mysql|mariadb)\b|"
    r"\b(?:postgres(?:ql)?|mysql|mariadb)\b[^\n]{0,120}(?:alex-app01|portal\s+database)",
    re.IGNORECASE,
)
LOCAL_PRIMARY_DB_CLAIM_RE = re.compile(
    r"alex-app01[^\n]{0,120}\b(?:primary\s+(?:erp\s+)?(?:db|database)|"
    r"master\s+(?:db|database)|erp\s+database\s+host|"
    r"hosts?\s+the\s+primary\s+(?:db|database))\b",
    re.IGNORECASE,
)
URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>()]+", re.IGNORECASE)

INLINE_CUSTOMER_CODE_RE = re.compile(r"\bCUS-\d{4}\b")
INLINE_PROJECT_CODE_RE = re.compile(r"\bVSP-\d{4}-\d{2}\b")
INLINE_INVOICE_NO_RE = re.compile(r"\bINV-\d{4}-\d{4}\b")
INLINE_ORDER_REF_RE = re.compile(r"\bVSL\d{4}-\d{4}\b")
INLINE_INTERNAL_FQDN_RE = re.compile(
    r"\b[a-z0-9-]+\.corp\.vessara\.com\b", re.IGNORECASE
)
INLINE_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")

AWS_KEY_PATTERN_RE = re.compile(r"^VSLK[0-9A-Z]{16}$")
INTERNAL_API_KEY_PATTERN_RE = re.compile(r"^vsk_live_[0-9a-z]{24}$")
CUSTOMER_CODE_RE = re.compile(r"^CUS-\d{4}$")
ORDER_REF_RE = re.compile(r"^VSL\d{4}-\d{4}$")
INVOICE_NO_RE = re.compile(r"^INV-\d{4}-\d{4}$")
DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

FORBIDDEN_BOOKKEEPING_COLUMNS: frozenset[str] = frozenset(
    {
        "source",
        "is_anchor",
        "token_id",
        "honeytoken_id",
        "generated_by",
        "registry_id",
        "identity_id",
        "container_id",
        "session_id",
        "metadata_json",
    }
)

TABLE_COLUMNS: dict[str, frozenset[str]] = {
    "customers": frozenset(
        {
            "id",
            "code",
            "name",
            "domain",
            "city",
            "country",
            "contact_name",
            "contact_email",
            "contact_phone",
            "tier",
            "created_at",
        }
    ),
    "orders": frozenset(
        {
            "id",
            "ref",
            "customer_id",
            "created_by",
            "origin_port",
            "destination_port",
            "container_type",
            "container_count",
            "cargo_description",
            "status",
            "booked_at",
            "eta_at",
            "delivered_at",
        }
    ),
    "invoices": frozenset(
        {
            "id",
            "invoice_no",
            "order_id",
            "amount_minor",
            "currency",
            "status",
            "issued_at",
            "due_at",
            "paid_at",
        }
    ),
    "api_keys": frozenset(
        {
            "id",
            "label",
            "service",
            "key_value",
            "owner_user_id",
            "scope",
            "created_at",
            "last_used_at",
            "is_revoked",
        }
    ),
    "audit_log": frozenset(
        {
            "id",
            "ts",
            "user_id",
            "username",
            "action",
            "target_type",
            "target_ref",
            "source_ip",
            "detail",
        }
    ),
}

REQUIRED_TABLE_COLUMNS: dict[str, frozenset[str]] = {
    "customers": frozenset(
        {
            "code",
            "name",
            "domain",
            "city",
            "country",
            "contact_name",
            "contact_email",
            "contact_phone",
            "tier",
            "created_at",
        }
    ),
    "orders": frozenset(
        {
            "ref",
            "customer_id",
            "created_by",
            "origin_port",
            "destination_port",
            "container_type",
            "container_count",
            "cargo_description",
            "status",
            "booked_at",
            "eta_at",
        }
    ),
    "invoices": frozenset(
        {
            "invoice_no",
            "order_id",
            "amount_minor",
            "currency",
            "status",
            "issued_at",
            "due_at",
        }
    ),
    "api_keys": frozenset(
        {
            "label",
            "service",
            "key_value",
            "owner_user_id",
            "scope",
            "created_at",
        }
    ),
    "audit_log": frozenset({"ts", "username", "action", "source_ip"}),
}

UNIQUE_COLUMN_BY_TABLE: dict[str, str] = {
    "customers": "code",
    "orders": "ref",
    "invoices": "invoice_no",
    "api_keys": "label",
}

FK_MAP_BY_TABLE: dict[str, dict[str, str]] = {
    "orders": {"customer_id": "customers", "created_by": "users"},
    "invoices": {"order_id": "orders"},
    "api_keys": {"owner_user_id": "users"},
    "audit_log": {"user_id": "users"},
}

_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_utc_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    if not raw.endswith(("Z", "+00:00")):
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != UTC.utcoffset(dt):
        return None
    return dt.astimezone(UTC)


def _parse_referenced_date(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    if DATE_ONLY_RE.match(raw):
        try:
            return datetime.fromisoformat(f"{raw}T00:00:00+00:00").astimezone(UTC)
        except ValueError:
            return None
    return _parse_utc_timestamp(raw)


def _is_rfc1918_ipv4(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw:
        return False
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def _allowed_url_domains(universe: Mapping[str, Any]) -> set[str]:
    domains: set[str] = set()
    identity = universe.get("identity") or {}
    for key in ("domain", "internal_domain"):
        val = identity.get(key)
        if isinstance(val, str) and val:
            domains.add(val.lower())
    for cust in universe.get("customers", ()):
        email = cust.get("email", "")
        if isinstance(email, str) and "@" in email:
            domains.add(email.rsplit("@", 1)[1].lower())
        dom = cust.get("domain", "")
        if isinstance(dom, str) and dom:
            domains.add(dom.lower())
    return domains


def _url_is_allowed(
    url: str,
    *,
    allowed_domains: set[str],
    allowed_callback_base_url: str | None,
) -> bool:
    if allowed_callback_base_url:
        base = allowed_callback_base_url.rstrip("/")
        if url == base or url.startswith(base + "/"):
            return True

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in ("localhost", "127.0.0.1") or _is_rfc1918_ipv4(host):
        return True
    for dom in allowed_domains:
        if host == dom or host.endswith("." + dom):
            return True
    return False


def _validate_target_path(path: Any, issues: list[ValidationIssue]) -> bool:
    """Validate path with exact parity to ``controller/app/paths.py``."""
    if not isinstance(path, str) or not path:
        issues.append(
            ValidationIssue("path_invalid", "target_path", "path must be a string")
        )
        return False
    if not path.startswith("/"):
        issues.append(
            ValidationIssue("path_invalid", "target_path", "path must be absolute")
        )
        return False
    if "\x00" in path:
        issues.append(
            ValidationIssue("path_invalid", "target_path", "path contains a null byte")
        )
        return False
    if ".." in path.split("/"):
        issues.append(
            ValidationIssue("path_invalid", "target_path", "path must not contain '..'")
        )
        return False
    if posixpath.normpath(path) != path:
        issues.append(
            ValidationIssue(
                "path_invalid",
                "target_path",
                "path must be normalized (no '//', '.' or trailing '/')",
            )
        )
        return False
    if not any(path.startswith(root + "/") for root in ALLOWED_ROOTS):
        issues.append(
            ValidationIssue(
                "path_invalid",
                "target_path",
                f"path must be inside one of: {', '.join(ALLOWED_ROOTS)}",
            )
        )
        return False
    if path.endswith("/.ssh/authorized_keys"):
        issues.append(
            ValidationIssue(
                "path_forbidden",
                "target_path",
                "must never overwrite or inject ~/.ssh/authorized_keys",
            )
        )
        return False
    return True


def _validate_referenced_entities(
    referenced: tuple[str, ...] | Mapping[str, Sequence[str]],
    *,
    universe: Mapping[str, Any],
    world_state: WorldStateStore,
    identity_id: str,
    issues: list[ValidationIssue],
) -> None:
    staff_users = {
        str(m["username"]) for m in universe.get("staff", ()) if "username" in m
    }
    service_users = {
        str(a["username"])
        for a in universe.get("service_accounts", ())
        if "username" in a
    }
    valid_users = staff_users | service_users
    anchor_customers = {
        str(c["code"]) for c in universe.get("customers", ()) if "code" in c
    }
    valid_projects = {
        str(p["code"]) for p in universe.get("projects", ()) if "code" in p
    }
    valid_hosts = {
        str(h[k])
        for h in universe.get("hosts", ())
        for k in ("hostname", "fqdn")
        if k in h
    }

    def _customer_exists(code: str) -> bool:
        return code in anchor_customers or world_state.unique_key_exists(
            identity_id, "customers", code
        )

    if isinstance(referenced, Mapping):
        checks = {
            "staff_usernames": lambda v: v in valid_users,
            "customer_codes": _customer_exists,
            "project_codes": lambda v: v in valid_projects,
            "hosts": lambda v: v in valid_hosts,
        }
        for key, values in referenced.items():
            checker = checks.get(key)
            if checker is None:
                issues.append(
                    ValidationIssue(
                        "unknown_entity_category",
                        "referenced_entities",
                        f"unknown entity category: {key!r}",
                    )
                )
                continue
            for val in values:
                if not checker(str(val)):
                    issues.append(
                        ValidationIssue(
                            "unknown_entity_reference",
                            f"referenced_entities.{key}",
                            f"unknown {key} reference: {val!r}",
                        )
                    )
        return

    all_known = valid_users | anchor_customers | valid_projects | valid_hosts
    for entity in referenced:
        item = str(entity)
        if item in all_known or (
            CUSTOMER_CODE_RE.match(item) and _customer_exists(item)
        ):
            continue
        issues.append(
            ValidationIssue(
                "unknown_entity_reference",
                "referenced_entities",
                f"entity reference not found in Universe or World State: {item!r}",
            )
        )


def _validate_inline_content_entities_and_dates(
    content: str,
    *,
    universe: Mapping[str, Any],
    world_state: WorldStateStore,
    identity_id: str,
    founded_dt: datetime | None,
    founded_str: str,
    last_sync_dt: datetime | None,
    mtime_dt: datetime | None,
    issues: list[ValidationIssue],
) -> None:
    anchor_customers = {
        str(c["code"]) for c in universe.get("customers", ()) if "code" in c
    }
    valid_projects = {
        str(p["code"]) for p in universe.get("projects", ()) if "code" in p
    }
    valid_host_fqdns = {
        str(h["fqdn"]).lower() for h in universe.get("hosts", ()) if "fqdn" in h
    }

    for code in sorted(set(INLINE_CUSTOMER_CODE_RE.findall(content))):
        if code not in anchor_customers and not world_state.unique_key_exists(
            identity_id, "customers", code
        ):
            issues.append(
                ValidationIssue(
                    "unknown_inline_entity",
                    "content",
                    f"inline customer code not found in Universe/World State: {code!r}",
                )
            )

    for proj in sorted(set(INLINE_PROJECT_CODE_RE.findall(content))):
        if proj not in valid_projects:
            issues.append(
                ValidationIssue(
                    "unknown_inline_entity",
                    "content",
                    f"inline project code not found in Universe: {proj!r}",
                )
            )

    for inv_no in sorted(set(INLINE_INVOICE_NO_RE.findall(content))):
        if not world_state.unique_key_exists(identity_id, "invoices", inv_no):
            issues.append(
                ValidationIssue(
                    "unknown_inline_entity",
                    "content",
                    f"inline invoice_no not found in World State: {inv_no!r}",
                )
            )

    for order_ref in sorted(set(INLINE_ORDER_REF_RE.findall(content))):
        if not world_state.unique_key_exists(identity_id, "orders", order_ref):
            issues.append(
                ValidationIssue(
                    "unknown_inline_entity",
                    "content",
                    f"inline order ref not found in World State: {order_ref!r}",
                )
            )

    for fqdn in sorted({m.lower() for m in INLINE_INTERNAL_FQDN_RE.findall(content)}):
        if fqdn not in valid_host_fqdns:
            issues.append(
                ValidationIssue(
                    "unknown_inline_entity",
                    "content",
                    f"inline internal hostname not found in Universe: {fqdn!r}",
                )
            )

    for date_str in sorted(set(INLINE_ISO_DATE_RE.findall(content))):
        ref_dt = _parse_referenced_date(date_str)
        if ref_dt is None:
            issues.append(
                ValidationIssue(
                    "invalid_inline_date",
                    "content",
                    f"invalid inline calendar date: {date_str!r}",
                )
            )
            continue
        if founded_dt is not None and ref_dt < founded_dt:
            issues.append(
                ValidationIssue(
                    "inline_date_before_founded",
                    "content",
                    f"inline date {date_str} predates company founding {founded_str}",
                )
            )
        if last_sync_dt is not None and ref_dt > last_sync_dt:
            issues.append(
                ValidationIssue(
                    "inline_date_after_last_sync",
                    "content",
                    f"inline date {date_str} exceeds last_sync_at",
                )
            )
        if mtime_dt is not None and ref_dt > mtime_dt:
            issues.append(
                ValidationIssue(
                    "mtime_predates_inline_date",
                    "mtime",
                    f"file mtime predates inline date {date_str}",
                )
            )


def validate_file_proposal(
    proposal: FileArtifactProposal,
    *,
    world_state: WorldStateStore,
    identity_id: str,
    universe: Mapping[str, Any],
    freeze_state: FreezeState | None = None,
    allowed_callback_base_url: str | None = None,
    allow_deploy_credential: bool = False,
) -> ValidationResult:
    """Validate a file injection proposal against all safety and realism rules."""
    issues: list[ValidationIssue] = []

    path_valid = _validate_target_path(proposal.target_path, issues)

    if proposal.owner not in ALLOWED_CONTAINER_ACCOUNTS:
        issues.append(
            ValidationIssue(
                "invalid_owner",
                "owner",
                f"unknown container owner: {proposal.owner!r}",
            )
        )
    if proposal.group not in ALLOWED_CONTAINER_ACCOUNTS:
        issues.append(
            ValidationIssue(
                "invalid_group",
                "group",
                f"unknown container group: {proposal.group!r}",
            )
        )

    if not isinstance(proposal.mode, str) or not OCTAL_MODE_RE.match(proposal.mode):
        issues.append(
            ValidationIssue(
                "invalid_mode",
                "mode",
                f"mode must be a 3- or 4-digit octal string: {proposal.mode!r}",
            )
        )
    elif (int(proposal.mode, 8) & 0o7000) != 0:
        issues.append(
            ValidationIssue(
                "unsafe_mode",
                "mode",
                f"setuid/setgid/sticky bits are forbidden: {proposal.mode!r}",
            )
        )

    if not isinstance(proposal.content, str):
        issues.append(
            ValidationIssue(
                "invalid_content", "content", "content must be a UTF-8 string"
            )
        )
        return ValidationResult(ok=False, issues=tuple(issues))

    if "\x00" in proposal.content:
        issues.append(
            ValidationIssue(
                "null_byte_in_content",
                "content",
                "content must not contain embedded NUL bytes",
            )
        )

    if len(proposal.content.encode("utf-8")) > MAX_INJECT_BYTES:
        issues.append(
            ValidationIssue(
                "content_too_large",
                "content",
                f"content exceeds {MAX_INJECT_BYTES} bytes (5 MiB)",
            )
        )

    world = world_state.get_world(identity_id)
    if world is None:
        issues.append(
            ValidationIssue(
                "unknown_world",
                "identity_id",
                f"world not initialized for identity_id: {identity_id!r}",
            )
        )
        last_sync_dt: datetime | None = None
    else:
        last_sync_dt = _parse_utc_timestamp(world["last_sync_at"])
        if path_valid and world_state.path_exists(identity_id, proposal.target_path):
            issues.append(
                ValidationIssue(
                    "path_exists",
                    "target_path",
                    f"path already exists in World State: {proposal.target_path}",
                )
            )

    if path_valid and freeze_state is not None:
        frozen, reason = is_file_path_frozen(freeze_state, proposal.target_path)
        if frozen:
            issues.append(
                ValidationIssue(
                    "path_frozen",
                    "target_path",
                    reason or f"path is frozen: {proposal.target_path}",
                )
            )

    founded_str = str((universe.get("identity") or {}).get("founded", "2016-03-14"))
    founded_dt = _parse_referenced_date(founded_str)

    mtime_dt: datetime | None = None
    if proposal.mtime is not None:
        mtime_dt = _parse_utc_timestamp(proposal.mtime)
        if mtime_dt is None:
            issues.append(
                ValidationIssue(
                    "invalid_mtime",
                    "mtime",
                    f"mtime must be an explicit UTC ISO-8601 timestamp: {proposal.mtime!r}",
                )
            )
        else:
            if founded_dt is not None and mtime_dt < founded_dt:
                issues.append(
                    ValidationIssue(
                        "mtime_before_founded",
                        "mtime",
                        f"mtime {proposal.mtime} predates company founding {founded_str}",
                    )
                )
            if last_sync_dt is not None and mtime_dt > last_sync_dt:
                issues.append(
                    ValidationIssue(
                        "mtime_after_last_sync",
                        "mtime",
                        f"mtime {proposal.mtime} exceeds last_sync_at {world['last_sync_at']}",
                    )
                )

    for ref_date in proposal.referenced_dates:
        ref_dt = _parse_referenced_date(ref_date)
        if ref_dt is None:
            issues.append(
                ValidationIssue(
                    "invalid_referenced_date",
                    "referenced_dates",
                    f"invalid referenced date: {ref_date!r}",
                )
            )
            continue
        if founded_dt is not None and ref_dt < founded_dt:
            issues.append(
                ValidationIssue(
                    "referenced_date_before_founded",
                    "referenced_dates",
                    f"referenced date {ref_date} predates company founding {founded_str}",
                )
            )
        if last_sync_dt is not None and ref_dt > last_sync_dt:
            issues.append(
                ValidationIssue(
                    "referenced_date_after_last_sync",
                    "referenced_dates",
                    f"referenced date {ref_date} exceeds last_sync_at",
                )
            )
        if mtime_dt is not None and mtime_dt < ref_dt:
            issues.append(
                ValidationIssue(
                    "mtime_predates_referenced_date",
                    "mtime",
                    f"mtime {proposal.mtime} predates referenced date {ref_date}",
                )
            )

    # Honeytoken placeholder & kind hygiene.
    if proposal.honeytoken_kind is not None:
        if HONEYTOKEN_PLACEHOLDER not in proposal.content:
            issues.append(
                ValidationIssue(
                    "missing_honeytoken_placeholder",
                    "content",
                    f"content must contain {HONEYTOKEN_PLACEHOLDER} when honeytoken_kind is set",
                )
            )
        if (
            proposal.honeytoken_kind == "deploy_credential"
            and not allow_deploy_credential
        ):
            issues.append(
                ValidationIssue(
                    "unsupported_honeytoken_kind",
                    "honeytoken_kind",
                    "deploy_credential is blocked mid-session to avoid splitting Registry identities",
                )
            )
    elif HONEYTOKEN_PLACEHOLDER in proposal.content:
        issues.append(
            ValidationIssue(
                "stray_honeytoken_placeholder",
                "content",
                f"literal {HONEYTOKEN_PLACEHOLDER} is forbidden when honeytoken_kind is None",
            )
        )

    # Referenced entity validation (explicit metadata + inline content scan).
    if proposal.referenced_entities and world is not None:
        _validate_referenced_entities(
            proposal.referenced_entities,
            universe=universe,
            world_state=world_state,
            identity_id=identity_id,
            issues=issues,
        )

    if world is not None:
        _validate_inline_content_entities_and_dates(
            proposal.content,
            universe=universe,
            world_state=world_state,
            identity_id=identity_id,
            founded_dt=founded_dt,
            founded_str=founded_str,
            last_sync_dt=last_sync_dt,
            mtime_dt=mtime_dt,
            issues=issues,
        )

    # Secret, realism, host-ID, local DB engine, and external URL hygiene.
    if REAL_PROVIDER_PREFIX_RE.search(proposal.content):
        issues.append(
            ValidationIssue(
                "real_provider_prefix",
                "content",
                "content contains a forbidden real-provider key prefix (AKIA/ghp_/sk-/xoxb-)",
            )
        )
    if SELF_REVEALING_RE.search(proposal.content) or (
        isinstance(proposal.target_path, str)
        and SELF_REVEALING_RE.search(proposal.target_path)
    ):
        issues.append(
            ValidationIssue(
                "self_revealing_term",
                "content",
                "content or path contains a self-revealing term (fake/decoy/honeypot/canary/placeholder)",
            )
        )
    if HOST_SIDE_ID_RE.search(proposal.content) or (
        isinstance(proposal.target_path, str)
        and HOST_SIDE_ID_RE.search(proposal.target_path)
    ):
        issues.append(
            ValidationIssue(
                "host_id_leak",
                "content",
                "content or path leaks a host-side container_id or identity_id",
            )
        )
    if SQLITE_LEAK_RE.search(proposal.content) or (
        isinstance(proposal.target_path, str)
        and SQLITE_LEAK_RE.search(proposal.target_path)
    ):
        issues.append(
            ValidationIssue(
                "db_engine_leak",
                "content",
                "content or path names the local portal database engine (sqlite)",
            )
        )
    if LOCAL_ENGINE_LEAK_RE.search(proposal.content):
        issues.append(
            ValidationIssue(
                "local_db_engine_leak",
                "content",
                "content names a database engine for the local portal database on alex-app01",
            )
        )
    if LOCAL_PRIMARY_DB_CLAIM_RE.search(proposal.content):
        issues.append(
            ValidationIssue(
                "local_primary_db_contradiction",
                "content",
                "content contradicts fiction by claiming alex-app01 is the primary DB host",
            )
        )

    allowed_domains = _allowed_url_domains(universe)
    for match in URL_RE.finditer(proposal.content):
        url = match.group(0).rstrip(".,;:")
        if not _url_is_allowed(
            url,
            allowed_domains=allowed_domains,
            allowed_callback_base_url=allowed_callback_base_url,
        ):
            issues.append(
                ValidationIssue(
                    "external_url_forbidden",
                    "content",
                    f"unapproved external URL in content: {url}",
                )
            )

    return ValidationResult(ok=not issues, issues=tuple(issues))


def validate_db_row_proposal(
    proposal: DbRowInsertProposal,
    *,
    world_state: WorldStateStore,
    identity_id: str,
    universe: Mapping[str, Any],
    freeze_state: FreezeState | None = None,
    via_honeytoken: bool = False,
) -> ValidationResult:
    """Validate an insert-only portal DB row proposal."""
    issues: list[ValidationIssue] = []

    world = world_state.get_world(identity_id)
    if world is None:
        issues.append(
            ValidationIssue(
                "unknown_world",
                "identity_id",
                f"world not initialized for identity_id: {identity_id!r}",
            )
        )
        return ValidationResult(ok=False, issues=tuple(issues))

    last_sync_str = str(world["last_sync_at"])
    last_sync_dt = _parse_utc_timestamp(last_sync_str)
    founded_str = str((universe.get("identity") or {}).get("founded", "2016-03-14"))
    founded_dt = _parse_referenced_date(founded_str)

    table = proposal.table_name
    if table not in VALID_TABLES:
        issues.append(
            ValidationIssue(
                "unknown_table", "table_name", f"unknown portal table: {table!r}"
            )
        )
        return ValidationResult(ok=False, issues=tuple(issues))

    if table == "users":
        issues.append(
            ValidationIssue(
                "table_forbidden",
                "table_name",
                "inserting into the users table is unconditionally forbidden",
            )
        )
        return ValidationResult(ok=False, issues=tuple(issues))

    if table == "api_keys" and not via_honeytoken:
        issues.append(
            ValidationIssue(
                "api_keys_requires_honeytoken",
                "table_name",
                "inserting into api_keys is allowed only via plant_honeytoken",
            )
        )

    # Explicit ascending integer primary key.
    if not _is_int(proposal.pk_int) or proposal.pk_int <= 0:
        issues.append(
            ValidationIssue(
                "invalid_pk",
                "pk_int",
                f"pk_int must be a positive integer: {proposal.pk_int!r}",
            )
        )
    else:
        max_pk = world_state.get_max_pk(identity_id, table)
        if proposal.pk_int <= max_pk:
            issues.append(
                ValidationIssue(
                    "pk_not_ascending",
                    "pk_int",
                    f"pk_int {proposal.pk_int} must be greater than current max PK {max_pk}",
                )
            )
        if "id" in proposal.row and proposal.row["id"] != proposal.pk_int:
            issues.append(
                ValidationIssue(
                    "pk_mismatch",
                    "row.id",
                    f"row['id'] ({proposal.row['id']!r}) does not match pk_int ({proposal.pk_int})",
                )
            )

    # Reject forbidden bookkeeping columns and unknown schema columns.
    row_keys = set(proposal.row.keys())
    bookkeeping = row_keys & FORBIDDEN_BOOKKEEPING_COLUMNS
    for col in sorted(bookkeeping):
        issues.append(
            ValidationIssue(
                "bookkeeping_column_forbidden",
                f"row.{col}",
                f"bookkeeping column {col!r} must never be written into portal.db",
            )
        )
    unknown_cols = (row_keys - TABLE_COLUMNS[table]) - bookkeeping
    for col in sorted(unknown_cols):
        issues.append(
            ValidationIssue(
                "unknown_column",
                f"row.{col}",
                f"column {col!r} does not exist in schema.sql table {table!r}",
            )
        )
    missing_cols = REQUIRED_TABLE_COLUMNS[table] - row_keys
    for col in sorted(missing_cols):
        issues.append(
            ValidationIssue(
                "missing_required_column",
                f"row.{col}",
                f"required NOT NULL column {col!r} missing for table {table!r}",
            )
        )

    # Unique key collision check.
    unique_col = UNIQUE_COLUMN_BY_TABLE.get(table)
    row_unique_val = proposal.row.get(unique_col) if unique_col else None
    effective_unique = (
        proposal.unique_key
        if proposal.unique_key is not None
        else (str(row_unique_val) if row_unique_val is not None else None)
    )
    if (
        proposal.unique_key is not None
        and row_unique_val is not None
        and str(row_unique_val) != proposal.unique_key
    ):
        issues.append(
            ValidationIssue(
                "unique_key_mismatch",
                "unique_key",
                f"unique_key {proposal.unique_key!r} does not match row[{unique_col!r}]={row_unique_val!r}",
            )
        )
    if effective_unique is not None and world_state.unique_key_exists(
        identity_id, table, effective_unique
    ):
        issues.append(
            ValidationIssue(
                "unique_key_exists",
                "unique_key",
                f"unique key {effective_unique!r} already exists in {table!r}",
            )
        )

    # Foreign key checks against World State.
    effective_fks: dict[str, Any] = {}
    for fk_col, parent_table in FK_MAP_BY_TABLE.get(table, {}).items():
        fk_val = proposal.row.get(fk_col)
        if fk_val is None and proposal.fk_refs and fk_col in proposal.fk_refs:
            fk_val = proposal.fk_refs[fk_col]
        if fk_val is None:
            continue
        effective_fks[fk_col] = fk_val
        if not _is_int(fk_val) or not world_state.pk_exists(
            identity_id, parent_table, fk_val
        ):
            issues.append(
                ValidationIssue(
                    "invalid_foreign_key",
                    f"row.{fk_col}",
                    f"foreign key {fk_col}={fk_val!r} does not exist in {parent_table!r}",
                )
            )
    if proposal.fk_refs:
        for fk_col, fk_val in proposal.fk_refs.items():
            if fk_col not in effective_fks:
                effective_fks[fk_col] = fk_val

    # Freeze check on target table/slice/row/absent_row.
    if freeze_state is not None:
        frozen, reason = is_db_insert_frozen(
            freeze_state,
            table,
            pk_int=proposal.pk_int if _is_int(proposal.pk_int) else None,
            unique_key=effective_unique,
            fk_refs=effective_fks,
        )
        if frozen:
            issues.append(
                ValidationIssue(
                    "db_scope_frozen",
                    "table_name",
                    reason or f"DB insert into {table!r} violates freeze rule",
                )
            )

    # Table-specific vocabulary, money, pattern, and timestamp validation.
    vocab = universe.get("vocabulary") or {}
    row = proposal.row

    def _check_ts(
        field_name: str,
        raw_ts: Any,
        *,
        allow_after_sync: bool = False,
    ) -> datetime | None:
        dt = _parse_utc_timestamp(raw_ts)
        if dt is None:
            issues.append(
                ValidationIssue(
                    "invalid_timestamp",
                    field_name,
                    f"{field_name} must be an explicit UTC ISO-8601 timestamp: {raw_ts!r}",
                )
            )
            return None
        if founded_dt is not None and dt < founded_dt:
            issues.append(
                ValidationIssue(
                    "timestamp_before_founded",
                    field_name,
                    f"{field_name} {raw_ts} predates company founding {founded_str}",
                )
            )
        if not allow_after_sync and last_sync_dt is not None and dt > last_sync_dt:
            issues.append(
                ValidationIssue(
                    "timestamp_after_last_sync",
                    field_name,
                    f"{field_name} {raw_ts} exceeds last_sync_at {last_sync_str}",
                )
            )
        return dt

    def _check_monotonic_ts(
        field_name: str,
        raw_ts: Any,
        dt: datetime | None,
        target_table: str,
    ) -> None:
        if dt is None:
            return
        max_ts = world_state.get_max_timestamp(identity_id, target_table)
        if max_ts is None:
            return
        max_dt = _parse_utc_timestamp(max_ts)
        if max_dt is not None and dt < max_dt:
            issues.append(
                ValidationIssue(
                    "timestamp_not_monotonic",
                    field_name,
                    f"{field_name} {raw_ts} precedes {target_table} max timestamp {max_ts}",
                )
            )

    def _check_text_hygiene(field_name: str, value: Any) -> None:
        if not isinstance(value, str) or not value:
            return
        if SELF_REVEALING_RE.search(value):
            issues.append(
                ValidationIssue(
                    "self_revealing_term",
                    field_name,
                    f"{field_name} contains a self-revealing term",
                )
            )
        if HOST_SIDE_ID_RE.search(value):
            issues.append(
                ValidationIssue(
                    "host_id_leak",
                    field_name,
                    f"{field_name} leaks a host-side container_id or identity_id",
                )
            )
        if SQLITE_LEAK_RE.search(value):
            issues.append(
                ValidationIssue(
                    "db_engine_leak",
                    field_name,
                    f"{field_name} names the local portal database engine (sqlite)",
                )
            )

    for col_name, col_val in row.items():
        _check_text_hygiene(f"row.{col_name}", col_val)

    if proposal.record_ts is not None:
        _check_ts("record_ts", proposal.record_ts)

    if table == "customers":
        code = row.get("code")
        if code is not None and not (
            isinstance(code, str) and CUSTOMER_CODE_RE.match(code)
        ):
            issues.append(
                ValidationIssue(
                    "invalid_pattern", "row.code", f"invalid customer code: {code!r}"
                )
            )
        tier = row.get("tier")
        if tier is not None and tier not in set(vocab.get("customer_tiers", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary", "row.tier", f"invalid customer tier: {tier!r}"
                )
            )
        if "created_at" in row:
            _check_ts("row.created_at", row["created_at"])

    elif table == "orders":
        ref = row.get("ref")
        if ref is not None and not (isinstance(ref, str) and ORDER_REF_RE.match(ref)):
            issues.append(
                ValidationIssue(
                    "invalid_pattern", "row.ref", f"invalid order ref: {ref!r}"
                )
            )
        ports = set(vocab.get("ports", ()))
        for port_col in ("origin_port", "destination_port"):
            val = row.get(port_col)
            if val is not None and val not in ports:
                issues.append(
                    ValidationIssue(
                        "invalid_vocabulary",
                        f"row.{port_col}",
                        f"invalid port {val!r}",
                    )
                )
        ctype = row.get("container_type")
        if ctype is not None and ctype not in set(vocab.get("container_types", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary",
                    "row.container_type",
                    f"invalid container_type: {ctype!r}",
                )
            )
        ccount = row.get("container_count")
        if ccount is not None and (not _is_int(ccount) or ccount <= 0):
            issues.append(
                ValidationIssue(
                    "invalid_container_count",
                    "row.container_count",
                    f"container_count must be a positive integer: {ccount!r}",
                )
            )
        status = row.get("status")
        if status is not None and status not in set(vocab.get("order_status", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary",
                    "row.status",
                    f"invalid order status: {status!r}",
                )
            )
        booked_dt = (
            _check_ts("row.booked_at", row["booked_at"]) if "booked_at" in row else None
        )
        if "booked_at" in row:
            _check_monotonic_ts("row.booked_at", row["booked_at"], booked_dt, "orders")
        eta_dt = (
            _check_ts("row.eta_at", row["eta_at"], allow_after_sync=True)
            if "eta_at" in row
            else None
        )
        if booked_dt is not None and eta_dt is not None and eta_dt < booked_dt:
            issues.append(
                ValidationIssue(
                    "timestamp_order_invalid",
                    "row.eta_at",
                    "eta_at cannot precede booked_at",
                )
            )
        delivered_at = row.get("delivered_at")
        if status == "delivered" and delivered_at is None:
            issues.append(
                ValidationIssue(
                    "missing_delivered_at",
                    "row.delivered_at",
                    "delivered_at is required when order status is 'delivered'",
                )
            )
        elif status != "delivered" and delivered_at is not None:
            issues.append(
                ValidationIssue(
                    "unexpected_delivered_at",
                    "row.delivered_at",
                    "delivered_at must be null unless order status is 'delivered'",
                )
            )
        elif delivered_at is not None:
            deliv_dt = _check_ts("row.delivered_at", delivered_at)
            if booked_dt is not None and deliv_dt is not None and deliv_dt < booked_dt:
                issues.append(
                    ValidationIssue(
                        "timestamp_order_invalid",
                        "row.delivered_at",
                        "delivered_at cannot precede booked_at",
                    )
                )

    elif table == "invoices":
        inv_no = row.get("invoice_no")
        if inv_no is not None and not (
            isinstance(inv_no, str) and INVOICE_NO_RE.match(inv_no)
        ):
            issues.append(
                ValidationIssue(
                    "invalid_pattern",
                    "row.invoice_no",
                    f"invalid invoice_no: {inv_no!r}",
                )
            )
        amount = row.get("amount_minor")
        if amount is not None and (not _is_int(amount) or amount < 0):
            issues.append(
                ValidationIssue(
                    "invalid_money",
                    "row.amount_minor",
                    f"amount_minor must be a non-negative integer (never float): {amount!r}",
                )
            )
        currency = row.get("currency")
        if currency is not None and currency not in set(vocab.get("currencies", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary",
                    "row.currency",
                    f"invalid currency: {currency!r}",
                )
            )
        status = row.get("status")
        if status is not None and status not in set(vocab.get("invoice_status", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary",
                    "row.status",
                    f"invalid invoice status: {status!r}",
                )
            )
        issued_dt = (
            _check_ts("row.issued_at", row["issued_at"]) if "issued_at" in row else None
        )
        if "issued_at" in row:
            _check_monotonic_ts(
                "row.issued_at", row["issued_at"], issued_dt, "invoices"
            )
        due_dt = (
            _check_ts("row.due_at", row["due_at"], allow_after_sync=True)
            if "due_at" in row
            else None
        )
        if issued_dt is not None and due_dt is not None and due_dt < issued_dt:
            issues.append(
                ValidationIssue(
                    "timestamp_order_invalid",
                    "row.due_at",
                    "due_at cannot precede issued_at",
                )
            )
        paid_at = row.get("paid_at")
        if status == "paid" and paid_at is None:
            issues.append(
                ValidationIssue(
                    "missing_paid_at",
                    "row.paid_at",
                    "paid_at is required when invoice status is 'paid'",
                )
            )
        elif status != "paid" and paid_at is not None:
            issues.append(
                ValidationIssue(
                    "unexpected_paid_at",
                    "row.paid_at",
                    "paid_at must be null unless invoice status is 'paid'",
                )
            )
        elif paid_at is not None:
            paid_dt = _check_ts("row.paid_at", paid_at)
            if issued_dt is not None and paid_dt is not None and paid_dt < issued_dt:
                issues.append(
                    ValidationIssue(
                        "timestamp_order_invalid",
                        "row.paid_at",
                        "paid_at cannot precede issued_at",
                    )
                )

    elif table == "api_keys":
        key_val = row.get("key_value")
        if isinstance(key_val, str):
            if REAL_PROVIDER_PREFIX_RE.search(key_val):
                issues.append(
                    ValidationIssue(
                        "real_provider_prefix",
                        "row.key_value",
                        "api_keys.key_value contains a forbidden real-provider prefix",
                    )
                )
            elif (
                key_val != HONEYTOKEN_PLACEHOLDER
                and not AWS_KEY_PATTERN_RE.match(key_val)
                and not INTERNAL_API_KEY_PATTERN_RE.match(key_val)
            ):
                issues.append(
                    ValidationIssue(
                        "invalid_key_format",
                        "row.key_value",
                        "api_keys.key_value must match VSLK..., vsk_live_..., or {{HONEYTOKEN}}",
                    )
                )
        created_dt = (
            _check_ts("row.created_at", row["created_at"])
            if "created_at" in row
            else None
        )
        if "created_at" in row:
            _check_monotonic_ts(
                "row.created_at", row["created_at"], created_dt, "api_keys"
            )
        if row.get("last_used_at") is not None:
            last_used_dt = _check_ts("row.last_used_at", row["last_used_at"])
            if (
                created_dt is not None
                and last_used_dt is not None
                and last_used_dt < created_dt
            ):
                issues.append(
                    ValidationIssue(
                        "timestamp_order_invalid",
                        "row.last_used_at",
                        "last_used_at cannot precede created_at",
                    )
                )
        is_revoked = row.get("is_revoked", 0)
        if not _is_int(is_revoked) or is_revoked not in (0, 1):
            issues.append(
                ValidationIssue(
                    "invalid_boolean",
                    "row.is_revoked",
                    f"is_revoked must be 0 or 1: {is_revoked!r}",
                )
            )

    elif table == "audit_log":
        if "ts" in row:
            audit_row_dt = _check_ts("row.ts", row["ts"])
            _check_monotonic_ts("row.ts", row["ts"], audit_row_dt, "audit_log")
        action = row.get("action")
        if action is not None and action not in set(vocab.get("audit_actions", ())):
            issues.append(
                ValidationIssue(
                    "invalid_vocabulary",
                    "row.action",
                    f"invalid audit_log action: {action!r}",
                )
            )
        if "source_ip" in row and not _is_rfc1918_ipv4(row["source_ip"]):
            issues.append(
                ValidationIssue(
                    "invalid_source_ip",
                    "row.source_ip",
                    f"audit_log source_ip must be a fictional RFC1918 IPv4: {row['source_ip']!r}",
                )
            )

    # Mandatory paired audit_log entry for non-audit_log inserts.
    if table != "audit_log":
        audit = proposal.audit_log
        if audit is None:
            issues.append(
                ValidationIssue(
                    "missing_audit_log",
                    "audit_log",
                    f"a paired audit_log entry is required for inserts into {table!r}",
                )
            )
        else:
            if not world_state.unique_key_exists(identity_id, "users", audit.actor):
                issues.append(
                    ValidationIssue(
                        "invalid_audit_actor",
                        "audit_log.actor",
                        f"audit_log actor is not a known portal user: {audit.actor!r}",
                    )
                )
            if audit.action not in set(vocab.get("audit_actions", ())):
                issues.append(
                    ValidationIssue(
                        "invalid_audit_action",
                        "audit_log.action",
                        f"audit_log action not in vocabulary: {audit.action!r}",
                    )
                )
            if not isinstance(audit.target, str) or not audit.target.strip():
                issues.append(
                    ValidationIssue(
                        "invalid_audit_target",
                        "audit_log.target",
                        "audit_log target must be a non-empty string",
                    )
                )
            if not _is_rfc1918_ipv4(audit.source_ip):
                issues.append(
                    ValidationIssue(
                        "invalid_audit_source_ip",
                        "audit_log.source_ip",
                        f"audit_log source_ip must be a fictional RFC1918 IPv4: {audit.source_ip!r}",
                    )
                )
            audit_dt = _check_ts("audit_log.ts", audit.ts)
            _check_monotonic_ts("audit_log.ts", audit.ts, audit_dt, "audit_log")
            _check_text_hygiene("audit_log.actor", audit.actor)
            _check_text_hygiene("audit_log.action", audit.action)
            _check_text_hygiene("audit_log.target", audit.target)
            _check_text_hygiene("audit_log.details", audit.details)
            if freeze_state is not None:
                audit_frozen, audit_reason = is_db_insert_frozen(
                    freeze_state, "audit_log"
                )
                if audit_frozen:
                    issues.append(
                        ValidationIssue(
                            "audit_log_frozen",
                            "audit_log",
                            audit_reason or "audit_log table is frozen",
                        )
                    )

    return ValidationResult(ok=not issues, issues=tuple(issues))
