"""Honeytoken generation, event building, and register-before-plant orchestration.

Enforces strict register-before-plant ordering:
1. Validate the proposal (path, mode, mtime, freeze, collision, hygiene).
2. Generate synthetic Vessara-scoped credentials and substitute ``{{HONEYTOKEN}}``.
3. Publish ``honeytoken_planted`` (``common.events.Event`` v1.0 schema) first.
4. Inject into the container only after registration succeeds.
5. Record outside-the-cage bookkeeping in ``world_state.db`` only after planting.
"""

from __future__ import annotations

import re
import secrets
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from decoy.injector.adapters import DbRowInserter, EventPublisher, FileInjectorClient
from decoy.injector.models import (
    AuditLogProposal,
    DbRowInsertProposal,
    FileArtifactProposal,
    FreezeState,
    ValidationIssue,
)
from decoy.injector.validator import (
    HONEYTOKEN_PLACEHOLDER,
    REAL_PROVIDER_PREFIX_RE,
    SELF_REVEALING_RE,
    validate_db_row_proposal,
    validate_file_proposal,
)
from decoy.state.world_state import WorldStateStore

# Exact parity with observability/alerts.py and common/EVENTS.md.
TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
MAX_TOKEN_KIND_LEN = 40
MAX_TOKEN_PATH_LEN = 500
EVENT_SCHEMA_VERSION = "1.0"
ISO_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

ALLOWED_HONEYTOKEN_KINDS: frozenset[str] = frozenset(
    {
        "aws_key",
        "internal_api_key",
        "api_key",
        "ssh_key",
        "db_credential",
        "env_file",
        "callback_url",
    }
)
LOGIN_CREDENTIAL_KIND = "deploy_credential"

_UPPER_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER_ALNUM = "0123456789abcdefghijklmnopqrstuvwxyz"
_MIXED_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_B64_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/"


@dataclass(frozen=True)
class HoneytokenPlantResult:
    """Structured outcome of a register-before-plant honeytoken operation."""

    ok: bool
    token_id: str | None
    kind: str | None
    target_path: str | None
    registered: bool
    planted: bool
    world_state_recorded: bool
    event: dict[str, Any] | None = None
    validation_issues: tuple[ValidationIssue, ...] = ()
    error: str | None = None


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime(ISO_UTC_FORMAT)


def _validate_kind(kind: str, *, allow_login_credential: bool = False) -> str:
    if not isinstance(kind, str) or not kind:
        raise ValueError("honeytoken kind must be a non-empty string")
    if len(kind) > MAX_TOKEN_KIND_LEN:
        raise ValueError(
            f"honeytoken kind exceeds {MAX_TOKEN_KIND_LEN} characters: {kind!r}"
        )
    if kind == LOGIN_CREDENTIAL_KIND:
        if allow_login_credential:
            return kind
        raise ValueError(
            "deploy_credential is rejected mid-session to prevent splitting Registry identities"
        )
    if kind not in ALLOWED_HONEYTOKEN_KINDS:
        raise ValueError(f"unsupported honeytoken kind: {kind!r}")
    return kind


def _validate_token_id(token_id: str) -> str:
    if not isinstance(token_id, str) or not TOKEN_ID_RE.match(token_id):
        raise ValueError(f"token_id must match {TOKEN_ID_RE.pattern}: {token_id!r}")
    return token_id


def generate_token_id(
    *,
    prefix: str = "ht",
    nbytes: int = 12,
    token_hex_fn: Callable[[int], str] = secrets.token_hex,
) -> str:
    """Generate a ``TOKEN_ID_RE``-compliant honeytoken identifier."""
    if nbytes < 3:
        raise ValueError("nbytes must be at least 3")
    if not prefix or not re.match(r"^[A-Za-z0-9_-]+$", prefix):
        raise ValueError(f"prefix must contain only [A-Za-z0-9_-]: {prefix!r}")
    candidate = f"{prefix}-{token_hex_fn(nbytes)}"
    if len(candidate) > 64:
        candidate = candidate[:64]
    return _validate_token_id(candidate)


def _safe_random_chars(
    alphabet: str,
    length: int,
    *,
    choice_fn: Callable[[str], str] = secrets.choice,
) -> str:
    for _ in range(32):
        value = "".join(choice_fn(alphabet) for _ in range(length))
        if not REAL_PROVIDER_PREFIX_RE.search(value) and not SELF_REVEALING_RE.search(
            value
        ):
            return value
    raise RuntimeError("unable to generate hygienic random secret")


def generate_honeytoken_secret(
    kind: str,
    *,
    token_id: str,
    universe: Mapping[str, Any],
    callback_base_url: str | None = None,
    allow_login_credential: bool = False,
    choice_fn: Callable[[str], str] = secrets.choice,
) -> str:
    """Generate a realistic Vessara-scoped synthetic honeytoken secret.

    Matches ``company.json`` patterns (``VSLK[0-9A-Z]{16}`` for ``aws_key``,
    ``vsk_live_[0-9a-z]{24}`` for ``internal_api_key`` / ``api_key``) and never
    emits real provider prefixes or self-revealing terms.
    """
    valid_kind = _validate_kind(kind, allow_login_credential=allow_login_credential)
    valid_tid = _validate_token_id(token_id)

    internal_domain = str(
        (universe.get("identity") or {}).get("internal_domain", "corp.vessara.com")
    )
    local_host = next(
        (
            str(h["fqdn"])
            for h in universe.get("hosts", ())
            if h.get("presence") == "local" and h.get("fqdn")
        ),
        f"alex-app01.{internal_domain}",
    )

    if valid_kind == "callback_url":
        if not callback_base_url or not callback_base_url.strip():
            raise ValueError("callback_base_url is required for kind='callback_url'")
        return f"{callback_base_url.rstrip('/')}/t/{valid_tid}"

    if valid_kind == "aws_key":
        return "VSLK" + _safe_random_chars(_UPPER_ALNUM, 16, choice_fn=choice_fn)

    if valid_kind in ("internal_api_key", "api_key"):
        return "vsk_live_" + _safe_random_chars(_LOWER_ALNUM, 24, choice_fn=choice_fn)

    if valid_kind == "ssh_key":
        key_body = _safe_random_chars(_B64_CHARS, 43, choice_fn=choice_fn)
        return f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{key_body} deploy@{local_host}"

    if valid_kind == "db_credential":
        return "vsl_" + _safe_random_chars(_MIXED_ALNUM, 20, choice_fn=choice_fn)

    if valid_kind == "env_file":
        if callback_base_url and callback_base_url.strip():
            return f"{callback_base_url.rstrip('/')}/t/{valid_tid}"
        return "vsk_live_" + _safe_random_chars(_LOWER_ALNUM, 24, choice_fn=choice_fn)

    # Explicit opt-in for allow_login_credential=True (14-char alphanumeric parity).
    return _safe_random_chars(_MIXED_ALNUM, 14, choice_fn=choice_fn)


def substitute_honeytoken(content: str, secret: str) -> str:
    """Replace all ``{{HONEYTOKEN}}`` placeholders with ``secret``."""
    if not isinstance(content, str) or HONEYTOKEN_PLACEHOLDER not in content:
        raise ValueError(
            f"content must contain at least one {HONEYTOKEN_PLACEHOLDER} placeholder"
        )
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string")
    if HONEYTOKEN_PLACEHOLDER in secret:
        raise ValueError(f"secret must not contain {HONEYTOKEN_PLACEHOLDER}")
    rendered = content.replace(HONEYTOKEN_PLACEHOLDER, secret)
    if HONEYTOKEN_PLACEHOLDER in rendered:
        raise ValueError(f"rendered content still contains {HONEYTOKEN_PLACEHOLDER}")
    return rendered


def build_honeytoken_planted_event(
    *,
    identity_id: str,
    session_id: str | None,
    token_id: str,
    kind: str,
    path: str,
    ts: str | None = None,
    event_id: str | None = None,
    allow_login_credential: bool = False,
) -> dict[str, Any]:
    """Build a ``honeytoken_planted`` event matching ``common.events.Event`` v1.0.

    Returns an exact 8-field JSON-serializable envelope with zero extra fields:
    ``event_id``, ``ts``, ``session_id``, ``identity_id``, ``door``, ``type``,
    ``payload`` (``token_id``, ``kind``, ``path``), and ``schema_version``.
    """
    if not isinstance(identity_id, str) or not identity_id:
        raise ValueError("identity_id must be a non-empty string")
    if session_id is not None and (not isinstance(session_id, str) or not session_id):
        raise ValueError("session_id must be a non-empty string or None")

    valid_tid = _validate_token_id(token_id)
    valid_kind = _validate_kind(kind, allow_login_credential=allow_login_credential)

    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if len(path) > MAX_TOKEN_PATH_LEN:
        raise ValueError(f"path exceeds {MAX_TOKEN_PATH_LEN} characters: {len(path)}")

    effective_ts = ts or _utc_now_iso()
    if not isinstance(effective_ts, str) or not effective_ts.endswith(("Z", "+00:00")):
        raise ValueError(f"ts must be a UTC ISO-8601 timestamp: {effective_ts!r}")
    try:
        parsed_ts = datetime.fromisoformat(effective_ts)
    except ValueError as exc:
        raise ValueError(f"invalid UTC timestamp: {effective_ts!r}") from exc
    if parsed_ts.tzinfo is None:
        raise ValueError(f"ts must include timezone info: {effective_ts!r}")

    effective_event_id = event_id or str(uuid.uuid4())
    if not isinstance(effective_event_id, str) or not effective_event_id:
        raise ValueError("event_id must be a non-empty string")

    return {
        "event_id": effective_event_id,
        "ts": parsed_ts.astimezone(UTC).strftime(ISO_UTC_FORMAT),
        "session_id": session_id,
        "identity_id": identity_id,
        "door": "internal",
        "type": "honeytoken_planted",
        "payload": {
            "token_id": valid_tid,
            "kind": valid_kind,
            "path": path,
        },
        "schema_version": EVENT_SCHEMA_VERSION,
    }


def prepare_api_key_honeytoken_proposal(
    *,
    world_state: WorldStateStore,
    identity_id: str,
    token_id: str,
    secret: str,
    label: str,
    owner_actor: str,
    created_at: str,
    source_ip: str,
    universe: Mapping[str, Any],
    service: str | None = None,
    expires_at: str | None = None,
    scopes: str | Sequence[str] | None = None,
) -> DbRowInsertProposal:
    """Build an ``api_keys`` + paired ``audit_log`` insert matching ``schema.sql``.

    Never places ``token_id`` or bookkeeping columns inside the container DB row.
    """
    _validate_token_id(token_id)
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string")
    if HONEYTOKEN_PLACEHOLDER in secret:
        raise ValueError("secret must already be resolved before DB insertion")
    if not isinstance(label, str) or not label.strip():
        raise ValueError("label must be a non-empty string")

    users = world_state.list_db_rows(identity_id, "users")
    owner_row = next(
        (u for u in users if u["unique_key"] == owner_actor),
        None,
    )
    if owner_row is None:
        raise ValueError(
            f"owner_actor {owner_actor!r} not found in World State users for {identity_id!r}"
        )
    owner_user_id = int(owner_row["pk_int"])

    if service is None:
        known_services = [
            str(s["label"]) for s in universe.get("services", ()) if s.get("label")
        ]
        if secret.startswith("VSLK") and "s3_backups" in known_services:
            resolved_service = "s3_backups"
        elif "portal_admin_api" in known_services:
            resolved_service = "portal_admin_api"
        else:
            resolved_service = (
                known_services[0] if known_services else "portal_admin_api"
            )
    else:
        resolved_service = service

    if scopes is None:
        resolved_scope = "read:portal"
    elif isinstance(scopes, str):
        resolved_scope = scopes
    else:
        resolved_scope = ",".join(str(s) for s in scopes if str(s))
        if not resolved_scope:
            resolved_scope = "read:portal"

    next_pk = world_state.get_max_pk(identity_id, "api_keys") + 1
    row: dict[str, Any] = {
        "id": next_pk,
        "label": label,
        "service": resolved_service,
        "key_value": secret,
        "owner_user_id": owner_user_id,
        "scope": resolved_scope,
        "created_at": created_at,
        "last_used_at": None,
        "is_revoked": 0,
    }

    detail_parts = [f"Created integration key {label} for {resolved_service}"]
    if expires_at is not None:
        detail_parts.append(f"(review by {expires_at})")
    audit = AuditLogProposal(
        actor=owner_actor,
        action="api_key_created",
        target=f"api_key:{label}",
        source_ip=source_ip,
        ts=created_at,
        details=" ".join(detail_parts),
    )
    return DbRowInsertProposal(
        table_name="api_keys",
        pk_int=next_pk,
        row=row,
        audit_log=audit,
        unique_key=label,
        fk_refs={"owner_user_id": owner_user_id},
        record_ts=created_at,
    )


def plant_file_honeytoken(
    proposal: FileArtifactProposal,
    *,
    identity_id: str,
    session_id: str | None,
    world_state: WorldStateStore,
    universe: Mapping[str, Any],
    freeze_state: FreezeState | None,
    event_publisher: EventPublisher,
    file_injector: FileInjectorClient,
    callback_base_url: str | None = None,
    token_id: str | None = None,
    secret: str | None = None,
    allow_login_credential: bool = False,
) -> HoneytokenPlantResult:
    """Validate, register ``honeytoken_planted``, inject file, and record World State."""
    if proposal.honeytoken_kind is None:
        issue = ValidationIssue(
            "missing_honeytoken_kind",
            "honeytoken_kind",
            "proposal.honeytoken_kind is required for plant_file_honeytoken",
        )
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=None,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=(issue,),
            error=issue.message,
        )

    try:
        kind = _validate_kind(
            proposal.honeytoken_kind,
            allow_login_credential=allow_login_credential,
        )
    except ValueError as exc:
        issue = ValidationIssue(
            "unsupported_honeytoken_kind", "honeytoken_kind", str(exc)
        )
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=proposal.honeytoken_kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=(issue,),
            error=str(exc),
        )

    # 1. Validate raw proposal (with {{HONEYTOKEN}} still intact) before registering.
    pre_check = validate_file_proposal(
        proposal,
        world_state=world_state,
        identity_id=identity_id,
        universe=universe,
        freeze_state=freeze_state,
        allowed_callback_base_url=callback_base_url,
        allow_deploy_credential=allow_login_credential,
    )
    if not pre_check.ok:
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=pre_check.issues,
            error="pre-registration validation failed",
        )

    world = world_state.get_world(identity_id)
    if world is None:
        issue = ValidationIssue(
            "unknown_world",
            "identity_id",
            f"world not initialized for identity_id: {identity_id!r}",
        )
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=(issue,),
            error=issue.message,
        )

    # 2. Generate token_id + synthetic secret, pre-check token_id collision, substitute, and re-validate.
    try:
        effective_tid = (
            _validate_token_id(token_id)
            if token_id is not None
            else generate_token_id(prefix=kind.replace("_", "")[:8] or "ht")
        )
        if world_state.token_id_exists(effective_tid):
            issue = ValidationIssue(
                "token_id_exists",
                "token_id",
                f"honeytoken token_id already exists in World State: {effective_tid!r}",
            )
            return HoneytokenPlantResult(
                ok=False,
                token_id=effective_tid,
                kind=kind,
                target_path=proposal.target_path,
                registered=False,
                planted=False,
                world_state_recorded=False,
                validation_issues=(issue,),
                error=issue.message,
            )
        effective_secret = (
            secret
            if secret is not None
            else generate_honeytoken_secret(
                kind,
                token_id=effective_tid,
                universe=universe,
                callback_base_url=callback_base_url,
                allow_login_credential=allow_login_credential,
            )
        )
        rendered_content = substitute_honeytoken(proposal.content, effective_secret)
    except ValueError as exc:
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            error=str(exc),
        )

    rendered_proposal = FileArtifactProposal(
        target_path=proposal.target_path,
        content=rendered_content,
        owner=proposal.owner,
        group=proposal.group,
        mode=proposal.mode,
        mtime=proposal.mtime,
        honeytoken_kind=None,
        referenced_entities=proposal.referenced_entities,
        referenced_dates=proposal.referenced_dates,
        artifact_type=proposal.artifact_type,
        rationale=proposal.rationale,
    )
    post_check = validate_file_proposal(
        rendered_proposal,
        world_state=world_state,
        identity_id=identity_id,
        universe=universe,
        freeze_state=freeze_state,
        allowed_callback_base_url=callback_base_url,
    )
    if not post_check.ok:
        return HoneytokenPlantResult(
            ok=False,
            token_id=effective_tid,
            kind=kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=post_check.issues,
            error="rendered honeytoken artifact failed validation",
        )

    # 3. Register before planting: publish honeytoken_planted first.
    try:
        event = build_honeytoken_planted_event(
            identity_id=identity_id,
            session_id=session_id,
            token_id=effective_tid,
            kind=kind,
            path=rendered_proposal.target_path,
            allow_login_credential=allow_login_credential,
        )
    except ValueError as exc:
        return HoneytokenPlantResult(
            ok=False,
            token_id=effective_tid,
            kind=kind,
            target_path=proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            error=str(exc),
        )

    try:
        event_publisher.publish_event(event)
    except Exception as exc:  # noqa: BLE001
        return HoneytokenPlantResult(
            ok=False,
            token_id=effective_tid,
            kind=kind,
            target_path=rendered_proposal.target_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            event=event,
            error=f"honeytoken registration failed: {exc}",
        )

    # 4. Plant into container via Controller client.
    container_id = str(world["container_id"])
    try:
        inject_result = file_injector.inject_file(container_id, rendered_proposal)
    except Exception as exc:  # noqa: BLE001
        return HoneytokenPlantResult(
            ok=False,
            token_id=effective_tid,
            kind=kind,
            target_path=rendered_proposal.target_path,
            registered=True,
            planted=False,
            world_state_recorded=False,
            event=event,
            error=f"container file injection failed: {exc}",
        )

    if not inject_result.ok:
        return HoneytokenPlantResult(
            ok=False,
            token_id=effective_tid,
            kind=kind,
            target_path=rendered_proposal.target_path,
            registered=True,
            planted=False,
            world_state_recorded=False,
            event=event,
            error="container file injection returned ok=False",
        )

    # 5. Atomically record injected file and outside-the-cage honeytoken in World State.
    world_state.record_injected_file_with_honeytoken(
        identity_id,
        path=rendered_proposal.target_path,
        owner=rendered_proposal.owner,
        group_name=rendered_proposal.group,
        mode=rendered_proposal.mode,
        mtime=rendered_proposal.mtime,
        content=rendered_proposal.content,
        token_id=effective_tid,
        kind=kind,
        planted_at=str(event["ts"]),
        metadata={
            "secret_last4": effective_secret[-4:],
            "artifact_type": proposal.artifact_type,
            "session_id": session_id,
        },
    )
    return HoneytokenPlantResult(
        ok=True,
        token_id=effective_tid,
        kind=kind,
        target_path=rendered_proposal.target_path,
        registered=True,
        planted=True,
        world_state_recorded=True,
        event=event,
    )


def plant_db_honeytoken(
    proposal: DbRowInsertProposal,
    *,
    identity_id: str,
    session_id: str | None,
    token_id: str,
    kind: str,
    event_path: str = "db://portal.db/api_keys",
    world_state: WorldStateStore,
    universe: Mapping[str, Any],
    freeze_state: FreezeState | None,
    event_publisher: EventPublisher,
    db_inserter: DbRowInserter,
) -> HoneytokenPlantResult:
    """Validate, register ``honeytoken_planted``, insert ``api_keys`` row, and record World State.

    ``event_path`` controls Security D alert matching in ``observability/alerts.py``:
    - ``"db://portal.db/api_keys"`` (default): avoids triggering a medium alert on
      masked ``GET /admin`` views and alerts on external callback (``/t/<token_id>``).
    - ``"/admin"``: also triggers ``_file_honeytokens_read`` medium alert when an
      attacker views ``GET /admin`` (``200``).
    """
    issues: list[ValidationIssue] = []
    if proposal.table_name != "api_keys":
        issues.append(
            ValidationIssue(
                "invalid_honeytoken_table",
                "table_name",
                f"DB honeytokens must target 'api_keys', got {proposal.table_name!r}",
            )
        )

    try:
        valid_tid = _validate_token_id(token_id)
        if world_state.token_id_exists(valid_tid):
            issues.append(
                ValidationIssue(
                    "token_id_exists",
                    "token_id",
                    f"honeytoken token_id already exists in World State: {valid_tid!r}",
                )
            )
    except ValueError as exc:
        issues.append(ValidationIssue("invalid_token_id", "token_id", str(exc)))
        valid_tid = token_id

    try:
        valid_kind = _validate_kind(kind, allow_login_credential=False)
    except ValueError as exc:
        issues.append(ValidationIssue("unsupported_honeytoken_kind", "kind", str(exc)))
        valid_kind = kind

    key_val = proposal.row.get("key_value")
    if isinstance(key_val, str) and HONEYTOKEN_PLACEHOLDER in key_val:
        issues.append(
            ValidationIssue(
                "unresolved_honeytoken_placeholder",
                "row.key_value",
                "api_keys.key_value must be substituted before plant_db_honeytoken",
            )
        )

    db_check = validate_db_row_proposal(
        proposal,
        world_state=world_state,
        identity_id=identity_id,
        universe=universe,
        freeze_state=freeze_state,
        via_honeytoken=True,
    )
    issues.extend(db_check.issues)

    if issues:
        return HoneytokenPlantResult(
            ok=False,
            token_id=token_id,
            kind=kind,
            target_path=event_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            validation_issues=tuple(issues),
            error="pre-registration DB honeytoken validation failed",
        )

    world = world_state.get_world(identity_id)
    assert world is not None  # guaranteed by validate_db_row_proposal

    # Register before plant.
    try:
        event = build_honeytoken_planted_event(
            identity_id=identity_id,
            session_id=session_id,
            token_id=valid_tid,
            kind=valid_kind,
            path=event_path,
        )
    except ValueError as exc:
        return HoneytokenPlantResult(
            ok=False,
            token_id=valid_tid,
            kind=valid_kind,
            target_path=event_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            error=str(exc),
        )

    try:
        event_publisher.publish_event(event)
    except Exception as exc:  # noqa: BLE001
        return HoneytokenPlantResult(
            ok=False,
            token_id=valid_tid,
            kind=valid_kind,
            target_path=event_path,
            registered=False,
            planted=False,
            world_state_recorded=False,
            event=event,
            error=f"honeytoken registration failed: {exc}",
        )

    # Plant DB row via host-side inserter.
    container_id = str(world["container_id"])
    try:
        inserted = db_inserter.insert_row(container_id, proposal)
    except Exception as exc:  # noqa: BLE001
        return HoneytokenPlantResult(
            ok=False,
            token_id=valid_tid,
            kind=valid_kind,
            target_path=event_path,
            registered=True,
            planted=False,
            world_state_recorded=False,
            event=event,
            error=f"DB honeytoken insertion failed: {exc}",
        )

    if not inserted:
        return HoneytokenPlantResult(
            ok=False,
            token_id=valid_tid,
            kind=valid_kind,
            target_path=event_path,
            registered=True,
            planted=False,
            world_state_recorded=False,
            event=event,
            error="DB honeytoken inserter returned False",
        )

    # Atomically record api_keys row, paired audit_log row, and honeytoken.
    label = str(proposal.row["label"])
    secret_str = str(proposal.row["key_value"])
    audit_payload = (
        {
            "ts": proposal.audit_log.ts,
            "username": proposal.audit_log.actor,
            "action": proposal.audit_log.action,
        }
        if proposal.audit_log is not None
        else None
    )
    world_state.record_injected_db_rows_with_honeytoken(
        identity_id,
        table_name="api_keys",
        pk_int=proposal.pk_int,
        unique_key=label,
        fk_refs={"owner_user_id": int(proposal.row["owner_user_id"])},
        record_ts=str(proposal.row["created_at"]),
        summary={
            "id": proposal.pk_int,
            "label": label,
            "service": str(proposal.row["service"]),
            "owner_user_id": int(proposal.row["owner_user_id"]),
            "key_last4": secret_str[-4:],
            "created_at": str(proposal.row["created_at"]),
            "is_revoked": bool(proposal.row.get("is_revoked", 0)),
        },
        audit_entry=audit_payload,
        token_id=valid_tid,
        kind=valid_kind,
        planted_at=str(event["ts"]),
        metadata={
            "label": label,
            "secret_last4": secret_str[-4:],
            "event_path": event_path,
            "session_id": session_id,
        },
    )
    return HoneytokenPlantResult(
        ok=True,
        token_id=valid_tid,
        kind=valid_kind,
        target_path=event_path,
        registered=True,
        planted=True,
        world_state_recorded=True,
        event=event,
    )
