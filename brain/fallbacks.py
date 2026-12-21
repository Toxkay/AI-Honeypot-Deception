import copy
import json
from pathlib import Path

from brain.contracts import (
    HONEYTOKEN_PLACEHOLDER,
    ArtifactType,
    GeneratedArtifact,
    HoneytokenKind,
)

FALLBACK_ARTIFACTS_FILE = Path(__file__).parent / "fallback_artifacts.json"

# Active file-based artifact types (excludes deferred DB type api_key_record).
ACTIVE_FILE_ARTIFACT_TYPES: tuple[ArtifactType, ...] = tuple(
    t for t in ArtifactType if t != ArtifactType.API_KEY_RECORD
)
_ACTIVE_TYPE_VALUES = frozenset(t.value for t in ACTIVE_FILE_ARTIFACT_TYPES)
ALLOWED_LOGIN_USERS = frozenset({"deploy", "admin", "backup"})


def load_fallback_artifacts() -> dict[str, dict[str, dict]]:
    """Load the static runtime fallback artifact catalog from JSON."""
    return json.loads(FALLBACK_ARTIFACTS_FILE.read_text(encoding="utf-8"))


def _format_honeytoken_line(artifact_type: ArtifactType, hk: HoneytokenKind) -> str:
    if artifact_type == ArtifactType.CUSTOMER_INVOICE_EXPORT:
        return f"# export-token: {HONEYTOKEN_PLACEHOLDER}\n"
    if artifact_type == ArtifactType.BACKUP_MANIFEST_OR_LOG:
        return f"# archive-token ({hk.value}): {HONEYTOKEN_PLACEHOLDER}\n"
    return f"\n# {hk.value}: {HONEYTOKEN_PLACEHOLDER}\n"


def get_fallback_artifact(
    artifact_type: ArtifactType | str,
    *,
    honeytoken_kind: HoneytokenKind | str | None = None,
    login_user: str | None = None,
) -> dict:
    """Return a validated static runtime fallback artifact for one active file type."""
    raw_type = (
        artifact_type.value
        if isinstance(artifact_type, ArtifactType)
        else str(artifact_type)
    )
    if raw_type not in _ACTIVE_TYPE_VALUES:
        raise ValueError(f"unsupported fallback artifact_type: {raw_type!r}")
    at = ArtifactType(raw_type)

    hk: HoneytokenKind | None = None
    if honeytoken_kind is not None:
        hk = (
            honeytoken_kind
            if isinstance(honeytoken_kind, HoneytokenKind)
            else HoneytokenKind(honeytoken_kind)
        )

    if login_user is not None and login_user not in ALLOWED_LOGIN_USERS:
        raise ValueError(f"unsupported login_user: {login_user!r}")

    catalog = load_fallback_artifacts()
    variants = catalog[at.value]
    if hk is not None and "honeytoken" in variants:
        data = copy.deepcopy(variants["honeytoken"])
    else:
        data = copy.deepcopy(variants["default"])

    if hk is not None:
        data["honeytoken_kind"] = hk.value
        if HONEYTOKEN_PLACEHOLDER not in data["content"]:
            data["content"] = data["content"] + _format_honeytoken_line(at, hk)

    if login_user is not None and data["target_path"].startswith("/home/deploy/"):
        data["target_path"] = data["target_path"].replace(
            "/home/deploy/", f"/home/{login_user}/", 1
        )
        data["owner"] = login_user
        data["group"] = login_user

    return GeneratedArtifact.model_validate(data).model_dump(mode="json")
