import copy
import json
from pathlib import Path

from brain.contracts import (
    ArtifactType,
    GeneratedArtifact,
    HoneytokenKind,
)

FALLBACK_ARTIFACTS_FILE = Path(__file__).parent / "fallback_artifacts.json"

# Active file-based artifact types (excludes deferred DB type api_key_record).
ACTIVE_FILE_ARTIFACT_TYPES: tuple[ArtifactType, ...] = tuple(
    t for t in ArtifactType if t != ArtifactType.API_KEY_RECORD
)
ACTIVE_FILE_ARTIFACT_TYPE_SET: frozenset[ArtifactType] = frozenset(
    ACTIVE_FILE_ARTIFACT_TYPES
)
ACTIVE_FILE_ARTIFACT_TYPE_VALUES: frozenset[str] = frozenset(
    t.value for t in ACTIVE_FILE_ARTIFACT_TYPES
)
ALLOWED_LOGIN_USERS = frozenset({"deploy", "admin", "backup"})

_JSON_CACHE: dict[Path, tuple[tuple[int, int], dict]] = {}

# Credential-bearing fallback types and the exact honeytoken_kind each template supports.
HONEYTOKEN_FALLBACK_KINDS: dict[ArtifactType, HoneytokenKind] = {
    ArtifactType.AWS_CREDENTIALS: HoneytokenKind.AWS_KEY,
    ArtifactType.ENV_BACKUP: HoneytokenKind.INTERNAL_API_KEY,
    ArtifactType.SSH_CONFIG_OR_NOTE: HoneytokenKind.SSH_KEY,
    ArtifactType.OPS_SCRIPT: HoneytokenKind.AWS_KEY,
}


def load_json_cached(path: Path) -> dict:
    """Load a JSON file cached by (resolved path, mtime_ns, size)."""
    resolved = path.resolve()
    st = resolved.stat()
    sig = (st.st_mtime_ns, st.st_size)
    cached = _JSON_CACHE.get(resolved)
    if cached is None or cached[0] != sig:
        data = json.loads(resolved.read_text(encoding="utf-8"))
        _JSON_CACHE[resolved] = (sig, data)
        return data
    return cached[1]


def load_fallback_artifacts() -> dict[str, dict[str, dict]]:
    """Load the static runtime fallback artifact catalog from JSON."""
    return copy.deepcopy(load_json_cached(FALLBACK_ARTIFACTS_FILE))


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
    if raw_type not in ACTIVE_FILE_ARTIFACT_TYPE_VALUES:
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
    if hk is not None:
        if "honeytoken" not in variants:
            raise ValueError(f"{at.value!r} has no honeytoken fallback variant")
        expected_hk = variants["honeytoken"].get("honeytoken_kind")
        if expected_hk != hk.value:
            raise ValueError(
                f"honeytoken_kind {hk.value!r} does not match {at.value!r} "
                f"fallback (expected {expected_hk!r})"
            )
        data = copy.deepcopy(variants["honeytoken"])
    else:
        data = copy.deepcopy(variants["default"])

    if login_user is not None and data["target_path"].startswith("/home/deploy/"):
        data["target_path"] = data["target_path"].replace(
            "/home/deploy/", f"/home/{login_user}/", 1
        )
        data["owner"] = login_user
        data["group"] = login_user

    return GeneratedArtifact.model_validate(data).model_dump(mode="json")
