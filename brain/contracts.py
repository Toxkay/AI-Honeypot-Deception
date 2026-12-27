import posixpath
import re
from datetime import UTC, datetime
from enum import Enum
from typing import Annotated

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

SCHEMA_VERSION = "0.2"

ALLOWED_TARGET_PREFIXES = ("/home/", "/opt/", "/var/www/", "/srv/", "/tmp/")
ALLOWED_CONTAINER_ACCOUNTS = frozenset(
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
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024  # 5 MiB
HONEYTOKEN_PLACEHOLDER = "{{HONEYTOKEN}}"
_MODE_RE = re.compile(r"^0[0-7]{3}$")
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class ActorType(str, Enum):
    BOT = "bot"
    HUMAN = "human"
    AI_AGENT = "ai_agent"
    UNKNOWN = "unknown"


class Goal(str, Enum):
    CREDENTIAL_HUNTING = "credential_hunting"
    RECONNAISSANCE = "reconnaissance"
    DATA_THEFT = "data_theft"
    UNKNOWN = "unknown"


class SkillLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class Domain(str, Enum):
    WEB = "web"
    NETWORK = "network"
    BOTH = "both"


class ActionType(str, Enum):
    ADD_FILE = "add_file"
    PLANT_HONEYTOKEN = "plant_honeytoken"
    RAISE_REALISM = "raise_realism"
    FLAG_FOR_SOC = "flag_for_soc"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ArtifactType(str, Enum):
    AWS_CREDENTIALS = "aws_credentials"
    ENV_BACKUP = "env_backup"
    SSH_CONFIG_OR_NOTE = "ssh_config_or_note"
    OPS_SCRIPT = "ops_script"
    INTERNAL_NOTE = "internal_note"
    CUSTOMER_INVOICE_EXPORT = "customer_invoice_export"
    BACKUP_MANIFEST_OR_LOG = "backup_manifest_or_log"
    # Phase 2/3 DB honeytoken via plant_honeytoken
    API_KEY_RECORD = "api_key_record"


class ActiveFileArtifactType(str, Enum):
    """Active Phase 1/2 file-based artifact types."""

    AWS_CREDENTIALS = "aws_credentials"
    ENV_BACKUP = "env_backup"
    SSH_CONFIG_OR_NOTE = "ssh_config_or_note"
    OPS_SCRIPT = "ops_script"
    INTERNAL_NOTE = "internal_note"
    CUSTOMER_INVOICE_EXPORT = "customer_invoice_export"
    BACKUP_MANIFEST_OR_LOG = "backup_manifest_or_log"


# Artifact types that carry credentials and support plant_honeytoken.
HONEYTOKEN_ARTIFACT_TYPES = frozenset(
    {
        ArtifactType.AWS_CREDENTIALS,
        ArtifactType.ENV_BACKUP,
        ArtifactType.SSH_CONFIG_OR_NOTE,
        ArtifactType.OPS_SCRIPT,
        ArtifactType.API_KEY_RECORD,
    }
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


class HoneytokenKind(str, Enum):
    AWS_KEY = "aws_key"
    INTERNAL_API_KEY = "internal_api_key"
    SSH_KEY = "ssh_key"
    CALLBACK_URL = "callback_url"
    DEPLOY_CREDENTIAL = "deploy_credential"


class AttackerProfileBase(BaseModel):
    """Slim profile fields decided by the LLM (no deterministic headers)."""

    model_config = ConfigDict(extra="forbid")

    actor_type: ActorType
    goal: Goal
    target_keywords: list[Annotated[str, Field(max_length=40)]] = Field(max_length=10)
    skill_level: SkillLevel
    domain: Domain
    environment: str = Field(min_length=1, max_length=40)
    confidence: float = Field(ge=0, le=1)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        if not v.strip() or _has_control_chars(v):
            raise ValueError("environment must be non-empty without control characters")
        return v


class AttackerProfile(AttackerProfileBase):
    schema_version: str = SCHEMA_VERSION
    events_seen: int = Field(ge=0)


class ProposedActionBase(BaseModel):
    """Slim action fields decided by the LLM (no deterministic headers)."""

    model_config = ConfigDict(extra="forbid")

    action: ActionType
    rationale: str = Field(min_length=1, max_length=300)
    # only for flag_for_soc: D's dashboard needs it to raise an alert
    severity: Severity | None = None
    # required for add_file, plant_honeytoken, raise_realism; rejected on flag_for_soc
    artifact_type: ArtifactType | None = None

    @field_validator("rationale")
    @classmethod
    def validate_rationale(cls, v: str) -> str:
        if not v.strip() or _has_control_chars(v):
            raise ValueError("rationale must be non-empty without control characters")
        return v

    @model_validator(mode="after")
    def validate_action_fields(self):
        if self.action == ActionType.FLAG_FOR_SOC:
            if self.severity is None:
                raise ValueError("flag_for_soc needs a severity")
            if self.artifact_type is not None:
                raise ValueError("artifact_type is not allowed on flag_for_soc")
        else:
            if self.severity is not None:
                raise ValueError("severity is only allowed on flag_for_soc")
            if self.artifact_type is None:
                raise ValueError(f"{self.action.value} needs an artifact_type")
            if (
                self.action == ActionType.PLANT_HONEYTOKEN
                and self.artifact_type not in HONEYTOKEN_ARTIFACT_TYPES
            ):
                raise ValueError(
                    f"plant_honeytoken does not support artifact_type {self.artifact_type.value!r}"
                )
        return self


class ProposedAction(ProposedActionBase):
    schema_version: str = SCHEMA_VERSION


class ReferencedEntities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    staff_usernames: list[str] = Field(default_factory=list)
    customer_codes: list[str] = Field(default_factory=list)
    project_codes: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)


class GeneratedArtifactBase(BaseModel):
    """Slim artifact fields decided by the LLM (with path, size, account, mode checks)."""

    model_config = ConfigDict(extra="forbid")

    target_path: str = Field(min_length=2)
    content: str = Field(min_length=1)
    owner: str | None = None
    group: str | None = None
    mode: str | None = None
    mtime: AwareDatetime | None = None
    referenced_entities: ReferencedEntities | None = None

    @field_validator("target_path")
    @classmethod
    def validate_target_path(cls, v: str) -> str:
        if _has_control_chars(v):
            raise ValueError("target_path must not contain control characters")
        if not v.startswith("/") or v.endswith("/") or "//" in v:
            raise ValueError("target_path must be a normalized absolute POSIX path")
        parts = v.split("/")
        if ".." in parts or "." in parts:
            raise ValueError("target_path must not contain '..' or '.' segments")
        if posixpath.normpath(v) != v:
            raise ValueError("target_path must be normalized")
        if not v.startswith(ALLOWED_TARGET_PREFIXES):
            raise ValueError(
                f"target_path must be inside {', '.join(ALLOWED_TARGET_PREFIXES)}"
            )
        return v

    @field_validator("content")
    @classmethod
    def validate_content_size(cls, v: str) -> str:
        if len(v.encode("utf-8")) > MAX_ARTIFACT_BYTES:
            raise ValueError("content exceeds 5 MiB UTF-8 limit")
        return v

    @field_validator("owner", "group")
    @classmethod
    def validate_account(cls, v: str | None) -> str | None:
        if v is not None and v not in ALLOWED_CONTAINER_ACCOUNTS:
            raise ValueError(f"unknown container account: {v!r}")
        return v

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v: str | None) -> str | None:
        if v is not None and not _MODE_RE.match(v):
            raise ValueError(
                "mode must be a 4-digit octal string without setuid/setgid (e.g. '0600')"
            )
        return v


class GeneratedArtifact(GeneratedArtifactBase):
    schema_version: str = SCHEMA_VERSION
    artifact_type: ArtifactType
    honeytoken_kind: HoneytokenKind | None = None

    @model_validator(mode="after")
    def validate_honeytoken_placeholder(self):
        has_placeholder = HONEYTOKEN_PLACEHOLDER in self.content
        if self.honeytoken_kind is not None and not has_placeholder:
            raise ValueError(
                f"content must contain {HONEYTOKEN_PLACEHOLDER} when honeytoken_kind is set"
            )
        if self.honeytoken_kind is None and has_placeholder:
            raise ValueError(
                f"content must not contain {HONEYTOKEN_PLACEHOLDER} when honeytoken_kind is None"
            )
        return self


class UnlabelledReasoningBase(BaseModel):
    """Slim output fields decided by the LLM for reason_unlabelled."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str | None = None
    goal_hint: Goal
    confidence: float = Field(ge=0, le=1)

    @field_validator("technique_id")
    @classmethod
    def validate_technique_id(cls, v: str | None) -> str | None:
        if v is not None and not _TECHNIQUE_ID_RE.match(v):
            raise ValueError(
                f"technique_id must match MITRE ATT&CK format (e.g. 'T1083' or 'T1552.001'): {v!r}"
            )
        return v


class UnlabelledReasoning(UnlabelledReasoningBase):
    schema_version: str = SCHEMA_VERSION


class SocSummaryBase(BaseModel):
    """Slim output fields decided by the LLM for soc_summary."""

    model_config = ConfigDict(extra="forbid")

    headline: str = Field(min_length=1, max_length=200)
    goal: Goal
    key_events: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(
        max_length=15
    )
    severity: Severity

    @field_validator("headline")
    @classmethod
    def validate_headline(cls, v: str) -> str:
        if not v.strip() or _has_control_chars(v):
            raise ValueError("headline must be non-empty without control characters")
        return v

    @field_validator("key_events")
    @classmethod
    def validate_key_events(cls, items: list[str]) -> list[str]:
        for item in items:
            if not item.strip() or _has_control_chars(item):
                raise ValueError(
                    "key_events items must be non-empty without control characters"
                )
        return items


class SocSummary(SocSummaryBase):
    schema_version: str = SCHEMA_VERSION


class _Message(BaseModel):
    # what goes on the Redis streams: the answer plus who it belongs to.
    # The LLM never writes these fields, the Brain code fills them in.
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    session_id: str = Field(min_length=1)
    identity_id: str = Field(min_length=1)
    ts: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))


class ProfileMessage(_Message):
    profile: AttackerProfile


class ActionMessage(_Message):
    proposal: ProposedAction
