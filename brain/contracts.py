from datetime import UTC, datetime
from enum import Enum
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = "0.2"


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


class AttackerProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    actor_type: ActorType
    goal: Goal
    target_keywords: list[Annotated[str, Field(max_length=40)]] = Field(max_length=10)
    skill_level: SkillLevel
    domain: Domain
    environment: str = Field(max_length=40)
    confidence: float = Field(ge=0, le=1)
    events_seen: int = Field(ge=0)


class ProposedAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    action: ActionType
    rationale: str = Field(max_length=300)
    # only for flag_for_soc: D's dashboard needs it to raise an alert
    severity: Severity | None = None

    @model_validator(mode="after")
    def severity_only_for_flag(self):
        if self.action == ActionType.FLAG_FOR_SOC and self.severity is None:
            raise ValueError("flag_for_soc needs a severity")
        if self.action != ActionType.FLAG_FOR_SOC and self.severity is not None:
            raise ValueError("severity is only allowed on flag_for_soc")
        return self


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
