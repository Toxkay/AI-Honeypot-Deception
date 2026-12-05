from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "0.1"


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
