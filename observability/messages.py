"""The Brain's messages on the `profiles` and `actions` streams.

The format is defined in brain/BRAIN.md (owner: Fares). Each message is a wrapper:
who it belongs to (`session_id`, `identity_id`), when (`ts`), and the answer
(`profile` or `proposal`).

These models are deliberately lenient. They check only what the dashboard and the
alerts need, and they allow extra fields, so a small change on the Brain's side does
not turn every message into a dead letter. Fares's own models check the rest.
"""

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Short = Annotated[str, Field(max_length=200)]


class _Wrapper(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: str = Field(max_length=20)
    session_id: str = Field(min_length=1, max_length=200)
    identity_id: str = Field(min_length=1, max_length=200)
    ts: AwareDatetime


class ProfileFields(BaseModel):
    model_config = ConfigDict(extra="allow")

    actor_type: Short
    goal: Short
    confidence: float = Field(ge=0, le=1)
    events_seen: int = Field(ge=0)
    target_keywords: list[Short] = Field(default_factory=list, max_length=50)
    skill_level: Short = "unknown"
    domain: Short = "both"
    environment: Short = ""


class ActionFields(BaseModel):
    model_config = ConfigDict(extra="allow")

    action: Short
    rationale: str = Field(default="", max_length=2000)
    severity: Literal["low", "medium", "high"] | None = None


class ProfileMessage(_Wrapper):
    profile: ProfileFields


class ActionMessage(_Wrapper):
    proposal: ActionFields
