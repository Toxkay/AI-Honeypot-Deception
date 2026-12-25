from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"


class Door(str, Enum):
    SSH = "ssh"
    WEB = "web"
    INTERNAL = "internal"


class EventType(str, Enum):
    SSH_AUTH_ATTEMPT = "ssh_auth_attempt"
    SSH_COMMAND = "ssh_command"
    WEB_REQUEST = "web_request"
    WEB_POST_BODY = "web_post_body"
    CREDENTIAL_ISSUED = "credential_issued"
    CONTAINER_ALLOCATED = "container_allocated"
    CONTAINER_DESTROYED = "container_destroyed"
    LLM_CALL = "llm_call"
    HONEYTOKEN_USED = "honeytoken_used"
    SESSION_STARTED = "session_started"
    SESSION_ENDED = "session_ended"
    GATE_DECISION = "gate_decision"
    CAPACITY_DENIED = "capacity_denied"
    IP_BLOCKED = "ip_blocked"
    CONTAINER_ERROR = "container_error"
    CONTAINER_RESOURCES = "container_resources"
    EVENT_LABELLED = "event_labelled"
    HONEYTOKEN_PLANTED = "honeytoken_planted"
    SOC_SUMMARY = "soc_summary"


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    ts: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))
    session_id: str | None = None
    identity_id: str | None = None
    door: Door
    type: EventType
    payload: dict[str, Any] = Field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION
