"""Request and response models (Backend contract section 3)."""

import base64
import binascii
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

MAX_INJECT_BYTES = 5 * 1024 * 1024
SSH_USERS = ("deploy", "admin", "backup")
MAX_PASSWORD_LEN = 128


class Credential(BaseModel):
    username: str
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LEN, repr=False)

    @field_validator("username")
    @classmethod
    def _allowed_user(cls, v: str) -> str:
        if v not in SSH_USERS:
            raise ValueError(f"username must be one of {', '.join(SSH_USERS)}")
        return v

    @field_validator("password")
    @classmethod
    def _safe_password(cls, v: str) -> str:
        if "\n" in v or "\r" in v or "\x00" in v:
            raise ValueError("password must not contain newlines or null bytes")
        return v

    model_config = {
        "json_schema_extra": {
            "examples": [{"username": "deploy", "password": "<redacted>"}]
        }
    }


class AllocateRequest(BaseModel):
    identity_id: str = Field(min_length=1, max_length=200)
    credentials: list[Credential] | None = None


class AllocateResponse(BaseModel):
    container_id: str
    ip: str
    ssh_port: int = 22
    reused: bool


class InjectRequest(BaseModel):
    path: str
    content_b64: str
    # Octal string such as "0644". Setuid and setgid bits are not allowed.
    mode: str = Field(default="0644", pattern=r"^0?[0-7]{3}$")
    # A user or group name, or a numeric id. Names cannot start with "-".
    owner: str = Field(default="root", pattern=r"^([a-z_][a-z0-9_-]{0,31}|[0-9]{1,9})$")
    group: str = Field(default="root", pattern=r"^([a-z_][a-z0-9_-]{0,31}|[0-9]{1,9})$")
    mtime: datetime | None = None  # ISO 8601, best effort

    @field_validator("content_b64")
    @classmethod
    def _valid_base64(cls, v: str) -> str:
        compact = "".join(v.split())
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError) as e:
            raise ValueError("content_b64 is not valid base64") from e
        if len(raw) > MAX_INJECT_BYTES:
            raise ValueError("content is larger than 5 MiB")
        return v


class InjectResponse(BaseModel):
    ok: bool
    path: str
    # None when no mtime was requested. False if it was requested but not applied.
    mtime_set: bool | None = None


class Resources(BaseModel):
    cpu_pct: float = 0.0
    mem_bytes: int = 0
    disk_bytes: int = 0
    processes: int = 0


class ReportResponse(BaseModel):
    container_id: str
    identity_id: str
    state: str  # starting, running, stopped, destroying
    created_at: str
    uptime_s: int
    resources: Resources


class DestroyResponse(BaseModel):
    destroyed: bool
    diff_saved: bool


class ContainerSummary(BaseModel):
    container_id: str
    identity_id: str
    ip: str
    state: str
    created_at: str


class ListContainersResponse(BaseModel):
    containers: list[ContainerSummary]
