"""Pydantic request and response schemas for the Registry API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DoorName = Literal["ssh", "web"]
CredentialKind = Literal["generated", "bait_fixed"]
CredentialStatus = Literal["active", "expired"]


class IssueCredentialRequest(BaseModel):
    """Request payload for POST /credentials/issue."""

    model_config = ConfigDict(extra="forbid")

    visitor_key: str | None = Field(default=None, min_length=1, max_length=200)
    source_ip: str = Field(min_length=1, max_length=64)
    username: str | None = Field(default=None, min_length=1, max_length=64)


class IssueCredentialResponse(BaseModel):
    """Response payload for POST /credentials/issue."""

    identity_id: str
    username: str
    password: str
    status: CredentialStatus
    created_at: str
    expires_at: str
    reused: bool


class AuthCheckRequest(BaseModel):
    """Request payload for POST /auth/check."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(max_length=256)
    door: DoorName
    source_ip: str = Field(min_length=1, max_length=64)
    visitor_key: str | None = Field(default=None, min_length=1, max_length=200)


class AuthCheckResponse(BaseModel):
    """Response payload for POST /auth/check."""

    allowed: bool
    reason: str
    kind: CredentialKind | None = None
    links_identity: bool = False
    identity_id: str | None = None


class ExpireIdentityResponse(BaseModel):
    """Response payload for POST /identities/{identity_id}/expire."""

    identity_id: str
    expired_count: int


class CredentialSummary(BaseModel):
    """Credential metadata returned by GET /identities/{identity_id} (no raw secrets)."""

    credential_id: str
    username: str
    status: CredentialStatus
    created_at: str
    expires_at: str
    expired_at: str | None = None
    last_used_at: str | None = None


class IdentityResponse(BaseModel):
    """Response payload for GET /identities/{identity_id}."""

    identity_id: str
    kind: CredentialKind
    source_ip: str
    created_at: str
    credentials: list[CredentialSummary]
