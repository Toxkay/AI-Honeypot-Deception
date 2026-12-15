"""Pydantic request and response schemas for the Registry API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DoorName = Literal["ssh", "web"]
CredentialKind = Literal["generated", "bait_fixed"]
CredentialStatus = Literal["active", "expired"]
SignalStrength = Literal["strong", "medium", "weak"]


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
    ssh_pubkey_fingerprints: list[str] = Field(default_factory=list)
    hassh: str | None = Field(default=None, max_length=64)
    tls_fingerprint: str | None = Field(default=None, max_length=256)
    user_agent: str | None = Field(default=None, max_length=512)
    timing_bucket: str | None = Field(default=None, max_length=64)


class AuthCheckResponse(BaseModel):
    """Response payload for POST /auth/check."""

    allowed: bool
    reason: str
    kind: CredentialKind | None = None
    links_identity: bool = False
    identity_id: str | None = None
    is_returner: bool = False
    matched_strong_signals: list[str] = Field(default_factory=list)
    corroborating_signals: list[str] = Field(default_factory=list)


class IdentitySignalSummary(BaseModel):
    """Tier 0 signal stored for an attacker identity."""

    signal_kind: str
    signal_strength: SignalStrength
    signal_value: str
    door: DoorName
    first_seen_at: str
    last_seen_at: str


class RecordSignalsRequest(BaseModel):
    """Request payload for POST /identities/{identity_id}/signals."""

    model_config = ConfigDict(extra="forbid")

    door: DoorName
    source_ip: str | None = Field(default=None, max_length=64)
    ssh_pubkey_fingerprints: list[str] = Field(default_factory=list)
    visitor_key: str | None = Field(default=None, min_length=1, max_length=200)
    hassh: str | None = Field(default=None, max_length=64)
    tls_fingerprint: str | None = Field(default=None, max_length=256)
    user_agent: str | None = Field(default=None, max_length=512)
    timing_bucket: str | None = Field(default=None, max_length=64)


class RecordSignalsResponse(BaseModel):
    """Response payload for POST /identities/{identity_id}/signals."""

    identity_id: str
    recorded_count: int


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
    signals: list[IdentitySignalSummary] = Field(default_factory=list)
