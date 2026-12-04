"""Policy loader for edge/gate.yaml."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

DEFAULT_GATE_PATH = Path(__file__).resolve().parent.parent / "edge" / "gate.yaml"

DoorName = Literal["ssh", "web"]


class BaitPair(BaseModel):
    """Fixed bait credential entry from gate.yaml."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)
    doors: list[DoorName] = Field(min_length=1)
    links_identity: bool = False
    sudo: bool = False


class GeneratedCredentialConfig(BaseModel):
    """Settings for per-visitor credentials issued at /.env."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(default="deploy", min_length=1)
    doors: list[DoorName] = Field(default_factory=lambda: ["ssh", "web"], min_length=1)
    password_length: int = Field(default=14, ge=8, le=64)
    unused_ttl_s: int = Field(default=86400, ge=60)
    links_identity: bool = True


class RateLimitConfig(BaseModel):
    """Per-IP failed-login rate limit thresholds."""

    model_config = ConfigDict(extra="forbid")

    max_failed_logins: int = Field(default=20, ge=1)
    window_s: int = Field(default=60, ge=1)
    block_duration_s: int = Field(default=900, ge=1)
    exempt_ips: list[str] = Field(default_factory=list)


class LimitsConfig(BaseModel):
    """Session and container ceilings."""

    model_config = ConfigDict(extra="forbid")

    max_sessions_per_ip: int = Field(default=3, ge=1)
    max_containers: int = Field(default=2, ge=1)
    idle_timeout_s: int = Field(default=900, ge=1)
    hard_cap_s: int = Field(default=7200, ge=1)
    bait_fixed_hard_cap_s: int = Field(default=1800, ge=1)


class GatePolicy(BaseModel):
    """Validated gate.yaml configuration."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "0.1"
    denied_users: list[str] = Field(default_factory=lambda: ["root"])
    bait_fixed: list[BaitPair] = Field(default_factory=list)
    generated_credentials: GeneratedCredentialConfig = Field(
        default_factory=GeneratedCredentialConfig
    )
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)


def load_gate_policy(path: str | Path = DEFAULT_GATE_PATH) -> GatePolicy:
    """Load and validate gate.yaml."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return GatePolicy.model_validate(raw)
