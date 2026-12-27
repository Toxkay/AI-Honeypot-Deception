"""FastAPI HTTP endpoints for the Brain service.

Exposes:
- GET /health            for Security A's `edge/brain_guard.py` health monitor
- POST /generate-artifact for Security C's injector (hybrid HTTP + Redis design)
"""

from __future__ import annotations

import os
from typing import Any, Literal

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field

from brain import llm
from brain.contracts import (
    AttackerProfile,
    GeneratedArtifact,
    HoneytokenKind,
    ProposedAction,
)
from brain.tasks import run_generate_artifact

# Host-side bookkeeping keys stripped from world_state_slice so the LLM can never
# echo container/identity IDs into generated container files.
_HOST_ONLY_WORLD_KEYS = frozenset({"identity_id", "container_id"})


class GenerateArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    identity_id: str | None = None
    login_user: str = "deploy"
    profile: AttackerProfile
    proposal: ProposedAction
    universe_slice: dict[str, Any] = Field(default_factory=dict)
    world_state_slice: dict[str, Any] = Field(default_factory=dict)
    attacker_data: Any = None
    honeytoken_kind: HoneytokenKind | None = None


class GenerateArtifactResponse(BaseModel):
    status: Literal["ok", "skipped"]
    artifact: GeneratedArtifact | None = None
    used_fallback: bool
    source: str
    error: str | None = None


def create_app(*, lifespan=None) -> FastAPI:
    app = FastAPI(title="Honey Agent Brain", version="0.2", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        provider = (
            os.environ.get("LLM_PROVIDER", llm.DEFAULT_PROVIDER).strip().lower()
            or llm.DEFAULT_PROVIDER
        )
        return {
            "status": "ok",
            "provider": provider,
            "model_id": llm._resolve_model_id(provider),
        }

    @app.post("/generate-artifact", response_model=GenerateArtifactResponse)
    def generate_artifact(req: GenerateArtifactRequest) -> GenerateArtifactResponse:
        sanitized_ws = {
            k: v
            for k, v in req.world_state_slice.items()
            if k not in _HOST_ONLY_WORLD_KEYS
        }
        res = run_generate_artifact(
            req.profile,
            req.proposal,
            login_user=req.login_user,
            universe_slice=req.universe_slice,
            world_state_slice=sanitized_ws,
            attacker_data=req.attacker_data,
            honeytoken_kind=req.honeytoken_kind,
            session_id=req.session_id,
            identity_id=req.identity_id,
        )
        if res.data is None:
            return GenerateArtifactResponse(
                status="skipped",
                artifact=None,
                used_fallback=res.used_fallback,
                source=res.source,
                error=res.error,
            )
        return GenerateArtifactResponse(
            status="ok",
            artifact=GeneratedArtifact.model_validate(res.data),
            used_fallback=res.used_fallback,
            source=res.source,
            error=res.error,
        )

    return app


app = create_app()
