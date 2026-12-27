"""FastAPI HTTP endpoints for the Brain service.

Exposes:
- GET /health            for Security A's `edge/brain_guard.py` health monitor
- POST /generate-artifact for Security C's injector (hybrid HTTP + Redis design)
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from fastapi import FastAPI
from fastapi.responses import JSONResponse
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
# echo container/identity IDs or internal PK watermarks into generated files.
_HOST_ONLY_WORLD_KEYS = frozenset({"identity_id", "container_id", "table_max_pks"})


class GenerateArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    identity_id: str | None = None
    login_user: Literal["deploy", "admin", "backup"] = "deploy"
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


def create_app(
    *,
    lifespan=None,
    health_check: Callable[[], bool] | None = None,
) -> FastAPI:
    app = FastAPI(title="Honey Agent Brain", version="0.2", lifespan=lifespan)

    @app.get("/health", response_model=None)
    def health():
        provider = llm.resolve_provider()
        body = {
            "status": "ok",
            "provider": provider,
            "model_id": llm.resolve_model_id(provider),
        }
        if health_check is not None and not health_check():
            return JSONResponse(
                status_code=503, content={**body, "status": "unhealthy"}
            )
        return body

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
            artifact=res.data,
            used_fallback=res.used_fallback,
            source=res.source,
            error=res.error,
        )

    return app


app = create_app()
