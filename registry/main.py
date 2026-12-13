"""FastAPI entrypoint for the Registry service."""

import os
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException

from common.events import Door, Event, EventType
from edge.events import build_sync_publisher_from_env
from registry.models import (
    AuthCheckRequest,
    AuthCheckResponse,
    ExpireIdentityResponse,
    IdentityResponse,
    IssueCredentialRequest,
    IssueCredentialResponse,
    RecordSignalsRequest,
    RecordSignalsResponse,
)
from registry.policy import DEFAULT_GATE_PATH, load_gate_policy
from registry.store import RegistryStore

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "registry.db"

EventCallback = Callable[[Event], None]


def create_app(
    db_path: str | Path | None = None,
    gate_path: str | Path | None = None,
    on_event: EventCallback | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    """Create the Registry FastAPI application."""
    state: dict[str, RegistryStore | None] = {"store": None}
    publisher = None if on_event is not None else build_sync_publisher_from_env()
    emit_event = on_event or (publisher.publish if publisher is not None else None)

    def get_store() -> RegistryStore:
        if state["store"] is None:
            resolved_db = Path(
                db_path or os.getenv("REGISTRY_DB_PATH", DEFAULT_DB_PATH)
            )
            resolved_gate = Path(
                gate_path or os.getenv("GATE_YAML_PATH", DEFAULT_GATE_PATH)
            )
            policy = load_gate_policy(resolved_gate)
            state["store"] = (
                RegistryStore(resolved_db, policy, clock=clock)
                if clock is not None
                else RegistryStore(resolved_db, policy)
            )
        return state["store"]

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        if state["store"] is not None:
            state["store"].close()
            state["store"] = None

    app = FastAPI(title="Honey Agent Registry", version="0.1.0", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/credentials/issue", response_model=IssueCredentialResponse)
    def issue_credential(req: IssueCredentialRequest) -> IssueCredentialResponse:
        res = get_store().issue_credential(req)
        if not res.reused and emit_event is not None:
            emit_event(
                Event(
                    identity_id=res.identity_id,
                    door=Door.WEB,
                    type=EventType.CREDENTIAL_ISSUED,
                    payload={"username": res.username, "source_ip": req.source_ip},
                )
            )
        return res

    @app.post("/auth/check", response_model=AuthCheckResponse)
    def auth_check(req: AuthCheckRequest) -> AuthCheckResponse:
        return get_store().check_auth(req)

    @app.post("/identities/{identity_id}/expire", response_model=ExpireIdentityResponse)
    def expire_identity(identity_id: str) -> ExpireIdentityResponse:
        res = get_store().expire_identity(identity_id)
        if res is None:
            raise HTTPException(status_code=404, detail="identity_not_found")
        return res

    @app.post("/identities/{identity_id}/signals", response_model=RecordSignalsResponse)
    def record_signals(
        identity_id: str, req: RecordSignalsRequest
    ) -> RecordSignalsResponse:
        res = get_store().record_signals(identity_id, req)
        if res is None:
            raise HTTPException(status_code=404, detail="identity_not_found")
        return res

    @app.get("/identities/{identity_id}", response_model=IdentityResponse)
    def get_identity(identity_id: str) -> IdentityResponse:
        res = get_store().get_identity(identity_id)
        if res is None:
            raise HTTPException(status_code=404, detail="identity_not_found")
        return res

    return app


app = create_app()
