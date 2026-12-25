"""Controller: the HTTP face of the Backend contract."""

import logging
import os
import threading

from docker.errors import DockerException
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .backends import get_backend
from .errors import BackendError
from .models import (
    AllocateRequest,
    AllocateResponse,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
)

logging.basicConfig(level=logging.INFO, format="%(message)s")


def create_app(backend=None) -> FastAPI:
    app = FastAPI(title="Honey Agent controller", version="0.2-draft")
    app.state.backend = backend
    init_lock = threading.Lock()

    def backend_():
        if app.state.backend is None:
            with init_lock:  # two first requests must not both build a backend
                if app.state.backend is None:
                    kind = os.getenv("BACKEND", "docker")
                    try:
                        app.state.backend = get_backend()
                    except (DockerException, OSError) as exc:
                        raise BackendError(
                            "backend_unavailable",
                            f"Backend '{kind}' is not reachable ({exc.__class__.__name__}). "
                            "If using Docker, verify the daemon is running and your user "
                            "is in the 'docker' group (`docker ps`).",
                        )
        return app.state.backend

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {}
        loc = first.get("loc", [])
        is_path = bool(loc) and loc[0] == "path"
        field = (
            ".".join(str(x) for x in loc[1:])
            if len(loc) > 1
            else (str(loc[0]) if loc else "body")
        )
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "path_invalid" if is_path else "invalid_request",
                    "message": f"{field}: {first.get('msg', 'invalid request')}",
                    "retryable": False,
                }
            },
        )

    @app.exception_handler(BackendError)
    async def _backend_error(_: Request, exc: BackendError):
        return JSONResponse(status_code=exc.http_status, content=exc.body())

    @app.exception_handler(NotImplementedError)
    async def _not_implemented(_: Request, exc: NotImplementedError):
        return JSONResponse(
            status_code=501,
            content={
                "error": {
                    "code": "not_implemented",
                    "message": str(exc),
                    "retryable": False,
                }
            },
        )

    # Plain `def` routes: the Docker SDK blocks, FastAPI runs these in a thread pool.
    @app.get("/health")
    def health():
        """The controller is up. `backend_ready` says whether the runtime answers."""
        kind = os.getenv("BACKEND", "docker")
        try:
            backend_()
        except BackendError as exc:
            return {
                "status": "degraded",
                "backend": kind,
                "backend_ready": False,
                "detail": exc.message,
            }
        return {"status": "ok", "backend": kind, "backend_ready": True}

    @app.post("/allocate", response_model=AllocateResponse)
    def allocate(req: AllocateRequest):
        return backend_().allocate(req.identity_id, credentials=req.credentials)

    @app.post("/containers/{container_id}/inject", response_model=InjectResponse)
    def inject(container_id: str, req: InjectRequest):
        return backend_().inject(container_id, req)

    @app.get("/containers", response_model=ListContainersResponse)
    def list_containers():
        return backend_().list_containers()

    @app.get("/containers/{container_id}/report", response_model=ReportResponse)
    def report(container_id: str):
        return backend_().report(container_id)

    @app.delete("/containers/{container_id}", response_model=DestroyResponse)
    def destroy(container_id: str):
        return backend_().destroy(container_id)

    return app


app = create_app()
