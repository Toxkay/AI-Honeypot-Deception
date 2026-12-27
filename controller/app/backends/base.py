"""The Backend interface. DockerBackend and IncusBackend both implement it."""

from typing import Protocol

from ..models import (
    AllocateResponse,
    Credential,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
)


class Backend(Protocol):
    def allocate(
        self, identity_id: str, credentials: list[Credential] | None = None
    ) -> AllocateResponse: ...

    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse: ...

    def report(self, container_id: str) -> ReportResponse: ...

    def destroy(self, container_id: str) -> DestroyResponse: ...

    def list_containers(self) -> ListContainersResponse: ...
