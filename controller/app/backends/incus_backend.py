"""Real decoys on Incus. Built in Phase 1.

Notes from the Phase 0 spike (see spike-results.md):
- always pass --uid, --gid and --mode to `incus file push`
- `incus file push` does not refuse to overwrite, so check the path first
- mtime is set afterwards with `incus exec ... touch -d`; ctime and Birth cannot be backdated
- store the identity with `incus config set <name> user.identity_id=<id>`
"""

from ..models import (
    AllocateResponse,
    DestroyResponse,
    InjectRequest,
    InjectResponse,
    ListContainersResponse,
    ReportResponse,
)


class IncusBackend:
    def allocate(self, identity_id: str) -> AllocateResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def inject(self, container_id: str, req: InjectRequest) -> InjectResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def report(self, container_id: str) -> ReportResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def destroy(self, container_id: str) -> DestroyResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")

    def list_containers(self) -> ListContainersResponse:
        raise NotImplementedError("IncusBackend is built in Phase 1")
