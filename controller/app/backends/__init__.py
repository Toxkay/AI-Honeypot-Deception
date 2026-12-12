import os

from .base import Backend


def get_backend() -> Backend:
    """Pick the implementation from the BACKEND environment variable."""
    kind = os.getenv("BACKEND", "docker").lower()
    if kind == "docker":
        from .docker_backend import DockerBackend

        return DockerBackend()
    if kind == "incus":
        from .incus_backend import IncusBackend

        return IncusBackend()
    raise ValueError(f"BACKEND must be 'docker' or 'incus', got {kind!r}")
