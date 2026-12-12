"""Path and id validation. Pure functions, no Docker or Incus needed."""

import posixpath
import re

from .errors import BackendError

# Contract question Q3 (proposal, to be confirmed with C).
ALLOWED_ROOTS = ("/home", "/opt", "/var/www", "/srv", "/tmp")

CONTAINER_ID_RE = re.compile(r"^decoy-[0-9a-f]{8}$")


def validate_path(path: str) -> str:
    """Return the path if it is safe to inject into, otherwise raise path_invalid."""
    if not path.startswith("/"):
        raise BackendError("path_invalid", "path must be absolute")
    if "\x00" in path:
        raise BackendError("path_invalid", "path contains a null byte")
    if ".." in path.split("/"):
        raise BackendError("path_invalid", "path must not contain '..'")
    if posixpath.normpath(path) != path:
        raise BackendError(
            "path_invalid", "path must be normalized (no '//', '.' or trailing '/')"
        )
    if not any(path.startswith(root + "/") for root in ALLOWED_ROOTS):
        raise BackendError(
            "path_invalid", f"path must be inside one of: {', '.join(ALLOWED_ROOTS)}"
        )
    return path


def is_container_id(value: str) -> bool:
    return bool(CONTAINER_ID_RE.match(value))
