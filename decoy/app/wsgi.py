"""WSGI entrypoint for Gunicorn and standalone port-80 execution."""

from __future__ import annotations

import os

try:
    from .app import create_app
except ImportError:  # pragma: no cover - standalone /opt/portal execution
    from app import create_app  # type: ignore[no-redef]

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORTAL_PORT", "80"))
    app.run(host="0.0.0.0", port=port, debug=False)
