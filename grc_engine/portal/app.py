"""FastAPI application factory.

Phase 1 exposes only health endpoints so the container stack can run end to end.
Phase 4 adds security middleware (CSP, CSRF, HSTS, ...), auth, the admin portal
and the assignee portal.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Response, status
from sqlalchemy import text

from grc_engine import __version__
from grc_engine.config import get_settings
from grc_engine.db.session import get_engine
from grc_engine.logging import configure_logging, get_logger

_log = get_logger("grc_engine.portal")


def create_app() -> FastAPI:
    """Build the ASGI app. API docs are disabled (no anonymous schema exposure)."""
    settings = get_settings()
    configure_logging(settings.logging)
    app = FastAPI(
        title="grc-engine",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        """Liveness: the process is up."""
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz(response: Response) -> dict[str, Any]:
        """Readiness: the database is reachable. Never leaks error details."""
        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            _log.warning("readiness.db_unavailable", exc_info=True)
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "unavailable"}
        return {"status": "ready"}

    return app
