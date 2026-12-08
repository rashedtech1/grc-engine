"""Scheduled and background jobs."""

from __future__ import annotations

from grc_engine.scheduler.celery_app import celery_app


@celery_app.task(name="grc.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    """Health task used to check the worker is consuming."""
    return "pong"
