"""Celery application (worker + beat).

Phase 1 registers only a health task; later phases add collection runs, email
sending, reminders (hourly), key expiry and drift checks.
"""

from __future__ import annotations

from celery import Celery

from grc_engine.config import get_settings


def create_celery() -> Celery:
    """Celery app using Redis as broker; JSON-only serialisation (no pickle)."""
    settings = get_settings()
    broker = settings.redis.url.get_secret_value() if settings.redis.url else "memory://"
    app = Celery("grc_engine", broker=broker, include=["grc_engine.scheduler.jobs"])
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_ignore_result=True,
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        timezone="UTC",
        enable_utc=True,
        worker_hijack_root_logger=False,
        beat_schedule={},
    )
    return app


celery_app = create_celery()
