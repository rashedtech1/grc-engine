"""Programmatic Alembic access (used by ``grc-engine init`` and tests)."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def alembic_config(url: str | None = None, *, app_role: str = "grc_app") -> Config:
    """Alembic config pointing at the packaged migrations (no alembic.ini needed)."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["skip_logging_config"] = True
    cfg.attributes["app_role"] = app_role
    if url:
        cfg.attributes["url"] = url
    return cfg


def upgrade_head(url: str | None = None, *, app_role: str = "grc_app") -> None:
    """Apply all migrations."""
    command.upgrade(alembic_config(url, app_role=app_role), "head")


def downgrade_base(url: str | None = None, *, app_role: str = "grc_app") -> None:
    """Revert all migrations (tests / disposable environments only)."""
    command.downgrade(alembic_config(url, app_role=app_role), "base")
