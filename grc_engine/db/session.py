"""Engine and session factory."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from grc_engine.config import Settings, get_settings


class DatabaseNotConfiguredError(RuntimeError):
    """``database.url`` is not set."""


def make_engine(url: str, *, pool_size: int = 10, echo: bool = False) -> Engine:
    """Create an engine. ``hide_parameters`` keeps bound values out of error logs."""
    return create_engine(
        url,
        pool_size=pool_size,
        pool_pre_ping=True,
        echo=echo,
        hide_parameters=True,
        future=True,
    )


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Process-wide engine built from settings."""
    settings: Settings = get_settings()
    if settings.database.url is None:
        raise DatabaseNotConfiguredError("database.url is not configured (set GRC_DATABASE__URL)")
    return make_engine(
        settings.database.url.get_secret_value(),
        pool_size=settings.database.pool_size,
        echo=settings.database.echo,
    )


def session_factory(engine: Engine | None = None) -> sessionmaker[Session]:
    return sessionmaker(bind=engine or get_engine(), expire_on_commit=False, future=True)


@contextmanager
def session_scope(engine: Engine | None = None) -> Iterator[Session]:
    """Transactional scope: commit on success, roll back on error."""
    session = session_factory(engine)()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
