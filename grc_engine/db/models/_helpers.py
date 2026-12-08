"""Helpers for project-scoped tables."""

from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column


def project_id_col(*, index: bool = True) -> Mapped[uuid.UUID]:
    """Mandatory ``project_id`` column referencing ``projects.id``."""
    return mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=index
    )


def scoped_fk(
    column: str, parent_table: str, *, ondelete: str = "RESTRICT", name: str | None = None
) -> ForeignKeyConstraint:
    """Composite FK ``(project_id, column) -> parent(project_id, id)``.

    Guarantees at the database level that a child row can only reference a parent
    in the SAME project, so a missing filter in application code cannot link data
    across projects.
    """
    return ForeignKeyConstraint(
        ["project_id", column],
        [f"{parent_table}.project_id", f"{parent_table}.id"],
        ondelete=ondelete,
        name=name,
    )


def scoped_parent_unique(table: str) -> UniqueConstraint:
    """``UNIQUE (project_id, id)`` target for :func:`scoped_fk`."""
    return UniqueConstraint("project_id", "id", name=f"uq_{table}_project_id_id"[:63])
