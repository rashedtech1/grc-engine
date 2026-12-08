"""Compliance projects and their per-project copy of the framework."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from grc_engine.db.base import Base, created_at_col, pg_enum, updated_at_col, uuid_pk
from grc_engine.db.enums import (
    Applicability,
    CheckAggregation,
    ControlEvaluationMode,
    ProjectStatus,
    ProviderType,
)
from grc_engine.db.models._helpers import project_id_col, scoped_fk, scoped_parent_unique


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200))
    framework_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("framework_versions.id", ondelete="RESTRICT"), index=True
    )
    pack_version_used: Mapped[str] = mapped_column(String(20))
    pack_sha256_used: Mapped[str] = mapped_column(String(64))
    period_label: Mapped[str] = mapped_column(String(40))
    year: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[ProjectStatus] = mapped_column(
        pg_enum(ProjectStatus, "project_status"), default=ProjectStatus.DRAFT, index=True
    )
    start_date: Mapped[date | None] = mapped_column(Date)
    target_audit_date: Mapped[date | None] = mapped_column(Date)
    cloned_from_project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    settings: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()
    archived_at: Mapped[datetime | None]

    controls: Mapped[list[ProjectControl]] = relationship(
        back_populates="project", order_by="ProjectControl.sort_order"
    )
    scopes: Mapped[list[ProjectScope]] = relationship(back_populates="project")

    __table_args__ = (
        UniqueConstraint("name", name="uq_projects_name"),
        CheckConstraint("year BETWEEN 2000 AND 2100", name="year_range"),
        CheckConstraint(
            "target_audit_date IS NULL OR start_date IS NULL OR target_audit_date >= start_date",
            name="audit_after_start",
        ),
        CheckConstraint(
            "(status = 'ARCHIVED') = (archived_at IS NOT NULL)", name="archived_at_matches_status"
        ),
    )


class ProjectScope(Base):
    """A cloud account/subscription/project/cluster in scope for a project.

    ``connection_profile`` names a provider profile in config; credentials are never
    stored here.
    """

    __tablename__ = "project_scopes"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    provider: Mapped[ProviderType] = mapped_column(pg_enum(ProviderType, "provider_type"))
    account_ref: Mapped[str] = mapped_column(String(256))
    display_name: Mapped[str | None] = mapped_column(String(200))
    connection_profile: Mapped[str | None] = mapped_column(String(80))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))

    project: Mapped[Project] = relationship(back_populates="scopes")

    __table_args__ = (UniqueConstraint("project_id", "provider", "account_ref"),)


class ProjectControl(Base):
    """The project's own copy of a control (editable; SoA row)."""

    __tablename__ = "project_controls"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    source_control_ref: Mapped[str | None] = mapped_column(String(64))
    """Ref in the pack this was generated from; NULL for admin-added controls."""
    control_ref: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    domain: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str] = mapped_column(Text, default="")
    licensed_text: Mapped[str | None] = mapped_column(Text)
    """Official wording pasted by a licensed organisation (never shipped in packs)."""
    evaluation: Mapped[ControlEvaluationMode] = mapped_column(
        pg_enum(ControlEvaluationMode, "control_evaluation_mode")
    )
    applicability: Mapped[Applicability] = mapped_column(
        pg_enum(Applicability, "applicability"), default=Applicability.APPLICABLE
    )
    na_justification: Mapped[str | None] = mapped_column(Text)
    na_set_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    na_set_at: Mapped[datetime | None]
    owner_admin_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    sort_order: Mapped[int] = mapped_column(Integer)

    project: Mapped[Project] = relationship(back_populates="controls")
    checks: Mapped[list[ProjectControlCheck]] = relationship(
        back_populates="control",
        primaryjoin="and_(ProjectControl.id == foreign(ProjectControlCheck.project_control_id), "
        "ProjectControl.project_id == foreign(ProjectControlCheck.project_id))",
        viewonly=True,
    )

    __table_args__ = (
        scoped_parent_unique("project_controls"),
        UniqueConstraint("project_id", "control_ref"),
        CheckConstraint(
            "applicability = 'APPLICABLE' OR length(coalesce(na_justification, '')) >= 20",
            name="na_requires_justification",
        ),
    )


class ProjectControlCheck(Base):
    """Automated check mapped to a project control (copied from checks.yaml)."""

    __tablename__ = "project_control_checks"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)
    check_id: Mapped[str] = mapped_column(String(80))
    params: Mapped[dict[str, Any]] = mapped_column(default=dict, server_default=text("'{}'::jsonb"))
    aggregation: Mapped[CheckAggregation] = mapped_column(
        pg_enum(CheckAggregation, "check_aggregation"), default=CheckAggregation.ALL
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))

    control: Mapped[ProjectControl] = relationship(
        back_populates="checks",
        primaryjoin="and_(ProjectControl.id == foreign(ProjectControlCheck.project_control_id), "
        "ProjectControl.project_id == foreign(ProjectControlCheck.project_id))",
        viewonly=True,
    )

    __table_args__ = (
        scoped_fk("project_control_id", "project_controls", ondelete="CASCADE"),
        UniqueConstraint("project_control_id", "check_id"),
    )
