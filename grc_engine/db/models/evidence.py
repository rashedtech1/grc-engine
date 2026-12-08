"""Collection runs, append-only evidence, check results and evaluations."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, ForeignKey, Identity, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from grc_engine.db.base import Base, created_at_col, pg_enum, uuid_pk
from grc_engine.db.enums import (
    CheckStatus,
    ControlStatus,
    EvidenceKind,
    EvidenceLinkType,
    ProviderType,
    RunStatus,
    RunTrigger,
)
from grc_engine.db.models._helpers import project_id_col, scoped_fk, scoped_parent_unique


class CollectionRun(Base):
    __tablename__ = "collection_runs"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    trigger: Mapped[RunTrigger] = mapped_column(pg_enum(RunTrigger, "run_trigger"))
    triggered_by: Mapped[str | None] = mapped_column(String(200))
    started_at: Mapped[datetime] = created_at_col()
    finished_at: Mapped[datetime | None]
    status: Mapped[RunStatus] = mapped_column(
        pg_enum(RunStatus, "run_status"), default=RunStatus.RUNNING
    )
    summary: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (scoped_parent_unique("collection_runs"),)


class CollectionErrorRecord(Base):
    """A provider/account failure inside a run (the run continues)."""

    __tablename__ = "collection_errors"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    run_id: Mapped[uuid.UUID] = mapped_column(index=True)
    provider: Mapped[ProviderType] = mapped_column(pg_enum(ProviderType, "provider_type"))
    account_ref: Mapped[str | None] = mapped_column(String(256))
    operation: Mapped[str] = mapped_column(String(120))
    error_type: Mapped[str] = mapped_column(String(20))
    message: Mapped[str] = mapped_column(Text)
    occurred_at: Mapped[datetime] = created_at_col()

    __table_args__ = (scoped_fk("run_id", "collection_runs", ondelete="CASCADE"),)


class EvidenceItem(Base):
    """Append-only evidence record with a per-project SHA-256 hash chain.

    UPDATE/DELETE/TRUNCATE are blocked by triggers and by revoking privileges from
    the runtime DB role.
    """

    __tablename__ = "evidence_items"

    seq: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    id: Mapped[uuid.UUID] = mapped_column(
        unique=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    project_id: Mapped[uuid.UUID] = project_id_col()
    run_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    kind: Mapped[EvidenceKind] = mapped_column(pg_enum(EvidenceKind, "evidence_kind"))
    source: Mapped[str] = mapped_column(String(120))
    """e.g. ``aws:iam``, ``azure:entra``, ``portal:answer``, ``portal:upload``."""
    collector_version: Mapped[str] = mapped_column(String(40))
    provider: Mapped[ProviderType | None] = mapped_column(pg_enum(ProviderType, "provider_type"))
    account_ref: Mapped[str | None] = mapped_column(String(256))
    collected_at: Mapped[datetime]
    submitted_by: Mapped[str] = mapped_column(String(200))
    """Principal label: ``system:collector``, ``assignee:<uuid>``, ``admin:<uuid>``, ``cli``."""
    record_path: Mapped[str] = mapped_column(String(512))
    record_sha256: Mapped[str] = mapped_column(String(64))
    raw_path: Mapped[str | None] = mapped_column(String(512))
    raw_sha256: Mapped[str | None] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    reused_from_evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence_items.id")
    )
    prev_item_hash: Mapped[str] = mapped_column(String(64))
    item_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_parent_unique("evidence_items"),
        scoped_fk("run_id", "collection_runs", ondelete="RESTRICT"),
    )


class EvidenceControlLink(Base):
    """Append-only link between evidence and a project control."""

    __tablename__ = "evidence_control_links"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    evidence_id: Mapped[uuid.UUID] = mapped_column(index=True)
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)
    link_type: Mapped[EvidenceLinkType] = mapped_column(
        pg_enum(EvidenceLinkType, "evidence_link_type")
    )
    linked_by: Mapped[str] = mapped_column(String(200))
    linked_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_fk("evidence_id", "evidence_items", ondelete="RESTRICT"),
        scoped_fk("project_control_id", "project_controls", ondelete="RESTRICT"),
    )


class EvidenceReuseLog(Base):
    """Admin-confirmed reuse of accepted evidence from another project."""

    __tablename__ = "evidence_reuse_log"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    """Target project."""
    target_control_id: Mapped[uuid.UUID]
    source_evidence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evidence_items.id"))
    new_evidence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evidence_items.id"))
    crosswalk_mapping_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("crosswalk_mappings.id")
    )
    confirmed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("admin_users.id"))
    confirmed_at: Mapped[datetime] = created_at_col()

    __table_args__ = (scoped_fk("target_control_id", "project_controls", ondelete="CASCADE"),)


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    collection_run_id: Mapped[uuid.UUID | None]
    started_at: Mapped[datetime] = created_at_col()
    finished_at: Mapped[datetime | None]

    __table_args__ = (
        scoped_parent_unique("evaluation_runs"),
        scoped_fk("collection_run_id", "collection_runs", ondelete="RESTRICT"),
    )


class CheckResultRecord(Base):
    __tablename__ = "check_results"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    evaluation_run_id: Mapped[uuid.UUID] = mapped_column(index=True)
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)
    check_id: Mapped[str] = mapped_column(String(80))
    status: Mapped[CheckStatus] = mapped_column(pg_enum(CheckStatus, "check_status"))
    reason: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("evidence_items.id"))
    evaluated_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_fk("evaluation_run_id", "evaluation_runs", ondelete="CASCADE"),
        scoped_fk("project_control_id", "project_controls", ondelete="CASCADE"),
    )


class ControlEvaluation(Base):
    __tablename__ = "control_evaluations"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    evaluation_run_id: Mapped[uuid.UUID] = mapped_column(index=True)
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)
    status: Mapped[ControlStatus] = mapped_column(pg_enum(ControlStatus, "control_status"))
    automated_status: Mapped[CheckStatus | None] = mapped_column(
        pg_enum(CheckStatus, "check_status")
    )
    manual_status: Mapped[str | None] = mapped_column(String(30))
    reason: Mapped[str] = mapped_column(Text)
    checks_passed: Mapped[int] = mapped_column(Integer, default=0)
    checks_total: Mapped[int] = mapped_column(Integer, default=0)
    evaluated_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_fk("evaluation_run_id", "evaluation_runs", ondelete="CASCADE"),
        scoped_fk("project_control_id", "project_controls", ondelete="CASCADE"),
    )
