"""Question groups, questions, evidence requests, assignments and responses."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import (
    text as sa_text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from grc_engine.db.base import Base, created_at_col, pg_enum, uuid_pk
from grc_engine.db.enums import (
    AssignmentStatus,
    GroupMode,
    QuestionType,
    ReminderKind,
    ResponseSetStatus,
    ReviewDecision,
    ScanStatus,
)
from grc_engine.db.models._helpers import project_id_col, scoped_fk, scoped_parent_unique


class QuestionGroup(Base):
    __tablename__ = "question_groups"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    source_group_ref: Mapped[str | None] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    domain: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text, default="")
    mode: Mapped[GroupMode] = mapped_column(pg_enum(GroupMode, "group_mode"))
    default_due_days: Mapped[int] = mapped_column(Integer)
    requires_email_otp: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=sa_text("false")
    )
    sort_order: Mapped[int] = mapped_column(Integer)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=sa_text("true"))

    __table_args__ = (scoped_parent_unique("question_groups"),)


class Question(Base):
    __tablename__ = "questions"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    group_id: Mapped[uuid.UUID] = mapped_column(index=True)
    source_ref: Mapped[str | None] = mapped_column(String(64))
    qtype: Mapped[QuestionType] = mapped_column(pg_enum(QuestionType, "question_type"))
    text: Mapped[str] = mapped_column(String(300))
    help: Mapped[str] = mapped_column(Text, default="")
    required: Mapped[bool] = mapped_column(Boolean, default=True)
    options: Mapped[list[Any]] = mapped_column(default=list, server_default=sa_text("'[]'::jsonb"))
    sort_order: Mapped[int] = mapped_column(Integer)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=sa_text("true"))

    __table_args__ = (
        scoped_parent_unique("questions"),
        scoped_fk("group_id", "question_groups", ondelete="CASCADE"),
    )


class EvidenceRequest(Base):
    __tablename__ = "evidence_requests"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    group_id: Mapped[uuid.UUID] = mapped_column(index=True)
    source_ref: Mapped[str | None] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    allowed_types: Mapped[list[str]] = mapped_column(ARRAY(String(10)))
    max_files: Mapped[int] = mapped_column(Integer)
    max_file_mb: Mapped[int] = mapped_column(Integer)
    required: Mapped[bool] = mapped_column(Boolean, default=True)
    sort_order: Mapped[int] = mapped_column(Integer)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=sa_text("true"))

    __table_args__ = (
        scoped_parent_unique("evidence_requests"),
        scoped_fk("group_id", "question_groups", ondelete="CASCADE"),
        CheckConstraint("max_files BETWEEN 1 AND 50", name="max_files_range"),
        CheckConstraint("max_file_mb BETWEEN 1 AND 500", name="max_file_mb_range"),
    )


class QuestionControlLink(Base):
    __tablename__ = "question_control_links"

    project_id: Mapped[uuid.UUID] = project_id_col(index=False)
    question_id: Mapped[uuid.UUID]
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)

    __table_args__ = (
        PrimaryKeyConstraint("project_id", "question_id", "project_control_id"),
        scoped_fk("question_id", "questions", ondelete="CASCADE"),
        scoped_fk("project_control_id", "project_controls", ondelete="CASCADE"),
    )


class EvidenceRequestControlLink(Base):
    __tablename__ = "evidence_request_control_links"

    project_id: Mapped[uuid.UUID] = project_id_col(index=False)
    evidence_request_id: Mapped[uuid.UUID]
    project_control_id: Mapped[uuid.UUID] = mapped_column(index=True)

    __table_args__ = (
        PrimaryKeyConstraint("project_id", "evidence_request_id", "project_control_id"),
        scoped_fk("evidence_request_id", "evidence_requests", ondelete="CASCADE"),
        scoped_fk("project_control_id", "project_controls", ondelete="CASCADE"),
    )


class ResponseSet(Base):
    """The set of answers/files being worked on.

    SHARED groups have one response set shared by all assignees; INDIVIDUAL groups
    have one per assignment. Submit/review/lock act on the response set.
    """

    __tablename__ = "response_sets"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    group_id: Mapped[uuid.UUID] = mapped_column(index=True)
    mode: Mapped[GroupMode] = mapped_column(pg_enum(GroupMode, "group_mode"))
    status: Mapped[ResponseSetStatus] = mapped_column(
        pg_enum(ResponseSetStatus, "response_set_status"), default=ResponseSetStatus.OPEN
    )
    submitted_at: Mapped[datetime | None]
    submitted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assignees.id"))
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_parent_unique("response_sets"),
        scoped_fk("group_id", "question_groups", ondelete="CASCADE"),
        # A SHARED group has at most one response set.
        Index(
            "uq_response_sets_one_shared_per_group",
            "group_id",
            unique=True,
            postgresql_where=sa_text("mode = 'SHARED'"),
        ),
    )


class Assignment(Base):
    """A question group assigned to one person in one project."""

    __tablename__ = "assignments"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    group_id: Mapped[uuid.UUID] = mapped_column(index=True)
    assignee_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assignees.id", ondelete="RESTRICT"), index=True
    )
    response_set_id: Mapped[uuid.UUID] = mapped_column(index=True)
    public_ref: Mapped[str] = mapped_column(String(64), unique=True)
    """Opaque random reference used in email links. NOT a credential."""
    status: Mapped[AssignmentStatus] = mapped_column(
        pg_enum(AssignmentStatus, "assignment_status"),
        default=AssignmentStatus.NOT_STARTED,
        index=True,
    )
    due_date: Mapped[date] = mapped_column(Date)
    assigned_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    assigned_at: Mapped[datetime] = created_at_col()
    notified_at: Mapped[datetime | None]
    started_at: Mapped[datetime | None]
    submitted_at: Mapped[datetime | None]
    reviewed_at: Mapped[datetime | None]
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    cancelled_at: Mapped[datetime | None]
    start_reminder_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default=sa_text("0")
    )
    last_start_reminder_at: Mapped[datetime | None]
    escalated_at: Mapped[datetime | None]

    __table_args__ = (
        scoped_parent_unique("assignments"),
        scoped_fk("group_id", "question_groups", ondelete="RESTRICT"),
        scoped_fk("response_set_id", "response_sets", ondelete="RESTRICT"),
        UniqueConstraint("group_id", "assignee_id"),
        CheckConstraint(
            "status = 'NOT_STARTED' OR status = 'CANCELLED' OR started_at IS NOT NULL",
            name="started_at_set_once_started",
        ),
        CheckConstraint(
            "(status = 'CANCELLED') = (cancelled_at IS NOT NULL)", name="cancelled_at_matches"
        ),
    )


class Answer(Base):
    """Append-only answer revisions; ``is_current`` marks the latest one."""

    __tablename__ = "answers"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    response_set_id: Mapped[uuid.UUID] = mapped_column(index=True)
    question_id: Mapped[uuid.UUID] = mapped_column(index=True)
    value: Mapped[dict[str, Any]]
    """``{"value": ...}`` validated against the question type before insert."""
    revision: Mapped[int] = mapped_column(Integer)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)
    answered_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assignees.id"))
    answered_at: Mapped[datetime] = created_at_col()
    imported_from_answer_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("answers.id"))
    needs_reconfirmation: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=sa_text("false")
    )

    __table_args__ = (
        scoped_fk("response_set_id", "response_sets", ondelete="CASCADE"),
        scoped_fk("question_id", "questions", ondelete="CASCADE"),
        UniqueConstraint("response_set_id", "question_id", "revision"),
        Index(
            "uq_answers_one_current",
            "response_set_id",
            "question_id",
            unique=True,
            postgresql_where=sa_text("is_current"),
        ),
    )


class UploadedFile(Base):
    """An evidence file uploaded by an assignee (stored outside the web root)."""

    __tablename__ = "uploaded_files"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    response_set_id: Mapped[uuid.UUID] = mapped_column(index=True)
    evidence_request_id: Mapped[uuid.UUID] = mapped_column(index=True)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("assignees.id"))
    original_name: Mapped[str] = mapped_column(String(255))
    """Sanitised display name only; never used as a path."""
    storage_key: Mapped[str] = mapped_column(String(128), unique=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    mime_detected: Mapped[str] = mapped_column(String(127))
    sha256: Mapped[str] = mapped_column(String(64))
    scan_status: Mapped[ScanStatus] = mapped_column(
        pg_enum(ScanStatus, "scan_status"), default=ScanStatus.PENDING
    )
    scan_detail: Mapped[str | None] = mapped_column(String(255))
    scanned_at: Mapped[datetime | None]
    uploaded_at: Mapped[datetime] = created_at_col()
    withdrawn_at: Mapped[datetime | None]

    __table_args__ = (
        scoped_fk("response_set_id", "response_sets", ondelete="CASCADE"),
        scoped_fk("evidence_request_id", "evidence_requests", ondelete="CASCADE"),
        CheckConstraint("size_bytes > 0", name="non_empty"),
    )


class Review(Base):
    __tablename__ = "reviews"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    response_set_id: Mapped[uuid.UUID] = mapped_column(index=True)
    reviewer_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("admin_users.id"))
    decision: Mapped[ReviewDecision] = mapped_column(pg_enum(ReviewDecision, "review_decision"))
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_fk("response_set_id", "response_sets", ondelete="CASCADE"),
        CheckConstraint(
            "decision = 'ACCEPTED' OR length(comment) > 0", name="changes_require_comment"
        ),
    )


class Reminder(Base):
    """One row per reminder sent; the unique key makes the hourly job idempotent."""

    __tablename__ = "reminders"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = project_id_col()
    assignment_id: Mapped[uuid.UUID] = mapped_column(index=True)
    kind: Mapped[ReminderKind] = mapped_column(pg_enum(ReminderKind, "reminder_kind"))
    reminder_date: Mapped[date] = mapped_column(Date)
    outbound_email_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("outbound_emails.id"))
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        scoped_fk("assignment_id", "assignments", ondelete="CASCADE"),
        UniqueConstraint("assignment_id", "kind", "reminder_date"),
    )
