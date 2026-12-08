"""Admins, assignees, access keys, roles and session records."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import CITEXT, INET
from sqlalchemy.orm import Mapped, mapped_column

from grc_engine.db.base import Base, created_at_col, pg_enum, updated_at_col, uuid_pk
from grc_engine.db.enums import AccessKeyStatus, AdminRole, KeyRevokeReason, PrincipalType


class AdminUser(Base):
    """Portal administrator (username + password + TOTP, or OIDC)."""

    __tablename__ = "admin_users"

    id: Mapped[uuid.UUID] = uuid_pk()
    username: Mapped[str] = mapped_column(CITEXT, unique=True)
    email: Mapped[str] = mapped_column(CITEXT, unique=True)
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str | None] = mapped_column(Text)
    """Argon2id PHC string. NULL only for OIDC-only accounts."""
    password_changed_at: Mapped[datetime | None]
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    """AES-256-GCM ciphertext bound to this row's id (see crypto.FieldCipher)."""
    totp_enrolled_at: Mapped[datetime | None]
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    """Last accepted TOTP time-step; codes at or before it are rejected (replay guard)."""
    must_enroll_totp: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=text("true")
    )
    is_super_admin: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    locked_until: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]
    oidc_subject: Mapped[str | None] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()

    __table_args__ = (CheckConstraint("length(username) BETWEEN 3 AND 64", name="username_length"),)


class AdminPasswordHistory(Base):
    """Previous password hashes (reuse of the last N is refused)."""

    __tablename__ = "admin_password_history"

    id: Mapped[uuid.UUID] = uuid_pk()
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("admin_users.id", ondelete="CASCADE"), index=True
    )
    password_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at_col()


class AdminRecoveryCode(Base):
    """One-time TOTP recovery codes (Argon2id hashed)."""

    __tablename__ = "admin_recovery_codes"

    id: Mapped[uuid.UUID] = uuid_pk()
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("admin_users.id", ondelete="CASCADE"), index=True
    )
    code_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at_col()
    used_at: Mapped[datetime | None]


class AdminPasswordResetToken(Base):
    """Single-use password reset tokens. ``id`` is the signed token's jti."""

    __tablename__ = "admin_password_reset_tokens"

    id: Mapped[uuid.UUID] = uuid_pk()
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("admin_users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    requested_ip: Mapped[str | None] = mapped_column(INET)
    created_at: Mapped[datetime] = created_at_col()


class ProjectRoleAssignment(Base):
    """Grants an admin a role within ONE project (SUPER_ADMIN is global)."""

    __tablename__ = "project_role_assignments"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("admin_users.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[AdminRole] = mapped_column(pg_enum(AdminRole, "admin_role"))
    granted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    granted_at: Mapped[datetime] = created_at_col()

    __table_args__ = (UniqueConstraint("project_id", "admin_user_id", "role"),)


class ProjectOwner(Base):
    """Project owners (shown on cards, receive escalations)."""

    __tablename__ = "project_owners"

    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("admin_users.id", ondelete="CASCADE"), primary_key=True
    )


class Assignee(Base):
    """A person who answers questionnaires. Identified by email; no password."""

    __tablename__ = "assignees"

    id: Mapped[uuid.UUID] = uuid_pk()
    email: Mapped[str] = mapped_column(CITEXT, unique=True)
    """Normalised (NFKC + lower-case) email address."""
    display_name: Mapped[str | None] = mapped_column(String(120))
    locked_until: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (CheckConstraint("length(email) <= 254", name="email_length"),)


class AccessKey(Base):
    """Assignee access key. Only the Argon2id hash is stored."""

    __tablename__ = "access_keys"

    id: Mapped[uuid.UUID] = uuid_pk()
    assignee_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assignees.id", ondelete="CASCADE"), index=True
    )
    key_hash: Mapped[str] = mapped_column(Text)
    status: Mapped[AccessKeyStatus] = mapped_column(
        pg_enum(AccessKeyStatus, "access_key_status"), default=AccessKeyStatus.ACTIVE
    )
    created_at: Mapped[datetime] = created_at_col()
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoke_reason: Mapped[KeyRevokeReason | None] = mapped_column(
        pg_enum(KeyRevokeReason, "key_revoke_reason")
    )

    __table_args__ = (
        # Exactly one ACTIVE key per assignee, enforced by the database.
        Index(
            "uq_access_keys_one_active_per_assignee",
            "assignee_id",
            unique=True,
            postgresql_where=text("status = 'ACTIVE'"),
        ),
        CheckConstraint("expires_at > created_at", name="expiry_after_creation"),
        CheckConstraint(
            "(status = 'ACTIVE') = (revoked_at IS NULL)", name="revoked_at_matches_status"
        ),
    )


class EmailOtpChallenge(Base):
    """Emailed one-time code for groups that require a second factor."""

    __tablename__ = "email_otp_challenges"

    id: Mapped[uuid.UUID] = uuid_pk()
    assignee_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assignees.id", ondelete="CASCADE"), index=True
    )
    code_hash: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime]
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    consumed_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created_at_col()


class SessionRecord(Base):
    """Durable index of sessions. Redis holds live session state (authoritative).

    Only a SHA-256 of the session ID is stored, so this table cannot be used to
    hijack sessions.
    """

    __tablename__ = "session_records"

    id: Mapped[uuid.UUID] = uuid_pk()
    session_id_hash: Mapped[str] = mapped_column(String(64), unique=True)
    principal_type: Mapped[PrincipalType] = mapped_column(pg_enum(PrincipalType, "principal_type"))
    principal_id: Mapped[uuid.UUID] = mapped_column(index=True)
    created_at: Mapped[datetime] = created_at_col()
    last_seen_at: Mapped[datetime | None]
    absolute_expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoke_reason: Mapped[str | None] = mapped_column(String(40))
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(512))
