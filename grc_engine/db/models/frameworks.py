"""Framework catalogue: frameworks, pack versions, controls and crosswalk."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from grc_engine.db.base import Base, created_at_col, pg_enum, uuid_pk
from grc_engine.db.enums import CrosswalkRelationship, FrameworkVersionStatus, PackSource


class Framework(Base):
    __tablename__ = "frameworks"

    id: Mapped[uuid.UUID] = uuid_pk()
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(300))
    authority: Mapped[str] = mapped_column(String(300))
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))
    created_at: Mapped[datetime] = created_at_col()

    versions: Mapped[list[FrameworkVersion]] = relationship(back_populates="framework")


class FrameworkVersion(Base):
    """An immutable, validated pack. A changed pack must bump ``pack_version``."""

    __tablename__ = "framework_versions"

    id: Mapped[uuid.UUID] = uuid_pk()
    framework_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("frameworks.id", ondelete="RESTRICT"), index=True
    )
    version: Mapped[str] = mapped_column(String(64))
    pack_version: Mapped[str] = mapped_column(String(20))
    pack_sha256: Mapped[str] = mapped_column(String(64))
    source: Mapped[PackSource] = mapped_column(pg_enum(PackSource, "pack_source"))
    status: Mapped[FrameworkVersionStatus] = mapped_column(
        pg_enum(FrameworkVersionStatus, "framework_version_status"),
        default=FrameworkVersionStatus.ACTIVE,
    )
    definition: Mapped[dict[str, Any]]
    """Full validated pack (FrameworkPack.model_dump(mode='json'))."""
    loaded_at: Mapped[datetime] = created_at_col()
    loaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("admin_users.id"))

    framework: Mapped[Framework] = relationship(back_populates="versions")
    controls: Mapped[list[FrameworkControl]] = relationship(
        back_populates="framework_version", order_by="FrameworkControl.sort_order"
    )

    __table_args__ = (UniqueConstraint("framework_id", "version", "pack_version"),)


class FrameworkControl(Base):
    """Pack-level control catalogue (for browsing and crosswalk lookups)."""

    __tablename__ = "framework_controls"

    id: Mapped[uuid.UUID] = uuid_pk()
    framework_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("framework_versions.id", ondelete="CASCADE"), index=True
    )
    control_ref: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    domain: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str] = mapped_column(Text, default="")
    sort_order: Mapped[int] = mapped_column(Integer)

    framework_version: Mapped[FrameworkVersion] = relationship(back_populates="controls")

    __table_args__ = (UniqueConstraint("framework_version_id", "control_ref"),)


class CrosswalkMapping(Base):
    """Cross-framework control mapping used for evidence-reuse suggestions."""

    __tablename__ = "crosswalk_mappings"

    id: Mapped[uuid.UUID] = uuid_pk()
    from_framework_key: Mapped[str] = mapped_column(String(64))
    from_control_ref: Mapped[str] = mapped_column(String(64))
    to_framework_key: Mapped[str] = mapped_column(String(64))
    to_control_ref: Mapped[str] = mapped_column(String(64))
    relationship_type: Mapped[CrosswalkRelationship] = mapped_column(
        "relationship", pg_enum(CrosswalkRelationship, "crosswalk_relationship")
    )
    source_version: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = created_at_col()

    __table_args__ = (
        UniqueConstraint(
            "from_framework_key", "from_control_ref", "to_framework_key", "to_control_ref"
        ),
    )
