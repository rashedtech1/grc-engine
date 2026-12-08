"""Persist validated framework packs into the catalogue tables."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc_engine.db.enums import PackSource
from grc_engine.db.models import Framework, FrameworkControl, FrameworkVersion
from grc_engine.frameworks.loader import LoadedPack


class PackConflictError(ValueError):
    """Same framework/version/pack_version already stored with different content."""


@dataclass(frozen=True, slots=True)
class SyncResult:
    key: str
    version: str
    pack_version: str
    action: Literal["created", "unchanged"]
    framework_version_id: uuid.UUID


def sync_pack(
    session: Session,
    loaded: LoadedPack,
    *,
    source: PackSource = PackSource.BUILTIN,
    loaded_by: uuid.UUID | None = None,
) -> SyncResult:
    """Insert a pack version if new. Packs are immutable once stored.

    Raises:
        PackConflictError: content changed without bumping ``pack_version``.
    """
    meta = loaded.pack.meta
    framework = session.scalar(select(Framework).where(Framework.key == meta.key))
    if framework is None:
        framework = Framework(
            key=meta.key,
            name=meta.name,
            authority=meta.authority,
            is_custom=source is PackSource.CUSTOM,
            created_by=loaded_by,
        )
        session.add(framework)
        session.flush()

    existing = session.scalar(
        select(FrameworkVersion).where(
            FrameworkVersion.framework_id == framework.id,
            FrameworkVersion.version == meta.version,
            FrameworkVersion.pack_version == meta.pack_version,
        )
    )
    if existing is not None:
        if existing.pack_sha256 != loaded.sha256:
            raise PackConflictError(
                f"{meta.key} {meta.version} pack {meta.pack_version} is already loaded with "
                "different content; bump pack_version in framework.yaml"
            )
        return SyncResult(meta.key, meta.version, meta.pack_version, "unchanged", existing.id)

    fv = FrameworkVersion(
        framework_id=framework.id,
        version=meta.version,
        pack_version=meta.pack_version,
        pack_sha256=loaded.sha256,
        source=source,
        definition=loaded.pack.model_dump(mode="json"),
        loaded_by=loaded_by,
    )
    session.add(fv)
    session.flush()
    session.add_all(
        FrameworkControl(
            framework_version_id=fv.id,
            control_ref=c.ref,
            title=c.title,
            domain=c.domain,
            summary=c.summary,
            sort_order=i,
        )
        for i, c in enumerate(loaded.pack.controls)
    )
    session.flush()
    return SyncResult(meta.key, meta.version, meta.pack_version, "created", fv.id)
