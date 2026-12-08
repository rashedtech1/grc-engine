"""Append-only, hash-chained evidence store (per project).

Layout (keys)::

    <project_id>/<yyyy>/<mm>/<evidence_id>/record.json   canonical JSON envelope
    <project_id>/<yyyy>/<mm>/<evidence_id>/raw.<ext>     optional raw payload/file

The envelope embeds the metadata (source, collector version, collected_at,
submitted_by, ...) so ``record_sha256`` covers it. ``item_hash`` chains each item to
the previous one of the same project; ``grc-engine verify`` recomputes everything.

Transaction semantics: files are written first, then the row is inserted under a
per-project advisory lock. If the surrounding transaction later rolls back, the
files remain as *orphans*, which ``verify`` reports (they are never trusted as
evidence because no DB row references them).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, BinaryIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc_engine import __version__
from grc_engine.crypto import GENESIS_HASH, canonical_json
from grc_engine.db.base import utcnow
from grc_engine.db.enums import EvidenceKind, EvidenceLinkType, ProviderType
from grc_engine.db.models import EvidenceControlLink, EvidenceItem
from grc_engine.evidence.backends import EvidenceBackend
from grc_engine.evidence.chain import evidence_item_hash, lock_chain, normalise_ts

ENVELOPE_SCHEMA = "grc-evidence/1"
_EXT_RE = re.compile(r"^[a-z0-9]{1,8}$")
_SOURCE_RE = re.compile(r"^[a-z0-9_-]{1,40}:[a-z0-9_.:-]{1,79}$")


def evidence_chain_name(project_id: uuid.UUID) -> str:
    return f"grc:evidence:{project_id}"


def evidence_prefix(project_id: uuid.UUID, evidence_id: uuid.UUID, collected_at: datetime) -> str:
    return f"{project_id}/{collected_at:%Y}/{collected_at:%m}/{evidence_id}"


class EvidenceStore:
    """Writes evidence files + rows. Never updates or deletes anything."""

    def __init__(self, session: Session, backend: EvidenceBackend) -> None:
        self.session = session
        self.backend = backend

    def add(
        self,
        *,
        project_id: uuid.UUID,
        kind: EvidenceKind,
        source: str,
        submitted_by: str,
        record: Mapping[str, Any],
        collector_version: str = __version__,
        raw: bytes | BinaryIO | None = None,
        raw_ext: str = "json",
        run_id: uuid.UUID | None = None,
        provider: ProviderType | None = None,
        account_ref: str | None = None,
        collected_at: datetime | None = None,
        reused_from: uuid.UUID | None = None,
        control_ids: Sequence[uuid.UUID] = (),
        link_type: EvidenceLinkType | None = None,
    ) -> EvidenceItem:
        """Persist one evidence item and (optionally) link it to project controls.

        Args:
            record: structured JSON-serialisable evidence (normalized data, answers, ...).
            raw: optional raw payload (API response bytes or an uploaded file stream).
            raw_ext: extension for the raw object (``[a-z0-9]{1,8}``).
            control_ids: project_control ids in the SAME project (enforced by FK).
        """
        if not _SOURCE_RE.fullmatch(source):
            raise ValueError("source must look like '<system>:<component>'")
        if not _EXT_RE.fullmatch(raw_ext):
            raise ValueError("invalid raw extension")
        if control_ids and link_type is None:
            raise ValueError("link_type is required when control_ids are given")

        evidence_id = uuid.uuid4()
        collected = collected_at or utcnow()
        prefix = evidence_prefix(project_id, evidence_id, collected)

        envelope = {
            "schema": ENVELOPE_SCHEMA,
            "evidence_id": str(evidence_id),
            "project_id": str(project_id),
            "kind": kind.value,
            "source": source,
            "collector_version": collector_version,
            "collected_at": normalise_ts(collected),
            "submitted_by": submitted_by,
            "provider": provider.value if provider else None,
            "account_ref": account_ref,
            "run_id": str(run_id) if run_id else None,
            "reused_from": str(reused_from) if reused_from else None,
            "data": record,
        }
        rec = self.backend.write_new(f"{prefix}/record.json", canonical_json(envelope))
        raw_obj = (
            self.backend.write_new(f"{prefix}/raw.{raw_ext}", raw) if raw is not None else None
        )

        lock_chain(self.session, evidence_chain_name(project_id))
        prev = self.session.scalar(
            select(EvidenceItem.item_hash)
            .where(EvidenceItem.project_id == project_id)
            .order_by(EvidenceItem.seq.desc())
            .limit(1)
        )
        prev_hash = prev or GENESIS_HASH
        item_hash = evidence_item_hash(
            prev_hash=prev_hash,
            evidence_id=evidence_id,
            project_id=project_id,
            kind=kind.value,
            source=source,
            collected_at=collected,
            submitted_by=submitted_by,
            record_sha256=rec.sha256,
            raw_sha256=raw_obj.sha256 if raw_obj else None,
        )
        item = EvidenceItem(
            id=evidence_id,
            project_id=project_id,
            run_id=run_id,
            kind=kind,
            source=source,
            collector_version=collector_version,
            provider=provider,
            account_ref=account_ref,
            collected_at=collected,
            submitted_by=submitted_by,
            record_path=rec.key,
            record_sha256=rec.sha256,
            raw_path=raw_obj.key if raw_obj else None,
            raw_sha256=raw_obj.sha256 if raw_obj else None,
            size_bytes=rec.size_bytes + (raw_obj.size_bytes if raw_obj else 0),
            reused_from_evidence_id=reused_from,
            prev_item_hash=prev_hash,
            item_hash=item_hash,
        )
        self.session.add(item)
        self.session.flush()

        if control_ids and link_type is not None:
            self.session.add_all(
                EvidenceControlLink(
                    project_id=project_id,
                    evidence_id=evidence_id,
                    project_control_id=control_id,
                    link_type=link_type,
                    linked_by=submitted_by,
                )
                for control_id in control_ids
            )
            self.session.flush()
        return item
