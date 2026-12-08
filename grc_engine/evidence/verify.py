"""Tamper detection for evidence (files + hash chain) and the audit log chain."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc_engine.audit import entry_hash_for
from grc_engine.crypto import GENESIS_HASH, sha256_stream
from grc_engine.db.models import AuditLogEntry, EvidenceItem
from grc_engine.evidence.backends import EvidenceBackend
from grc_engine.evidence.chain import evidence_item_hash

IssueKind = Literal[
    "MISSING_FILE",
    "MODIFIED_FILE",
    "ITEM_HASH_MISMATCH",
    "CHAIN_BROKEN",
    "ORPHAN_FILE",
    "AUDIT_HASH_MISMATCH",
    "AUDIT_CHAIN_BROKEN",
]


@dataclass(frozen=True, slots=True)
class VerifyIssue:
    kind: IssueKind
    detail: str
    project_id: uuid.UUID | None = None
    ref: str | None = None
    """Evidence id or audit seq."""


@dataclass(slots=True)
class VerifyReport:
    evidence_items: int = 0
    files: int = 0
    audit_entries: int = 0
    issues: list[VerifyIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True if no tampering was detected (orphan files are warnings only)."""
        return not any(i.kind != "ORPHAN_FILE" for i in self.issues)


def _check_file(
    backend: EvidenceBackend, key: str, expected: str, report: VerifyReport, item: EvidenceItem
) -> None:
    report.files += 1
    if not backend.exists(key):
        report.issues.append(
            VerifyIssue("MISSING_FILE", key, project_id=item.project_id, ref=str(item.id))
        )
        return
    with backend.open(key) as fh:
        actual, _ = sha256_stream(fh)
    if actual != expected:
        report.issues.append(
            VerifyIssue(
                "MODIFIED_FILE",
                f"{key}: expected {expected[:12]}…, found {actual[:12]}…",
                project_id=item.project_id,
                ref=str(item.id),
            )
        )


def verify_evidence(
    session: Session,
    backend: EvidenceBackend,
    project_ids: Iterable[uuid.UUID] | None = None,
    report: VerifyReport | None = None,
) -> VerifyReport:
    """Re-hash every evidence file, recompute item hashes and walk each project chain."""
    report = report or VerifyReport()
    if project_ids is None:
        project_ids = session.scalars(select(EvidenceItem.project_id).distinct()).all()

    for project_id in project_ids:
        prev = GENESIS_HASH
        referenced: set[str] = set()
        rows = session.scalars(
            select(EvidenceItem)
            .where(EvidenceItem.project_id == project_id)
            .order_by(EvidenceItem.seq)
            .execution_options(yield_per=500)
        )
        for item in rows:
            report.evidence_items += 1
            if item.prev_item_hash != prev:
                report.issues.append(
                    VerifyIssue(
                        "CHAIN_BROKEN",
                        f"seq {item.seq}: prev hash does not match preceding item",
                        project_id=project_id,
                        ref=str(item.id),
                    )
                )
            expected = evidence_item_hash(
                prev_hash=item.prev_item_hash,
                evidence_id=item.id,
                project_id=item.project_id,
                kind=item.kind.value,
                source=item.source,
                collected_at=item.collected_at,
                submitted_by=item.submitted_by,
                record_sha256=item.record_sha256,
                raw_sha256=item.raw_sha256,
            )
            if expected != item.item_hash:
                report.issues.append(
                    VerifyIssue(
                        "ITEM_HASH_MISMATCH",
                        f"seq {item.seq}: stored metadata does not match its hash",
                        project_id=project_id,
                        ref=str(item.id),
                    )
                )
            _check_file(backend, item.record_path, item.record_sha256, report, item)
            referenced.add(item.record_path)
            if item.raw_path and item.raw_sha256:
                _check_file(backend, item.raw_path, item.raw_sha256, report, item)
                referenced.add(item.raw_path)
            prev = item.item_hash

        for key in backend.iter_keys(str(project_id)):
            if key not in referenced:
                report.issues.append(VerifyIssue("ORPHAN_FILE", key, project_id=project_id))
    return report


def verify_audit_log(session: Session, report: VerifyReport | None = None) -> VerifyReport:
    """Walk the global audit hash chain."""
    report = report or VerifyReport()
    prev = GENESIS_HASH
    rows = session.scalars(
        select(AuditLogEntry).order_by(AuditLogEntry.seq).execution_options(yield_per=1000)
    )
    for entry in rows:
        report.audit_entries += 1
        if entry.prev_hash != prev:
            report.issues.append(
                VerifyIssue("AUDIT_CHAIN_BROKEN", f"audit seq {entry.seq}", ref=str(entry.seq))
            )
        if entry_hash_for(entry, entry.prev_hash) != entry.entry_hash:
            report.issues.append(
                VerifyIssue("AUDIT_HASH_MISMATCH", f"audit seq {entry.seq}", ref=str(entry.seq))
            )
        prev = entry.entry_hash
    return report
