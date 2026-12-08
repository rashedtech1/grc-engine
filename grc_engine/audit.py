"""Immutable audit trail writer.

Every security-relevant action is recorded via :class:`AuditLogger`. Entries are
hash-chained (global chain, serialised with an advisory lock), stored in an
append-only table, and mirrored as structured log events so they can be forwarded
to Wazuh/SIEM via syslog.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc_engine.crypto import GENESIS_HASH, canonical_json
from grc_engine.db.base import utcnow
from grc_engine.db.enums import ActorType, AuditOutcome
from grc_engine.db.models import AuditLogEntry
from grc_engine.evidence.chain import audit_entry_hash, lock_chain, normalise_ts
from grc_engine.logging import get_logger, scrub_mapping

AUDIT_CHAIN = "grc:audit"
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,5}$")
_MAX_DETAILS_BYTES = 8 * 1024

_log = get_logger("grc_engine.audit")


def _hash_fields(
    *,
    entry_id: uuid.UUID,
    occurred_at: datetime,
    actor_type: str,
    actor_id: uuid.UUID | None,
    actor_label: str,
    ip: str | None,
    request_id: str | None,
    action: str,
    outcome: str,
    project_id: uuid.UUID | None,
    target_type: str | None,
    target_id: str | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    return {
        "id": str(entry_id),
        "occurred_at": normalise_ts(occurred_at),
        "actor_type": actor_type,
        "actor_id": str(actor_id) if actor_id else None,
        "actor_label": actor_label,
        "ip": ip,
        "request_id": request_id,
        "action": action,
        "outcome": outcome,
        "project_id": str(project_id) if project_id else None,
        "target_type": target_type,
        "target_id": target_id,
        "details": details,
    }


def entry_hash_for(entry: AuditLogEntry, prev_hash: str) -> str:
    """Recompute the hash of a stored entry (used by the verifier)."""
    return audit_entry_hash(
        prev_hash,
        _hash_fields(
            entry_id=entry.id,
            occurred_at=entry.occurred_at,
            actor_type=entry.actor_type.value,
            actor_id=entry.actor_id,
            actor_label=entry.actor_label,
            ip=str(entry.ip) if entry.ip is not None else None,
            request_id=entry.request_id,
            action=entry.action,
            outcome=entry.outcome.value,
            project_id=entry.project_id,
            target_type=entry.target_type,
            target_id=entry.target_id,
            details=entry.details,
        ),
    )


class AuditLogger:
    """Appends entries to the audit log within the caller's transaction."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def record(
        self,
        *,
        action: str,
        outcome: AuditOutcome,
        actor_type: ActorType,
        actor_label: str,
        actor_id: uuid.UUID | None = None,
        project_id: uuid.UUID | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        details: dict[str, Any] | None = None,
        ip: str | None = None,
        request_id: str | None = None,
    ) -> AuditLogEntry:
        """Write one audit entry.

        ``details`` must not contain secrets; it is additionally scrubbed of
        sensitive-looking keys and size-limited.
        """
        if len(action) > 100 or not _ACTION_RE.fullmatch(action):
            raise ValueError(f"invalid audit action name: {action!r}")
        if ip is not None:
            ip = str(ip_address(ip))
        clean = scrub_mapping(details or {})
        if len(canonical_json(clean)) > _MAX_DETAILS_BYTES:
            clean = {"truncated": True}

        entry_id = uuid.uuid4()
        occurred_at = utcnow()
        fields = _hash_fields(
            entry_id=entry_id,
            occurred_at=occurred_at,
            actor_type=actor_type.value,
            actor_id=actor_id,
            actor_label=actor_label[:200],
            ip=ip,
            request_id=request_id,
            action=action,
            outcome=outcome.value,
            project_id=project_id,
            target_type=target_type,
            target_id=target_id,
            details=clean,
        )

        lock_chain(self.session, AUDIT_CHAIN)
        prev = self.session.scalar(
            select(AuditLogEntry.entry_hash).order_by(AuditLogEntry.seq.desc()).limit(1)
        )
        prev_hash = prev or GENESIS_HASH
        entry = AuditLogEntry(
            id=entry_id,
            occurred_at=occurred_at,
            actor_type=actor_type,
            actor_id=actor_id,
            actor_label=actor_label[:200],
            ip=ip,
            request_id=request_id,
            action=action,
            outcome=outcome,
            project_id=project_id,
            target_type=target_type,
            target_id=target_id,
            details=clean,
            prev_hash=prev_hash,
            entry_hash=audit_entry_hash(prev_hash, fields),
        )
        self.session.add(entry)
        self.session.flush()
        _log.info("audit", **fields)
        return entry
