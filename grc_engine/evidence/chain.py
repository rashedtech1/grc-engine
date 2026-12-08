"""Hash-chain link computation shared by the writer and the verifier.

Keeping this in one pure module guarantees the verifier recomputes exactly what the
writer produced.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from grc_engine.crypto import GENESIS_HASH, chain_hash


def normalise_ts(ts: datetime) -> str:
    """UTC ISO-8601 with microseconds; stable across DB round-trips/time zones."""
    if ts.tzinfo is None:
        raise ValueError("timestamps in hash chains must be timezone-aware")
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def evidence_item_hash(
    *,
    prev_hash: str,
    evidence_id: uuid.UUID,
    project_id: uuid.UUID,
    kind: str,
    source: str,
    collected_at: datetime,
    submitted_by: str,
    record_sha256: str,
    raw_sha256: str | None,
) -> str:
    """Hash of one evidence item, chained to the previous item of the same project."""
    return chain_hash(
        prev_hash,
        [
            ("id", str(evidence_id)),
            ("project_id", str(project_id)),
            ("kind", kind),
            ("source", source),
            ("collected_at", normalise_ts(collected_at)),
            ("submitted_by", submitted_by),
            ("record_sha256", record_sha256),
            ("raw_sha256", raw_sha256),
        ],
    )


def audit_entry_hash(prev_hash: str, fields: dict[str, Any]) -> str:
    """Hash of one audit entry chained to the previous entry (global chain)."""
    return chain_hash(prev_hash, sorted(fields.items()))


def lock_chain(session: Session, chain_name: str) -> None:
    """Serialise writers of one chain for the rest of the current transaction."""
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:n, 0))"), {"n": chain_name}
    )


__all__ = [
    "GENESIS_HASH",
    "audit_entry_hash",
    "evidence_item_hash",
    "lock_chain",
    "normalise_ts",
]
