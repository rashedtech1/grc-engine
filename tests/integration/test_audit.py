from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from grc_engine.audit import AuditLogger
from grc_engine.db.enums import ActorType, AuditOutcome
from grc_engine.db.models import AuditLogEntry
from grc_engine.evidence.verify import verify_audit_log

pytestmark = pytest.mark.db


def _rec(log: AuditLogger, action: str = "auth.admin.login.failed", **kw: object) -> AuditLogEntry:
    params: dict[str, object] = {
        "action": action,
        "outcome": AuditOutcome.FAILURE,
        "actor_type": ActorType.ANONYMOUS,
        "actor_label": "anonymous",
        "ip": "203.0.113.7",
    }
    params.update(kw)
    return log.record(**params)  # type: ignore[arg-type]


def test_entries_are_chained_and_verifiable(db: Session) -> None:
    log = AuditLogger(db)
    a = _rec(log)
    b = _rec(log, "project.create", outcome=AuditOutcome.SUCCESS, project_id=uuid.uuid4())
    assert b.prev_hash == a.entry_hash
    db.expire_all()
    report = verify_audit_log(db)
    assert report.ok and report.audit_entries >= 2


def test_details_are_scrubbed_and_bounded(db: Session) -> None:
    log = AuditLogger(db)
    e = _rec(log, details={"username": "bob", "password": "hunter2", "nested": {"token": "t"}})
    assert e.details == {
        "username": "bob",
        "password": "[REDACTED]",
        "nested": {"token": "[REDACTED]"},
    }
    big = _rec(log, details={"blob": "x" * 20_000})
    assert big.details == {"truncated": True}


@pytest.mark.parametrize("action", ["Login", "login", "a..b", "x.y; DROP TABLE", "a." + "b" * 200])
def test_action_names_validated(db: Session, action: str) -> None:
    with pytest.raises(ValueError, match="action"):
        _rec(AuditLogger(db), action)


def test_ip_validated(db: Session) -> None:
    with pytest.raises(ValueError):
        _rec(AuditLogger(db), ip="not-an-ip")


def test_audit_log_append_only(db: Session) -> None:
    _rec(AuditLogger(db))
    with pytest.raises(DBAPIError, match="append-only"), db.begin_nested():
        db.execute(text("UPDATE audit_log SET outcome = 'SUCCESS'"))
    with pytest.raises(DBAPIError, match="append-only"), db.begin_nested():
        db.execute(text("DELETE FROM audit_log"))
    with pytest.raises(DBAPIError, match="append-only"), db.begin_nested():
        db.execute(text("TRUNCATE audit_log"))


def test_tampering_detected(db: Session) -> None:
    log = AuditLogger(db)
    e = _rec(log)
    _rec(log)
    db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_mutation"))
    db.execute(text("UPDATE audit_log SET outcome = 'SUCCESS' WHERE id = :id"), {"id": e.id})
    db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_mutation"))
    db.expire_all()
    report = verify_audit_log(db)
    assert [i.kind for i in report.issues] == ["AUDIT_HASH_MISMATCH"]
    assert (
        db.scalar(select(AuditLogEntry.outcome).where(AuditLogEntry.id == e.id))
        == AuditOutcome.SUCCESS
    )
