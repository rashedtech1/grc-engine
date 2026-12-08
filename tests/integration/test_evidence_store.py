from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from grc_engine.crypto import GENESIS_HASH, sha256_hex
from grc_engine.db.enums import EvidenceKind, EvidenceLinkType, ProviderType
from grc_engine.db.models import EvidenceControlLink, EvidenceItem, ProjectControl
from grc_engine.evidence.backends import LocalFilesystemBackend
from grc_engine.evidence.store import EvidenceStore
from grc_engine.evidence.verify import verify_evidence
from tests.integration.conftest import MakeProject

pytestmark = pytest.mark.db


def _add(store: EvidenceStore, project_id: uuid.UUID, **kw: object) -> EvidenceItem:
    params: dict[str, object] = {
        "project_id": project_id,
        "kind": EvidenceKind.AUTOMATED,
        "source": "aws:iam",
        "submitted_by": "system:collector",
        "record": {"users": 3},
        "raw": b'{"raw": true}',
        "provider": ProviderType.AWS,
        "account_ref": "123456789012",
    }
    params.update(kw)
    return store.add(**params)  # type: ignore[arg-type]


def test_chain_links_items_per_project(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p1, p2 = make_project(), make_project()
    store = EvidenceStore(db, backend)
    a = _add(store, p1.id)
    b = _add(store, p1.id)
    c = _add(store, p2.id)
    assert a.prev_item_hash == GENESIS_HASH
    assert b.prev_item_hash == a.item_hash
    assert c.prev_item_hash == GENESIS_HASH  # independent chain per project
    report = verify_evidence(db, backend, [p1.id, p2.id])
    assert report.ok and report.issues == []
    assert report.evidence_items == 3 and report.files == 6


def test_record_envelope_contents(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p = make_project()
    item = _add(EvidenceStore(db, backend), p.id, raw=None)
    with backend.open(item.record_path) as fh:
        body = fh.read()
    assert sha256_hex(body) == item.record_sha256
    assert b'"schema":"grc-evidence/1"' in body
    assert f'"project_id":"{p.id}"'.encode() in body
    assert item.raw_path is None


def test_detects_modified_and_missing_files(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p = make_project()
    store = EvidenceStore(db, backend)
    a, b = _add(store, p.id), _add(store, p.id)
    raw = backend.root / a.raw_path  # type: ignore[operator]
    raw.chmod(0o640)
    raw.write_bytes(b"forged")
    rec = backend.root / b.record_path
    rec.chmod(0o640)
    rec.unlink()
    report = verify_evidence(db, backend, [p.id])
    kinds = sorted(i.kind for i in report.issues)
    assert kinds == ["MISSING_FILE", "MODIFIED_FILE"]
    assert not report.ok


def test_orphan_files_are_warnings(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p = make_project()
    _add(EvidenceStore(db, backend), p.id)
    backend.write_new(f"{p.id}/2026/01/{uuid.uuid4()}/record.json", b"{}")
    report = verify_evidence(db, backend, [p.id])
    assert [i.kind for i in report.issues] == ["ORPHAN_FILE"]
    assert report.ok


def test_detects_db_metadata_tampering(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    """Even a superuser who disables the trigger is caught by the hash chain."""
    p = make_project()
    store = EvidenceStore(db, backend)
    a, _b = _add(store, p.id), _add(store, p.id)
    db.execute(text("ALTER TABLE evidence_items DISABLE TRIGGER evidence_items_no_mutation"))
    db.execute(
        text("UPDATE evidence_items SET submitted_by = 'admin:forged' WHERE id = :id"), {"id": a.id}
    )
    db.execute(text("ALTER TABLE evidence_items ENABLE TRIGGER evidence_items_no_mutation"))
    db.expire_all()
    report = verify_evidence(db, backend, [p.id])
    assert [i.kind for i in report.issues] == ["ITEM_HASH_MISMATCH"]


def test_detects_deleted_chain_link(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p = make_project()
    store = EvidenceStore(db, backend)
    _a, b, _c = _add(store, p.id), _add(store, p.id), _add(store, p.id)
    db.execute(text("ALTER TABLE evidence_items DISABLE TRIGGER evidence_items_no_mutation"))
    db.execute(text("DELETE FROM evidence_items WHERE id = :id"), {"id": b.id})
    db.execute(text("ALTER TABLE evidence_items ENABLE TRIGGER evidence_items_no_mutation"))
    db.expire_all()
    report = verify_evidence(db, backend, [p.id])
    assert "CHAIN_BROKEN" in {i.kind for i in report.issues}


@pytest.mark.parametrize(
    "stmt", ["UPDATE evidence_items SET source='x:y'", "DELETE FROM evidence_items"]
)
def test_evidence_is_append_only(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend, stmt: str
) -> None:
    _add(EvidenceStore(db, backend), make_project().id)
    with pytest.raises(DBAPIError, match="append-only"), db.begin_nested():
        db.execute(text(stmt))


def test_links_to_controls(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p = make_project()
    ctrl = db.scalar(select(ProjectControl).where(ProjectControl.project_id == p.id).limit(1))
    assert ctrl is not None
    item = _add(
        EvidenceStore(db, backend), p.id, control_ids=[ctrl.id], link_type=EvidenceLinkType.CHECK
    )
    link = db.scalar(select(EvidenceControlLink).where(EvidenceControlLink.evidence_id == item.id))
    assert link is not None and link.project_control_id == ctrl.id


def test_cannot_link_evidence_to_other_projects_control(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    p1, p2 = make_project(), make_project()
    foreign = db.scalar(select(ProjectControl).where(ProjectControl.project_id == p2.id).limit(1))
    assert foreign is not None
    with pytest.raises(IntegrityError), db.begin_nested():
        _add(
            EvidenceStore(db, backend),
            p1.id,
            control_ids=[foreign.id],
            link_type=EvidenceLinkType.CHECK,
        )


def test_input_validation(
    db: Session, make_project: MakeProject, backend: LocalFilesystemBackend
) -> None:
    store = EvidenceStore(db, backend)
    pid = make_project().id
    with pytest.raises(ValueError, match="source"):
        _add(store, pid, source="no colon")
    with pytest.raises(ValueError, match="extension"):
        _add(store, pid, raw_ext="../sh")
    with pytest.raises(ValueError, match="link_type"):
        _add(store, pid, control_ids=[uuid.uuid4()])


def test_no_files_when_backend_root_differs(
    tmp_path: Path, db: Session, make_project: MakeProject
) -> None:
    p = make_project()
    _add(EvidenceStore(db, LocalFilesystemBackend(tmp_path / "a")), p.id)
    report = verify_evidence(db, LocalFilesystemBackend(tmp_path / "b"), [p.id])
    assert {i.kind for i in report.issues} == {"MISSING_FILE"}
