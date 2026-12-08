from __future__ import annotations

import uuid
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc_engine.db.base import utcnow
from grc_engine.db.enums import AccessKeyStatus, Applicability, GroupMode, PackSource
from grc_engine.db.models import (
    AccessKey,
    Assignee,
    Assignment,
    EvidenceRequestControlLink,
    FrameworkControl,
    FrameworkVersion,
    ProjectControl,
    ProjectControlCheck,
    Question,
    QuestionControlLink,
    QuestionGroup,
    ResponseSet,
)
from grc_engine.frameworks.loader import load_pack
from grc_engine.frameworks.sync import PackConflictError, sync_pack
from grc_engine.projects.generator import NewProject, generate_project
from grc_engine.schemas.framework_pack import FrameworkPack
from tests.integration.conftest import MakeProject

pytestmark = pytest.mark.db


def _count(db: Session, model: Any, project_id: uuid.UUID) -> int:
    stmt = select(func.count()).select_from(model).where(model.project_id == project_id)
    return int(db.scalar(stmt) or 0)


# ----------------------------------------------------------------------- pack sync


def test_sync_is_idempotent(db: Session, iso_pack_dir: Path) -> None:
    lp = load_pack(iso_pack_dir)
    first = sync_pack(db, lp)
    again = sync_pack(db, lp)
    assert first.action == "created" and again.action == "unchanged"
    assert first.framework_version_id == again.framework_version_id
    n = db.scalar(
        select(func.count())
        .select_from(FrameworkControl)
        .where(FrameworkControl.framework_version_id == first.framework_version_id)
    )
    assert n == 15


def test_changed_pack_without_version_bump_conflicts(db: Session, iso_pack_dir: Path) -> None:
    lp = load_pack(iso_pack_dir)
    sync_pack(db, lp)
    data = lp.pack.model_dump()
    data["controls"][0]["title"] = "Changed title"
    changed = type(lp)(pack=FrameworkPack.model_validate(data), sha256="f" * 64, path=lp.path)
    with pytest.raises(PackConflictError, match="bump pack_version"):
        sync_pack(db, changed, source=PackSource.IMPORTED)


# ----------------------------------------------------------------------- generation


def test_generation_copies_whole_pack(db: Session, iso_version: FrameworkVersion) -> None:
    project, summary = generate_project(
        db,
        NewProject(
            name="ISO 27001 – 2026",
            framework_version_id=iso_version.id,
            period_label="2026",
            year=2026,
            start_date=date(2026, 1, 1),
            target_audit_date=date(2026, 11, 1),
        ),
    )
    assert (summary.controls, summary.groups, summary.questions, summary.evidence_requests) == (
        15,
        6,
        26,
        14,
    )
    assert summary.check_mappings == 24
    assert project.pack_version_used == iso_version.pack_version
    assert project.pack_sha256_used == iso_version.pack_sha256
    assert project.status.value == "DRAFT"
    assert _count(db, ProjectControl, project.id) == 15
    assert _count(db, ProjectControlCheck, project.id) == 24
    assert _count(db, QuestionGroup, project.id) == 6
    assert _count(db, Question, project.id) == 26
    assert _count(db, QuestionControlLink, project.id) >= 26
    assert _count(db, EvidenceRequestControlLink, project.id) >= 14
    crypto = db.scalar(
        select(QuestionGroup).where(
            QuestionGroup.project_id == project.id, QuestionGroup.source_group_ref == "QG-CRYPTO"
        )
    )
    assert crypto is not None and crypto.requires_email_otp and crypto.mode is GroupMode.SHARED


def test_projects_get_independent_copies(db: Session, make_project: MakeProject) -> None:
    p1, p2 = make_project(), make_project()
    db.execute(
        update(ProjectControl).where(ProjectControl.project_id == p1.id).values(title="Customised")
    )
    titles = set(db.scalars(select(ProjectControl.title).where(ProjectControl.project_id == p2.id)))
    assert "Customised" not in titles


def test_new_project_validation(iso_version: FrameworkVersion) -> None:
    with pytest.raises(ValidationError):
        NewProject(name="x", framework_version_id=iso_version.id, period_label="2026", year=2026)
    with pytest.raises(ValidationError):
        NewProject(
            name="Valid", framework_version_id=iso_version.id, period_label="<script>", year=2026
        )
    with pytest.raises(ValidationError, match="target_audit_date"):
        NewProject(
            name="Valid",
            framework_version_id=iso_version.id,
            period_label="2026",
            year=2026,
            start_date=date(2026, 5, 1),
            target_audit_date=date(2026, 4, 1),
        )
    with pytest.raises(ValidationError):
        NewProject(
            name="Valid",
            framework_version_id=iso_version.id,
            period_label="2026",
            year=2026,
            status="ACTIVE",
        )  # type: ignore[call-arg]


def test_unknown_framework_version(db: Session) -> None:
    with pytest.raises(LookupError):
        generate_project(
            db,
            NewProject(name="Nope", framework_version_id=uuid.uuid4(), period_label="1", year=2026),
        )


def test_duplicate_project_name_rejected(db: Session, make_project: MakeProject) -> None:
    make_project("Same name")
    with pytest.raises(IntegrityError), db.begin_nested():
        make_project("Same name")


# ----------------------------------------------------------------------- constraints


def test_not_applicable_requires_justification(db: Session, make_project: MakeProject) -> None:
    p = make_project()
    ctrl = db.scalar(select(ProjectControl).where(ProjectControl.project_id == p.id).limit(1))
    assert ctrl is not None
    with pytest.raises(IntegrityError, match="na_requires_justification"), db.begin_nested():
        ctrl.applicability = Applicability.NOT_APPLICABLE
        ctrl.na_justification = "too short"
        db.flush()
    db.refresh(ctrl)
    ctrl.applicability = Applicability.NOT_APPLICABLE
    ctrl.na_justification = "No on-premise networks exist; all workloads are SaaS."
    db.flush()


def test_cross_project_reference_blocked_by_composite_fk(
    db: Session, make_project: MakeProject
) -> None:
    p1, p2 = make_project(), make_project()
    group_p2 = db.scalar(select(QuestionGroup).where(QuestionGroup.project_id == p2.id).limit(1))
    assert group_p2 is not None
    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(
            Question(
                project_id=p1.id, group_id=group_p2.id, qtype="yes_no", text="Sneaky?", sort_order=0
            )
        )
        db.flush()


def test_one_active_access_key_per_assignee(db: Session) -> None:
    person = Assignee(email=f"{uuid.uuid4().hex[:8]}@example.com")
    db.add(person)
    db.flush()
    exp = utcnow() + timedelta(days=90)
    db.add(AccessKey(assignee_id=person.id, key_hash="h1", expires_at=exp))
    db.flush()
    with pytest.raises(IntegrityError, match="uq_access_keys_one_active"), db.begin_nested():
        db.add(AccessKey(assignee_id=person.id, key_hash="h2", expires_at=exp))
        db.flush()
    db.execute(
        update(AccessKey)
        .where(AccessKey.assignee_id == person.id)
        .values(status=AccessKeyStatus.REVOKED, revoked_at=utcnow(), revoke_reason="REPLACED")
    )
    db.add(AccessKey(assignee_id=person.id, key_hash="h3", expires_at=exp))
    db.flush()


def test_assignee_email_case_insensitive_unique(db: Session) -> None:
    db.add(Assignee(email="Alice@Example.com"))
    db.flush()
    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(Assignee(email="alice@example.com"))
        db.flush()


def test_shared_group_has_single_response_set_and_assignment_rules(
    db: Session, make_project: MakeProject
) -> None:
    p = make_project()
    group = db.scalar(select(QuestionGroup).where(QuestionGroup.project_id == p.id).limit(1))
    assert group is not None
    rs = ResponseSet(project_id=p.id, group_id=group.id, mode=GroupMode.SHARED)
    db.add(rs)
    db.flush()
    with pytest.raises(IntegrityError, match="one_shared"), db.begin_nested():
        db.add(ResponseSet(project_id=p.id, group_id=group.id, mode=GroupMode.SHARED))
        db.flush()

    person = Assignee(email=f"{uuid.uuid4().hex[:8]}@example.com")
    db.add(person)
    db.flush()
    assignment = Assignment(
        project_id=p.id,
        group_id=group.id,
        assignee_id=person.id,
        response_set_id=rs.id,
        public_ref=uuid.uuid4().hex,
        due_date=date(2026, 12, 31),
    )
    db.add(assignment)
    db.flush()
    with pytest.raises(IntegrityError, match="started_at_set_once_started"), db.begin_nested():
        assignment.status = "IN_PROGRESS"  # type: ignore[assignment]
        db.flush()
