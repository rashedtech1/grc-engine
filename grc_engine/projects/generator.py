"""Generate a project from a framework pack.

The project receives its OWN copy of controls, check mappings, question groups,
questions, evidence requests and control links, so admins can customise it without
touching the pack. The pack version and fingerprint used are recorded on the project.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy.orm import Session

from grc_engine.db.enums import (
    CheckAggregation,
    ControlEvaluationMode,
    GroupMode,
    ProjectStatus,
    QuestionType,
)
from grc_engine.db.models import (
    EvidenceRequest,
    EvidenceRequestControlLink,
    FrameworkVersion,
    Project,
    ProjectControl,
    ProjectControlCheck,
    ProjectOwner,
    Question,
    QuestionControlLink,
    QuestionGroup,
)
from grc_engine.schemas.framework_pack import FrameworkPack


class NewProject(BaseModel):
    """Validated input for project creation (explicit schema; no mass assignment)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    name: Annotated[str, StringConstraints(min_length=3, max_length=200)]
    framework_version_id: uuid.UUID
    period_label: Annotated[
        str, StringConstraints(min_length=1, max_length=40, pattern=r"^[\w .\-/–]+$")  # noqa: RUF001
    ]
    year: int = Field(ge=2000, le=2100)
    description: Annotated[str, StringConstraints(max_length=4000)] = ""
    start_date: date | None = None
    target_audit_date: date | None = None
    owner_ids: list[uuid.UUID] = []

    @model_validator(mode="after")
    def _dates(self) -> Self:
        if self.start_date and self.target_audit_date and self.target_audit_date < self.start_date:
            raise ValueError("target_audit_date must not be before start_date")
        return self


@dataclass(frozen=True, slots=True)
class GenerationSummary:
    project_id: uuid.UUID
    controls: int
    check_mappings: int
    groups: int
    questions: int
    evidence_requests: int


def generate_project(
    session: Session, data: NewProject, *, created_by: uuid.UUID | None = None
) -> tuple[Project, GenerationSummary]:
    """Create a DRAFT project with a full copy of the pack's structure."""
    fv = session.get(FrameworkVersion, data.framework_version_id)
    if fv is None:
        raise LookupError("framework version not found")
    pack = FrameworkPack.model_validate(fv.definition)

    project = Project(
        name=data.name,
        framework_version_id=fv.id,
        pack_version_used=fv.pack_version,
        pack_sha256_used=fv.pack_sha256,
        period_label=data.period_label,
        year=data.year,
        description=data.description,
        status=ProjectStatus.DRAFT,
        start_date=data.start_date,
        target_audit_date=data.target_audit_date,
        created_by=created_by,
    )
    session.add(project)
    session.flush()
    pid = project.id

    for owner in dict.fromkeys(data.owner_ids):
        session.add(ProjectOwner(project_id=pid, admin_user_id=owner))

    control_ids: dict[str, uuid.UUID] = {}
    for i, c in enumerate(pack.controls):
        pc = ProjectControl(
            id=uuid.uuid4(),
            project_id=pid,
            source_control_ref=c.ref,
            control_ref=c.ref,
            title=c.title,
            domain=c.domain,
            summary=c.summary,
            evaluation=ControlEvaluationMode(c.evaluation),
            sort_order=i,
        )
        control_ids[c.ref] = pc.id
        session.add(pc)
    session.flush()

    n_checks = 0
    for m in pack.mappings:
        for ref in m.checks:
            session.add(
                ProjectControlCheck(
                    project_id=pid,
                    project_control_id=control_ids[m.control],
                    check_id=ref.check_id,
                    params=dict(ref.params),
                    aggregation=CheckAggregation(m.aggregation),
                )
            )
            n_checks += 1

    groups: list[QuestionGroup] = []
    items: list[Question | EvidenceRequest] = []
    links: list[QuestionControlLink | EvidenceRequestControlLink] = []
    n_q = n_e = 0
    for gi, g in enumerate(pack.groups):
        group = QuestionGroup(
            id=uuid.uuid4(),
            project_id=pid,
            source_group_ref=g.ref,
            title=g.title,
            domain=g.domain,
            description=g.description,
            mode=GroupMode(g.mode.upper()),
            default_due_days=g.default_due_days,
            requires_email_otp=g.sensitive,
            sort_order=gi,
        )
        groups.append(group)
        for qi, q in enumerate(g.questions):
            question = Question(
                id=uuid.uuid4(),
                project_id=pid,
                group_id=group.id,
                source_ref=q.ref,
                qtype=QuestionType(q.type),
                text=q.text,
                help=q.help,
                required=q.required,
                options=list(q.options),
                sort_order=qi,
            )
            items.append(question)
            n_q += 1
            links.extend(
                QuestionControlLink(
                    project_id=pid, question_id=question.id, project_control_id=control_ids[ref]
                )
                for ref in dict.fromkeys(q.control_refs)
            )
        for ei, e in enumerate(g.evidence_requests):
            request = EvidenceRequest(
                id=uuid.uuid4(),
                project_id=pid,
                group_id=group.id,
                source_ref=e.ref,
                title=e.title,
                description=e.description,
                allowed_types=list(e.allowed_types),
                max_files=e.max_files,
                max_file_mb=e.max_file_mb,
                required=e.required,
                sort_order=ei,
            )
            items.append(request)
            n_e += 1
            links.extend(
                EvidenceRequestControlLink(
                    project_id=pid,
                    evidence_request_id=request.id,
                    project_control_id=control_ids[ref],
                )
                for ref in dict.fromkeys(e.control_refs)
            )
    # No ORM relationships link these tables, so flush parents before children
    # to satisfy the composite foreign keys.
    session.add_all(groups)
    session.flush()
    session.add_all(items)
    session.flush()
    session.add_all(links)
    session.flush()
    return project, GenerationSummary(
        project_id=pid,
        controls=len(control_ids),
        check_mappings=n_checks,
        groups=len(pack.groups),
        questions=n_q,
        evidence_requests=n_e,
    )
