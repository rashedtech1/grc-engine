"""Framework pack schema (schema_version 1).

A framework pack is a folder::

    <pack>/framework.yaml          -> FrameworkMeta
    <pack>/controls.yaml           -> ControlsFile
    <pack>/checks.yaml             -> ChecksFile
    <pack>/questionnaires/*.yaml   -> QuestionGroup (one group per file)

Copyright note: packs for copyrighted standards must contain only requirement
identifiers and short titles/questions written in the pack author's own words.
"""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

SCHEMA_VERSION = 1

Ref = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._()\-]{0,63}$")]
"""Identifier for controls, groups, questions, domains (e.g. ``A.8.5``, ``164.308(a)(1)``)."""

CheckId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")]
"""Check identifier ``<area>.<name>`` (e.g. ``iam.mfa_human_users``)."""

SemVer = Annotated[str, StringConstraints(pattern=r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=300, strip_whitespace=True)]
LongText = Annotated[str, StringConstraints(max_length=4000, strip_whitespace=True)]

FileType = Literal["pdf", "png", "jpg", "docx", "xlsx", "csv", "txt", "json", "zip"]
QuestionType = Literal["text", "long_text", "yes_no", "single_choice", "multi_choice", "date"]
ParamValue = int | float | str | bool | list[int] | list[str]


class StrictModel(BaseModel):
    """Base for pack models: unknown keys are errors, instances are immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class Domain(StrictModel):
    id: Ref
    title: ShortText


class FrameworkMeta(StrictModel):
    """``framework.yaml``."""

    schema_version: Literal[1]
    key: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,40}$")]
    name: ShortText
    version: Ref
    pack_version: SemVer
    authority: ShortText
    description: LongText = ""
    license_note: LongText
    domains: Annotated[list[Domain], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def _unique_domains(self) -> Self:
        _ensure_unique([d.id for d in self.domains], "domain id")
        return self


class Control(StrictModel):
    ref: Ref
    title: ShortText
    domain: Ref
    summary: LongText = ""
    evaluation: Literal["automated", "manual", "hybrid"]
    tags: Annotated[list[Ref], Field(max_length=20)] = []


class ControlsFile(StrictModel):
    """``controls.yaml``."""

    controls: Annotated[list[Control], Field(min_length=1, max_length=2000)]


class CheckRef(StrictModel):
    check_id: CheckId
    params: dict[
        Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,40}$")], ParamValue
    ] = {}


class CheckMapping(StrictModel):
    control: Ref
    aggregation: Literal["all", "any"] = "all"
    checks: Annotated[list[CheckRef], Field(min_length=1, max_length=50)]


class ChecksFile(StrictModel):
    """``checks.yaml``."""

    mappings: Annotated[list[CheckMapping], Field(max_length=2000)] = []


class Question(StrictModel):
    ref: Ref
    type: QuestionType
    text: ShortText
    help: LongText = ""
    required: bool = True
    options: Annotated[list[ShortText], Field(max_length=50)] = []
    control_refs: Annotated[list[Ref], Field(min_length=1, max_length=50)]

    @model_validator(mode="after")
    def _options_match_type(self) -> Self:
        is_choice = self.type in ("single_choice", "multi_choice")
        if is_choice and len(self.options) < 2:
            raise ValueError(f"question {self.ref}: choice questions need at least 2 options")
        if not is_choice and self.options:
            raise ValueError(f"question {self.ref}: options are only allowed on choice questions")
        _ensure_unique(self.options, f"option in {self.ref}")
        return self


class EvidenceRequest(StrictModel):
    ref: Ref
    title: ShortText
    description: LongText = ""
    allowed_types: Annotated[list[FileType], Field(min_length=1)]
    max_files: int = Field(5, ge=1, le=50)
    max_file_mb: int = Field(25, ge=1, le=100)
    required: bool = True
    control_refs: Annotated[list[Ref], Field(min_length=1, max_length=50)]


class QuestionGroup(StrictModel):
    """``questionnaires/<group>.yaml`` — one question group per file."""

    ref: Ref
    title: ShortText
    domain: Ref
    description: LongText = ""
    mode: Literal["shared", "individual"] = "shared"
    default_due_days: int = Field(21, ge=1, le=365)
    sensitive: bool = False
    questions: Annotated[list[Question], Field(max_length=200)] = []
    evidence_requests: Annotated[list[EvidenceRequest], Field(max_length=100)] = []

    @model_validator(mode="after")
    def _not_empty_and_unique(self) -> Self:
        if not self.questions and not self.evidence_requests:
            raise ValueError(f"group {self.ref}: needs at least one question or evidence request")
        _ensure_unique(
            [q.ref for q in self.questions] + [e.ref for e in self.evidence_requests],
            f"question/evidence ref in group {self.ref}",
        )
        return self


class FrameworkPack(StrictModel):
    """A fully loaded, cross-validated pack (the unit stored in ``framework_versions``)."""

    meta: FrameworkMeta
    controls: list[Control]
    mappings: list[CheckMapping]
    groups: list[QuestionGroup]

    @model_validator(mode="after")
    def _cross_references(self) -> Self:
        domains = {d.id for d in self.meta.domains}
        control_refs = [c.ref for c in self.controls]
        _ensure_unique(control_refs, "control ref")
        known = set(control_refs)

        for c in self.controls:
            if c.domain not in domains:
                raise ValueError(f"control {c.ref}: unknown domain {c.domain!r}")

        _ensure_unique([m.control for m in self.mappings], "check mapping control")
        for m in self.mappings:
            if m.control not in known:
                raise ValueError(f"checks.yaml: unknown control {m.control!r}")
            _ensure_unique([c.check_id for c in m.checks], f"check_id for control {m.control}")

        _ensure_unique([g.ref for g in self.groups], "question group ref")
        all_item_refs: list[str] = []
        for g in self.groups:
            if g.domain not in domains:
                raise ValueError(f"group {g.ref}: unknown domain {g.domain!r}")
            items: list[Question | EvidenceRequest] = [*g.questions, *g.evidence_requests]
            for item in items:
                all_item_refs.append(item.ref)
                for ref in item.control_refs:
                    if ref not in known:
                        raise ValueError(f"{g.ref}/{item.ref}: unknown control {ref!r}")
        _ensure_unique(all_item_refs, "question/evidence ref across groups")
        return self

    def check_ids(self) -> set[str]:
        """All check IDs referenced by this pack."""
        return {c.check_id for m in self.mappings for c in m.checks}


def _ensure_unique(values: list[str], what: str) -> None:
    seen: set[str] = set()
    for v in values:
        if v in seen:
            raise ValueError(f"duplicate {what}: {v!r}")
        seen.add(v)
