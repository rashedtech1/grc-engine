from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from grc_engine.db.models import FrameworkVersion, Project
from grc_engine.evidence.backends import LocalFilesystemBackend
from grc_engine.frameworks.loader import load_pack
from grc_engine.frameworks.sync import sync_pack
from grc_engine.projects.generator import NewProject, generate_project

pytestmark = pytest.mark.db

MakeProject = Callable[..., Project]


@pytest.fixture
def iso_version(db: Session, iso_pack_dir: Path) -> FrameworkVersion:
    result = sync_pack(db, load_pack(iso_pack_dir))
    fv = db.get(FrameworkVersion, result.framework_version_id)
    assert fv is not None
    return fv


@pytest.fixture
def make_project(db: Session, iso_version: FrameworkVersion) -> MakeProject:
    def _make(name: str | None = None) -> Project:
        project, _ = generate_project(
            db,
            NewProject(
                name=name or f"ISO 27001 – {uuid.uuid4().hex[:6]}",
                framework_version_id=iso_version.id,
                period_label="FY2026",
                year=2026,
            ),
        )
        return project

    return _make


@pytest.fixture
def backend(tmp_path: Path) -> LocalFilesystemBackend:
    return LocalFilesystemBackend(tmp_path / "evidence")
