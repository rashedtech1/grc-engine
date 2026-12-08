from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from typer.testing import CliRunner

from grc_engine.cli import app
from grc_engine.config import get_settings
from tests.conftest import create_database

pytestmark = pytest.mark.db


@pytest.fixture
def cli_env(pg_server: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = create_database(pg_server)
    monkeypatch.setenv("GRC_DATABASE__URL", url)
    monkeypatch.setenv("GRC_EVIDENCE__ROOT", str(tmp_path / "evidence"))
    monkeypatch.setenv("GRC_LOGGING__LEVEL", "ERROR")
    get_settings.cache_clear()
    from grc_engine.db.session import get_engine

    get_engine.cache_clear()
    return url


def test_init_create_project_verify(cli_env: str, tmp_path: Path) -> None:
    runner = CliRunner()
    r = runner.invoke(app, ["init", "--write-config", str(tmp_path / "cfg.yaml")])
    assert r.exit_code == 0, r.output
    assert "iso27001 2022 v1.0.0: created" in r.output
    assert (tmp_path / "evidence").is_dir()

    r = runner.invoke(app, ["init"])
    assert "unchanged" in r.output

    r = runner.invoke(
        app,
        [
            "project",
            "create",
            "--name",
            "ISO 27001 – 2026",
            "--framework",
            "iso27001",
            "--version",
            "2022",
            "--year",
            "2026",
        ],
    )
    assert r.exit_code == 0, r.output
    assert "15 controls" in r.output

    r = runner.invoke(app, ["project", "list"])
    assert "ISO 27001" in r.output

    r = runner.invoke(app, ["verify"])
    assert r.exit_code == 0, r.output
    assert "intact" in r.output

    engine = create_engine(cli_env)
    with engine.connect() as conn:
        actions = list(conn.execute(text("SELECT action FROM audit_log ORDER BY seq")).scalars())
    engine.dispose()
    assert actions[:3] == ["system.init", "system.init", "project.create"]

    export_dir = tmp_path / "export"
    r = runner.invoke(app, ["framework", "export", "iso27001", "2022", str(export_dir)])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["framework", "validate", str(export_dir)])
    assert r.exit_code == 0 and "is valid" in r.output


def test_project_create_unknown_framework(cli_env: str) -> None:
    runner = CliRunner()
    runner.invoke(app, ["init"])
    r = runner.invoke(
        app,
        [
            "project",
            "create",
            "--name",
            "X project",
            "--framework",
            "nope",
            "--version",
            "1",
            "--year",
            "2026",
        ],
    )
    assert r.exit_code == 1


def test_framework_validate_reports_errors(tmp_path: Path) -> None:
    (tmp_path / "framework.yaml").write_text("schema_version: 9\n")
    r = CliRunner().invoke(app, ["framework", "validate", str(tmp_path)])
    assert r.exit_code == 1


def test_framework_list_and_version() -> None:
    runner = CliRunner()
    assert "0.1.0" in runner.invoke(app, ["--version"]).output
    out = runner.invoke(app, ["framework", "list"]).output
    assert "iso27001" in out and "valid" in out


def test_framework_import_custom_pack(cli_env: str, tmp_path: Path, iso_pack_dir: Path) -> None:
    import shutil

    import yaml

    pack = tmp_path / "custom"
    shutil.copytree(iso_pack_dir, pack)
    meta = yaml.safe_load((pack / "framework.yaml").read_text())
    meta.update(key="acme_baseline", name="ACME Cloud Baseline", version="1")
    (pack / "framework.yaml").write_text(yaml.safe_dump(meta))
    runner = CliRunner()
    runner.invoke(app, ["init"])
    r = runner.invoke(app, ["framework", "import", str(pack)])
    assert r.exit_code == 0, r.output
    assert "acme_baseline 1 v1.0.0: created" in r.output
    r = runner.invoke(app, ["framework", "import", str(pack)])
    assert "unchanged" in r.output

    meta["description"] = "changed without version bump"
    (pack / "framework.yaml").write_text(yaml.safe_dump(meta))
    r = runner.invoke(app, ["framework", "import", str(pack)])
    assert r.exit_code == 1


def test_verify_rejects_bad_project_id(cli_env: str) -> None:
    r = CliRunner().invoke(app, ["verify", "--project", "not-a-uuid"])
    assert r.exit_code == 1


def test_readyz_with_database(cli_env: str) -> None:
    from fastapi.testclient import TestClient

    from grc_engine.portal.app import create_app

    r = TestClient(create_app()).get("/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ready"}
