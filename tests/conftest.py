"""Shared fixtures.

Database tests use ``GRC_TEST_DATABASE_URL`` if set (CI service container);
otherwise a throw-away PostgreSQL cluster is started from local binaries
(``initdb``/``pg_ctl``). If neither is available, DB tests are skipped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

PG_BIN_CANDIDATES = [
    *(Path(f"/usr/lib/postgresql/{v}/bin") for v in range(20, 13, -1)),
    Path("/usr/local/bin"),
    Path("/opt/homebrew/bin"),
]


def _find_pg_bin() -> Path | None:
    for d in PG_BIN_CANDIDATES:
        if (d / "initdb").exists() and (d / "pg_ctl").exists():
            return d
    found = shutil.which("initdb")
    return Path(found).parent if found else None


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never pick up a developer's config/.env during tests."""
    for key in list(os.environ):
        if key.startswith("GRC_") and key != "GRC_TEST_DATABASE_URL":
            monkeypatch.delenv(key)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GRC_APP__ENVIRONMENT", "test")
    from grc_engine.config import get_settings

    get_settings.cache_clear()


@pytest.fixture(scope="session")
def pg_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """Base URL (without database name) of a PostgreSQL server for tests."""
    external = os.environ.get("GRC_TEST_DATABASE_URL")
    if external:
        yield external.rsplit("/", 1)[0]
        return
    pg_bin = _find_pg_bin()
    if pg_bin is None:
        pytest.skip("PostgreSQL not available (set GRC_TEST_DATABASE_URL)")
    base = tmp_path_factory.mktemp("pg")
    data, sock = base / "data", base / "sock"
    sock.mkdir()
    subprocess.run(
        [str(pg_bin / "initdb"), "-D", str(data), "-U", "postgres", "--auth=trust", "-E", "UTF8"],
        check=True,
        capture_output=True,
    )
    port = "54" + str(os.getpid() % 900 + 100)
    subprocess.run(
        [
            str(pg_bin / "pg_ctl"),
            "-D",
            str(data),
            "-w",
            "-l",
            str(base / "log"),
            "-o",
            f"-k {sock} -c listen_addresses='' -p {port} -c fsync=off",
            "start",
        ],
        check=True,
        capture_output=True,
    )
    try:
        yield f"postgresql+psycopg://postgres@/?host={sock}&port={port}"
    finally:
        subprocess.run(
            [str(pg_bin / "pg_ctl"), "-D", str(data), "-m", "immediate", "stop"],
            check=False,
            capture_output=True,
        )


def _db_url(server: str, name: str) -> str:
    if "/?" in server:
        return server.replace("/?", f"/{name}?", 1)
    return f"{server}/{name}"


def create_database(server: str) -> str:
    """Create a fresh database and return its URL."""
    name = f"grc_test_{uuid.uuid4().hex[:10]}"
    admin = create_engine(_db_url(server, "postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    return _db_url(server, name)


@pytest.fixture(scope="session")
def migrated_url(pg_server: str) -> str:
    """A database migrated to head once per session."""
    from grc_engine.db.migrate import upgrade_head

    url = create_database(pg_server)
    upgrade_head(url)
    return url


@pytest.fixture(scope="session")
def engine(migrated_url: str) -> Iterator[Engine]:
    eng = create_engine(migrated_url, hide_parameters=True)
    yield eng
    eng.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    """Session inside a transaction that is always rolled back (append-only safe)."""
    conn = engine.connect()
    trans = conn.begin()
    session = Session(bind=conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        yield session
    finally:
        session.close()
        trans.rollback()
        conn.close()


@pytest.fixture(scope="session")
def iso_pack_dir() -> Path:
    from grc_engine.frameworks.loader import BUILTIN_PACKS_DIR

    return BUILTIN_PACKS_DIR / "iso27001_2022"
