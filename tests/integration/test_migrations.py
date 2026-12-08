from __future__ import annotations

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from grc_engine.db.base import Base
from grc_engine.db.migrate import alembic_config, downgrade_base, upgrade_head
from tests.conftest import create_database

pytestmark = pytest.mark.db


def test_models_match_migrations(migrated_url: str) -> None:
    engine = create_engine(migrated_url)
    with engine.connect() as conn:
        diff = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata
        )
    engine.dispose()
    assert diff == []


def test_upgrade_downgrade_roundtrip(pg_server: str) -> None:
    url = create_database(pg_server)
    upgrade_head(url)
    downgrade_base(url)
    engine = create_engine(url)
    with engine.connect() as conn:
        tables = set(inspect(conn).get_table_names())
        enums = conn.execute(text("select count(*) from pg_type where typtype = 'e'")).scalar()
    assert tables == {"alembic_version"}
    assert enums == 0
    upgrade_head(url)
    command.check(alembic_config(url))
    engine.dispose()


def test_runtime_role_cannot_mutate_append_only_tables(pg_server: str) -> None:
    url = create_database(pg_server)
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(
            text(
                "DO $$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='grc_app_t') "
                "THEN CREATE ROLE grc_app_t; END IF; END$$"
            )
        )
    upgrade_head(url, app_role="grc_app_t")
    with admin.connect() as conn:
        grants: dict[str, str] = dict(
            conn.execute(
                text(
                    "SELECT table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) "
                    "FROM information_schema.role_table_grants WHERE grantee='grc_app_t' GROUP BY 1"
                )
            ).all()
        )
    admin.dispose()
    for table in ("audit_log", "evidence_items", "evidence_control_links"):
        assert grants[table] == "INSERT,SELECT"
    assert grants["projects"] == "DELETE,INSERT,SELECT,UPDATE"
    assert grants["alembic_version"] == "SELECT"
