"""grc-engine command line interface.

Phase 1 commands: ``init``, ``framework list|validate|import|export``,
``project list|create``, ``verify``. Later phases add portal, collect, evaluate,
report, drift and run.
"""

from __future__ import annotations

import shutil
import sys
import uuid
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import func, select

from grc_engine import __version__
from grc_engine.audit import AuditLogger
from grc_engine.config import get_settings
from grc_engine.db.enums import ActorType, AuditOutcome, PackSource
from grc_engine.db.models import Framework, FrameworkVersion, Project, ProjectControl
from grc_engine.db.session import session_scope
from grc_engine.evidence.backends import LocalFilesystemBackend
from grc_engine.evidence.verify import verify_audit_log, verify_evidence
from grc_engine.frameworks.loader import (
    BUILTIN_PACKS_DIR,
    PackError,
    discover_pack_dirs,
    dump_pack,
    load_pack,
)
from grc_engine.frameworks.sync import PackConflictError, sync_pack
from grc_engine.logging import configure_logging
from grc_engine.projects.generator import NewProject, generate_project
from grc_engine.schemas.framework_pack import FrameworkPack

app = typer.Typer(
    name="grc-engine",
    help="Continuous multi-cloud, multi-framework compliance automation.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,  # never dump locals (could contain secrets)
)
framework_app = typer.Typer(help="Browse, validate, import and export framework packs.")
portal_app = typer.Typer(help="Run and administer the web portal.")
project_app = typer.Typer(help="Manage compliance projects.")
app.add_typer(framework_app, name="framework")
app.add_typer(project_app, name="project")
app.add_typer(portal_app, name="portal")

console = Console()
err = Console(stderr=True)

SAMPLE_CONFIG = Path(__file__).resolve().parent.parent / "config" / "grc-engine.example.yaml"


def _audit(action: str, outcome: AuditOutcome = AuditOutcome.SUCCESS, **kw: object) -> None:
    with session_scope() as s:
        AuditLogger(s).record(
            action=action,
            outcome=outcome,
            actor_type=ActorType.CLI,
            actor_label="cli",
            **kw,  # type: ignore[arg-type]
        )


def _fail(msg: str, code: int = 1) -> typer.Exit:
    err.print(f"[red]error:[/red] {msg}")
    return typer.Exit(code)


@app.callback(invoke_without_command=True)
def _main(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", help="Show version and exit.")] = False,
) -> None:
    if version:
        console.print(f"grc-engine {__version__}")
        raise typer.Exit
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())
        raise typer.Exit
    configure_logging(get_settings().logging)


# --------------------------------------------------------------------------- init


@app.command()
def init(
    write_config: Annotated[
        Path | None,
        typer.Option(help="Write a sample config file here if it does not exist."),
    ] = None,
    skip_migrations: Annotated[bool, typer.Option(help="Do not run DB migrations.")] = False,
) -> None:
    """Create/upgrade the database, load built-in framework packs, prepare storage."""
    from grc_engine.db.migrate import upgrade_head

    settings = get_settings()
    if write_config:
        if write_config.exists():
            console.print(f"config exists, leaving untouched: {write_config}")
        elif SAMPLE_CONFIG.is_file():
            write_config.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SAMPLE_CONFIG, write_config)
            write_config.chmod(0o640)
            console.print(f"wrote sample config: {write_config}")

    if not skip_migrations:
        url = settings.database.migration_url or settings.database.url
        if url is None:
            raise _fail("database.url / database.migration_url not configured")
        upgrade_head(url.get_secret_value(), app_role=settings.database.app_role)
        console.print("[green]✓[/green] database schema at head")

    settings.evidence.root.mkdir(mode=0o750, parents=True, exist_ok=True)
    console.print(f"[green]✓[/green] evidence root {settings.evidence.root}")

    loaded = 0
    with session_scope() as s:
        for pack_dir in discover_pack_dirs(BUILTIN_PACKS_DIR):
            try:
                result = sync_pack(s, load_pack(pack_dir), source=PackSource.BUILTIN)
            except (PackError, PackConflictError) as exc:
                raise _fail(str(exc)) from exc
            loaded += result.action == "created"
            console.print(
                f"[green]✓[/green] pack {result.key} {result.version} "
                f"v{result.pack_version}: {result.action}"
            )
        AuditLogger(s).record(
            action="system.init",
            outcome=AuditOutcome.SUCCESS,
            actor_type=ActorType.CLI,
            actor_label="cli",
            details={"packs_created": loaded, "version": __version__},
        )


# --------------------------------------------------------------------------- framework


@framework_app.command("list")
def framework_list(
    path: Annotated[Path, typer.Option(help="Folder to scan for packs.")] = BUILTIN_PACKS_DIR,
) -> None:
    """List framework packs on disk and whether they validate."""
    table = Table("key", "version", "pack", "controls", "groups", "checks", "status")
    for pack_dir in discover_pack_dirs(path):
        try:
            lp = load_pack(pack_dir)
        except PackError as exc:
            table.add_row(
                pack_dir.name, "-", "-", "-", "-", "-", f"[red]{len(exc.errors)} error(s)"
            )
            continue
        p = lp.pack
        table.add_row(
            p.meta.key,
            p.meta.version,
            p.meta.pack_version,
            str(len(p.controls)),
            str(len(p.groups)),
            str(len(p.check_ids())),
            "[green]valid",
        )
    console.print(table)


@framework_app.command("validate")
def framework_validate(path: Annotated[Path, typer.Argument(help="Pack folder.")]) -> None:
    """Validate a pack folder (schema, cross-references, safety limits)."""
    try:
        lp = load_pack(path)
    except PackError as exc:
        for e in exc.errors:
            err.print(f"[red]✗[/red] {e}")
        raise typer.Exit(1) from exc
    console.print(
        f"[green]✓[/green] {lp.key} {lp.version} v{lp.pack_version} is valid (sha256 {lp.sha256})"
    )


@framework_app.command("import")
def framework_import(path: Annotated[Path, typer.Argument(help="Pack folder.")]) -> None:
    """Validate and load a custom/third-party pack into the catalogue."""
    try:
        lp = load_pack(path)
        with session_scope() as s:
            result = sync_pack(s, lp, source=PackSource.IMPORTED)
            AuditLogger(s).record(
                action="framework.import",
                outcome=AuditOutcome.SUCCESS,
                actor_type=ActorType.CLI,
                actor_label="cli",
                target_type="framework_version",
                target_id=str(result.framework_version_id),
                details={
                    "key": lp.key,
                    "version": lp.version,
                    "pack_version": lp.pack_version,
                    "sha256": lp.sha256,
                    "result": result.action,
                },
            )
    except (PackError, PackConflictError) as exc:
        raise _fail(str(exc)) from exc
    console.print(
        f"[green]✓[/green] {result.key} {result.version} v{result.pack_version}: {result.action}"
    )


@framework_app.command("export")
def framework_export(
    key: str,
    version: str,
    dest: Annotated[Path, typer.Argument(help="Destination folder (must not exist).")],
    pack_version: Annotated[str | None, typer.Option(help="Defaults to the latest.")] = None,
) -> None:
    """Export a pack stored in the database back to YAML files."""
    with session_scope() as s:
        q = (
            select(FrameworkVersion)
            .join(Framework)
            .where(Framework.key == key, FrameworkVersion.version == version)
            .order_by(FrameworkVersion.loaded_at.desc())
        )
        if pack_version:
            q = q.where(FrameworkVersion.pack_version == pack_version)
        fv = s.scalars(q).first()
        if fv is None:
            raise _fail(f"framework {key} {version} not found")
        pack = FrameworkPack.model_validate(fv.definition)
    if dest.exists():
        raise _fail(f"{dest} already exists")
    dump_pack(pack, dest)
    console.print(f"[green]✓[/green] exported to {dest}")


# --------------------------------------------------------------------------- project


@project_app.command("list")
def project_list() -> None:
    """List projects."""
    table = Table("id", "name", "framework", "period", "status", "controls")
    with session_scope() as s:
        rows = s.execute(
            select(
                Project.id,
                Project.name,
                Framework.key,
                FrameworkVersion.version,
                Project.period_label,
                Project.status,
                select(func.count(ProjectControl.id))
                .where(ProjectControl.project_id == Project.id)
                .scalar_subquery(),
            )
            .join(FrameworkVersion, Project.framework_version_id == FrameworkVersion.id)
            .join(Framework)
            .order_by(Project.created_at)
        ).all()
    for pid, name, key, ver, period, status, n in rows:
        table.add_row(str(pid), name, f"{key} {ver}", period, status.value, str(n))
    console.print(table)


@project_app.command("create")
def project_create(
    name: Annotated[str, typer.Option(help='e.g. "ISO 27001 – 2026"')],  # noqa: RUF001
    framework: Annotated[str, typer.Option(help="Framework key, e.g. iso27001")],
    framework_version: Annotated[str, typer.Option("--version", help="e.g. 2022")],
    year: Annotated[int, typer.Option()],
    period: Annotated[str | None, typer.Option(help="Defaults to the year.")] = None,
    description: Annotated[str, typer.Option()] = "",
) -> None:
    """Create a DRAFT project, auto-generated from the latest matching pack."""
    with session_scope() as s:
        fv = s.scalars(
            select(FrameworkVersion)
            .join(Framework)
            .where(Framework.key == framework, FrameworkVersion.version == framework_version)
            .order_by(FrameworkVersion.loaded_at.desc())
        ).first()
        if fv is None:
            raise _fail(f"framework {framework} {framework_version} is not loaded (run init)")
        try:
            data = NewProject(
                name=name,
                framework_version_id=fv.id,
                period_label=period or str(year),
                year=year,
                description=description,
            )
        except ValueError as exc:
            raise _fail(str(exc)) from exc
        project, summary = generate_project(s, data)
        AuditLogger(s).record(
            action="project.create",
            outcome=AuditOutcome.SUCCESS,
            actor_type=ActorType.CLI,
            actor_label="cli",
            project_id=project.id,
            target_type="project",
            target_id=str(project.id),
            details={
                "name": name,
                "framework": framework,
                "version": framework_version,
                "pack_version": fv.pack_version,
            },
        )
    console.print(
        f"[green]✓[/green] project {summary.project_id} created: {summary.controls} controls, "
        f"{summary.check_mappings} check mappings, {summary.groups} groups, "
        f"{summary.questions} questions, {summary.evidence_requests} evidence requests"
    )


# --------------------------------------------------------------------------- portal


@portal_app.command("serve")
def portal_serve(
    host: Annotated[str, typer.Option(help="Bind address; containers pass 0.0.0.0.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
    workers: Annotated[int, typer.Option(min=1, max=32)] = 2,
) -> None:
    """Run the portal with Uvicorn (TLS terminates at the reverse proxy)."""
    import uvicorn

    uvicorn.run(
        "grc_engine.portal.app:create_app",
        factory=True,
        host=host,
        port=port,
        workers=workers,
        proxy_headers=True,
        forwarded_allow_ips="*",
        server_header=False,
        date_header=False,
        access_log=False,
    )


# --------------------------------------------------------------------------- verify


@app.command()
def verify(
    project: Annotated[
        str | None, typer.Option(help="Project UUID; default: all projects.")
    ] = None,
) -> None:
    """Re-hash all evidence files and walk the evidence and audit hash chains."""
    settings = get_settings()
    backend = LocalFilesystemBackend(settings.evidence.root)
    project_ids = None
    if project:
        try:
            project_ids = [uuid.UUID(project)]
        except ValueError as exc:
            raise _fail("project must be a UUID") from exc
    with session_scope() as s:
        report = verify_evidence(s, backend, project_ids)
        verify_audit_log(s, report)

    for issue in report.issues:
        colour = "yellow" if issue.kind == "ORPHAN_FILE" else "red"
        err.print(f"[{colour}]{issue.kind}[/{colour}] {issue.detail}")
    console.print(
        f"checked {report.evidence_items} evidence items, {report.files} files, "
        f"{report.audit_entries} audit entries"
    )
    _audit(
        "evidence.verify",
        AuditOutcome.SUCCESS if report.ok else AuditOutcome.FAILURE,
        details={"items": report.evidence_items, "issues": len(report.issues)},
    )
    if not report.ok:
        err.print("[red]✗ TAMPERING OR CORRUPTION DETECTED[/red]")
        raise typer.Exit(2)
    console.print("[green]✓ evidence and audit log intact[/green]")


def main() -> None:  # pragma: no cover
    sys.exit(app())
