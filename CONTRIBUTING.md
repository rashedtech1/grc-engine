# Contributing to grc-engine

## Ground rules

* Python 3.12+, type hints everywhere, and docstrings on public functions.
* `scripts/check.sh` must pass. It runs `ruff check`, `ruff format --check`,
  `mypy grc_engine tests` (strict), `bandit`, `pip-audit` and the tests with coverage,
  the same checks as CI.
* Never put secrets in code, config, fixtures or tests. Use `secret://` references.
* Never copy text from copyrighted standards. Write IDs plus your own short wording.
* Input crossing a trust boundary is validated by an explicit Pydantic schema that sets
  `extra="forbid"`. Never bind request data directly to ORM models.

## Adding a framework (one folder of YAML)

1. Create `grc_engine/frameworks/<key>_<version>/` containing:
   * `framework.yaml`: `schema_version: 1`, `key`, `name`, `version`, `pack_version`
     (semver), `authority`, `license_note`, `domains`.
   * `controls.yaml`: `controls:` list of `ref`, `title`, `domain`, `summary`,
     `evaluation` (`automated` / `manual` / `hybrid`), `tags`.
   * `checks.yaml`: `mappings:` from control to `check_id` and optional `params`, plus
     `aggregation` (`all` / `any`).
   * `questionnaires/*.yaml`: one question group per file, holding questions
     (`text`, `long_text`, `yes_no`, `single_choice`, `multi_choice`, `date`) and evidence
     requests (`allowed_types` from the allow-list). Every item has `control_refs`.
2. Validate it with `grc-engine framework validate grc_engine/frameworks/<folder>`. The
   validator reports every error at once: unknown keys, duplicate refs, unknown controls,
   domains or checks, and size, depth or alias violations.
3. Run `grc-engine init` to load it. **Once a pack version is loaded it is immutable.**
   Any later change must bump `pack_version`, or loading fails with a conflict.
   Existing projects keep their own copy and record the pack version they used.

The schema lives in `grc_engine/schemas/framework_pack.py`.
`FrameworkPack.model_json_schema()` exports it as JSON Schema.

## Adding a check (one function + one YAML line)

*Arrives in Phase 2.* A check is a pure function over normalized resources that returns
`CheckResult(status, reason, data)`, registered with `@check("area.name")`. Reference it
from any framework's `checks.yaml`.

## Adding a provider (one file + fixtures)

*Arrives in Phase 2.* Subclass `Provider` in `grc_engine/providers/<name>.py`. It returns
only the models in `grc_engine/providers/models.py`, along with recorded API fixtures in
`grc_engine/testing/fixtures/<name>/` for `--mock` mode and tests. Existing checks then
work without changes.

## Database changes

Change the models in `grc_engine/db/models/`. Then run
`alembic revision --autogenerate -m "..."`, review the migration by hand, and make sure
`tests/integration/test_migrations.py` passes. That test fails if the models and
migrations drift apart. Project-scoped tables must carry `project_id` and reference their
parents through `scoped_fk(...)`.
