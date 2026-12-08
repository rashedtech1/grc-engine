#!/usr/bin/env bash
# Run every quality gate, the same ones CI runs.
#
#   scripts/check.sh          # lint + types + security + tests
#   scripts/check.sh --fast   # skip pip-audit (no network) and coverage
#
# Database tests need PostgreSQL: either initdb/pg_ctl installed locally (a throw-away
# server is started automatically) or GRC_TEST_DATABASE_URL pointing at a server you
# can create databases on. Without either, they are skipped.
set -euo pipefail
source "$(dirname "$0")/_common.sh"
[[ -x .venv/bin/python ]] || die ".venv missing. Run scripts/setup-dev.sh first."
bin=.venv/bin

info "ruff";   "$bin/ruff" check . && "$bin/ruff" format --check .
info "mypy";   "$bin/mypy" grc_engine tests
info "bandit"; "$bin/bandit" -q -c pyproject.toml -r grc_engine
if [[ "${1:-}" == "--fast" ]]; then
  info "pytest"; "$bin/pytest" -q
else
  info "pip-audit"; "$bin/pip-audit" --skip-editable --progress-spinner off
  info "pytest";    "$bin/pytest" -q --cov=grc_engine --cov-report=term-missing:skip-covered
fi
ok "all checks passed"
