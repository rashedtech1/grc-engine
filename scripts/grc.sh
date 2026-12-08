#!/usr/bin/env bash
# Run the grc-engine CLI locally (no Docker), with settings taken from .env.
#
#   scripts/grc.sh init                       # migrate + load packs (uses the owner role)
#   scripts/grc.sh framework list
#   scripts/grc.sh project create --name "ISO 27001 - 2026" --framework iso27001 --version 2022 --year 2026
#   scripts/grc.sh verify
#   scripts/grc.sh portal serve               # http://127.0.0.1:8000/healthz
#
# Connects to PostgreSQL on GRC_DB_HOST:GRC_DB_PORT (default localhost:5432), which
# also works against the Docker dev stack (it publishes Postgres on 127.0.0.1:5432).
# Local data goes to ./var/. Development mode is used unless GRC_LOCAL_ENVIRONMENT is set.
set -euo pipefail
source "$(dirname "$0")/_common.sh"
load_dotenv
[[ -x .venv/bin/grc-engine ]] || die ".venv missing. Run scripts/setup-dev.sh first."

db_host="${GRC_DB_HOST:-localhost}"; db_port="${GRC_DB_PORT:-5432}"; db_name="${GRC_DB_NAME:-grc}"
export GRC_DB_APP_URL="postgresql+psycopg://grc_app:${GRC_DB_APP_PASSWORD}@${db_host}:${db_port}/${db_name}"
export GRC_DB_OWNER_URL="postgresql+psycopg://grc_owner:${GRC_DB_OWNER_PASSWORD}@${db_host}:${db_port}/${db_name}"
export GRC_DATABASE__URL="secret://env/GRC_DB_APP_URL"
# Only "init" (migrations) gets the owner role, exactly like the Docker migrate service.
if [[ "${1:-}" == "init" ]]; then
  export GRC_DATABASE__MIGRATION_URL="secret://env/GRC_DB_OWNER_URL"
fi
export GRC_REDIS_URL="${GRC_LOCAL_REDIS_URL:-redis://localhost:6379/0}"

export GRC_APP__ENVIRONMENT="${GRC_LOCAL_ENVIRONMENT:-development}"
export GRC_APP__BASE_URL="${GRC_LOCAL_BASE_URL:-http://127.0.0.1:8000}"
export GRC_EVIDENCE__ROOT="$ROOT/var/evidence"
export GRC_UPLOADS__ROOT="$ROOT/var/uploads"
export GRC_LOGGING__JSON_OUTPUT="${GRC_LOGGING__JSON_OUTPUT:-false}"
if [[ -z "${GRC_SMTP_PASSWORD:-}" ]]; then
  # No SMTP credentials: send to a local catcher such as Mailpit on port 1025.
  export GRC_MAIL__HOST=localhost GRC_MAIL__PORT=1025 GRC_MAIL__SECURITY=none
  export GRC_MAIL__USERNAME=null GRC_MAIL__PASSWORD=null
fi
mkdir -p var

exec .venv/bin/grc-engine "$@"
