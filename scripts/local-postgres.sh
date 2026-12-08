#!/usr/bin/env bash
# (Without Docker) create the grc database and its two roles on a local PostgreSQL.
#
#   scripts/local-postgres.sh
#
# Needs: PostgreSQL 15+ running on this machine, sudo rights to act as the
# "postgres" OS user, and .env (scripts/bootstrap-env.sh) for the passwords.
# Creates grc_owner (migrations only) and grc_app (runtime, restricted).
# Safe to re-run: it stops if the roles already exist.
set -euo pipefail
source "$(dirname "$0")/_common.sh"
load_dotenv

command -v psql >/dev/null || die "psql not found. Install PostgreSQL (e.g. apt install postgresql)."
if sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='grc_owner'" | grep -q 1; then
  ok "roles already exist, nothing to do"
  exit 0
fi

# Same script the Docker postgres container runs on first start. Passwords travel
# in the environment (not on the command line), the script via stdin.
sudo --preserve-env=GRC_DB_OWNER_PASSWORD,GRC_DB_APP_PASSWORD \
  -u postgres env POSTGRES_USER=postgres bash -s < docker/postgres/init/10-roles.sh
ok "created database grc, roles grc_owner and grc_app"
info "next: scripts/grc.sh init"
