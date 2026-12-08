#!/usr/bin/env bash
# Runs once, on first database initialisation, as the bootstrap superuser.
# Creates:
#   grc_owner  owns the database and schema; used ONLY by migrations (grc-engine init)
#   grc_app    runtime role; DML only, and INSERT/SELECT only on append-only tables
#              (privileges are granted by the Alembic migration)
set -euo pipefail
: "${GRC_DB_OWNER_PASSWORD:?GRC_DB_OWNER_PASSWORD must be set}"
: "${GRC_DB_APP_PASSWORD:?GRC_DB_APP_PASSWORD must be set}"
DB="${GRC_DB_NAME:-grc}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
     -v owner_pw="$GRC_DB_OWNER_PASSWORD" -v app_pw="$GRC_DB_APP_PASSWORD" -v db="$DB" <<'SQL'
CREATE ROLE grc_owner LOGIN PASSWORD :'owner_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE grc_app   LOGIN PASSWORD :'app_pw'   NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE :"db" OWNER grc_owner ENCODING 'UTF8';
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO grc_app;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$DB" <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO grc_owner;
GRANT USAGE ON SCHEMA public TO grc_app;
-- citext is a trusted extension, but create it here so the owner needs no extra rights.
CREATE EXTENSION IF NOT EXISTS citext;
ALTER DEFAULT PRIVILEGES FOR ROLE grc_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO grc_app;
ALTER DEFAULT PRIVILEGES FOR ROLE grc_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO grc_app;
SQL
