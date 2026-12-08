#!/usr/bin/env bash
# Generate .env (random passwords and keys) and config/grc-engine.yaml.
#
#   scripts/bootstrap-env.sh                       # GRC_DOMAIN=localhost
#   scripts/bootstrap-env.sh --domain grc.acme.com # public hostname for Caddy/TLS
#   scripts/bootstrap-env.sh --force               # overwrite an existing .env (DANGER:
#                                                  # new DB passwords won't match an
#                                                  # existing database volume)
#
# Existing files are never overwritten without --force. .env is created with mode 600.
set -euo pipefail
source "$(dirname "$0")/_common.sh"

domain="localhost"; force=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain="${2:?--domain needs a value}"; shift 2 ;;
    --force) force=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done
[[ "$domain" =~ ^[A-Za-z0-9.-]{1,253}$ ]] || die "invalid domain: $domain"

py="python3"; [[ -x .venv/bin/python ]] && py=".venv/bin/python"

if [[ -f .env && $force -eq 0 ]]; then
  warn ".env already exists, leaving it untouched (use --force to regenerate)"
else
  umask 077
  "$py" - "$domain" > .env.tmp <<'PY'
import base64, re, secrets, sys
from pathlib import Path

domain = sys.argv[1]
def password() -> str: return secrets.token_urlsafe(32)
def key() -> str: return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
generated = {
    "GRC_DOMAIN": domain,
    "POSTGRES_PASSWORD": password(),
    "GRC_DB_OWNER_PASSWORD": password(),
    "GRC_DB_APP_PASSWORD": password(),
    "GRC_REDIS_PASSWORD": password(),
    "GRC_ALTCHA_HMAC_KEY": key(),
    "GRC_SESSION_SIGNING_KEY": key(),
    "GRC_TOKEN_SIGNING_KEY": key(),
    "GRC_TOTP_ENCRYPTION_KEY": key(),
}
for line in Path(".env.example").read_text().splitlines():
    m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.*)$", line)
    if m and m.group(1) in generated:
        line = f"{m.group(1)}={generated[m.group(1)]}"
    print(line)
PY
  mv .env.tmp .env
  chmod 600 .env
  ok "wrote .env (mode 600) with fresh random secrets, GRC_DOMAIN=$domain"
  warn "back up .env safely: GRC_TOTP_ENCRYPTION_KEY is needed to read stored TOTP secrets"
fi

if [[ -f config/grc-engine.yaml ]]; then
  warn "config/grc-engine.yaml already exists, leaving it untouched"
else
  cp config/grc-engine.example.yaml config/grc-engine.yaml
  chmod 640 config/grc-engine.yaml
  ok "wrote config/grc-engine.yaml (edit the mail: section before production use)"
fi
