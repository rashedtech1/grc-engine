#!/usr/bin/env bash
# Create .venv and install grc-engine with development tools.
#
#   scripts/setup-dev.sh            # dev tools only
#   scripts/setup-dev.sh --cloud    # also Azure Key Vault / AWS Secrets Manager clients
#
# Run from anywhere; it always works in the repository root.
set -euo pipefail
source "$(dirname "$0")/_common.sh"

extras="dev"
[[ "${1:-}" == "--cloud" ]] && extras="dev,azure-secrets,aws-secrets"

python_bin=""
for candidate in "${PYTHON:-}" python3.13 python3.12 python3; do
  [[ -n "$candidate" ]] || continue
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
    python_bin="$candidate"; break
  fi
done
[[ -n "$python_bin" ]] || die "Python 3.12 or newer is required (set PYTHON=/path/to/python3.12)."
ok "using $("$python_bin" --version) ($python_bin)"

if [[ ! -d .venv ]]; then
  "$python_bin" -m venv .venv
  ok "created .venv"
fi
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -e ".[${extras}]"
ok "installed grc-engine[${extras}]"

.venv/bin/grc-engine --version
cat <<MSG

Next steps:
  scripts/bootstrap-env.sh        # generate .env with random secrets
  scripts/local-postgres.sh       # (no Docker) create database roles on local PostgreSQL
  scripts/grc.sh init             # create the schema and load framework packs
MSG
