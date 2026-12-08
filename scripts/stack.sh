#!/usr/bin/env bash
# Manage the Docker Compose stack.
#
#   scripts/stack.sh up            # production stack (Caddy on :80/:443)
#   scripts/stack.sh --dev up      # + Mailpit (127.0.0.1:8025), Postgres on 127.0.0.1:5432
#   scripts/stack.sh ps | logs [service] | restart [service] | build | config
#   scripts/stack.sh cli project list        # run grc-engine inside the app container
#   scripts/stack.sh down          # stop, KEEP data volumes
#   scripts/stack.sh destroy       # stop and DELETE all volumes (asks first)
#
# Use the same --dev flag for every command against a dev stack.
set -euo pipefail
source "$(dirname "$0")/_common.sh"

files=(-f compose.yaml); dev_flag=""
if [[ "${1:-}" == "--dev" ]]; then files+=(-f compose.dev.yaml); dev_flag="--dev "; shift; fi
cmd="${1:-}"; shift || true
read -r -a dc <<< "$(compose_cmd)"
compose() { "${dc[@]}" "${files[@]}" "$@"; }

preflight() {
  [[ -f .env ]] || die ".env missing. Run scripts/bootstrap-env.sh first."
  [[ -f config/grc-engine.yaml ]] || die "config/grc-engine.yaml missing. Run scripts/bootstrap-env.sh first."
}

case "$cmd" in
  up)
    preflight
    compose up -d --build "$@"
    ok "stack starting. Check with: scripts/stack.sh ${dev_flag}ps"
    load_dotenv
    info "portal: https://${GRC_DOMAIN:-localhost}/healthz"
    ;;
  down)     compose down "$@" ;;
  destroy)
    read -r -p "Delete ALL data (database, evidence, uploads)? Type 'delete' to confirm: " answer
    [[ "$answer" == "delete" ]] || die "aborted"
    compose down -v "$@"
    ;;
  ps)       compose ps "$@" ;;
  logs)     compose logs -f --tail=200 "$@" ;;
  restart)  compose restart "$@" ;;
  build)    preflight; compose build "$@" ;;
  config)   preflight; compose config "$@" ;;
  cli)      compose exec app grc-engine "$@" ;;
  *)        sed -n '2,12p' "$0"; exit 1 ;;
esac
