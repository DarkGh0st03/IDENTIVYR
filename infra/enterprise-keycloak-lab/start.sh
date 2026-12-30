#!/bin/bash
# Starts the lab's enterprise Keycloak with secrets read from /run/secrets: they are exported only into the Keycloak
# process, so they do not appear in `docker inspect`. Bash built-ins only.
set -euo pipefail

read_secret() {
  local value
  IFS= read -r value < "/run/secrets/$1" || true
  [[ -n "$value" ]] || { echo "start: secret '$1' is missing or empty" >&2; exit 1; }
  printf '%s' "$value"
}

KC_DB_PASSWORD="$(read_secret database_password)"
export KC_DB_PASSWORD
export KC_BOOTSTRAP_ADMIN_USERNAME=lab-administrator
KC_BOOTSTRAP_ADMIN_PASSWORD="$(read_secret administrator_password)"
export KC_BOOTSTRAP_ADMIN_PASSWORD
[[ -n "${KC_FEATURES:-}" ]] || unset KC_FEATURES

exec /opt/keycloak/bin/kc.sh start "$@"
