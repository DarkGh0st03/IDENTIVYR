#!/bin/bash
# Starts the admin Keycloak with secrets read from /run/secrets.
#
# The secrets are exported only into the Keycloak process environment, never declared in
# compose.yaml, so they do not appear in `docker inspect`. Bash built-ins only: the image ships no
# coreutils beyond what Keycloak needs.
set -euo pipefail

read_secret() {
  local file="/run/secrets/$1" value
  if [[ ! -r "$file" ]]; then
    echo "start-keycloak: required secret '$1' is missing; run admin-plane.sh bootstrap" >&2
    exit 1
  fi
  IFS= read -r value < "$file" || true
  value="${value%$'\r'}"
  if [[ -z "$value" ]]; then
    echo "start-keycloak: secret '$1' is empty" >&2
    exit 1
  fi
  printf '%s' "$value"
}

KC_DB_PASSWORD="$(read_secret keycloak_db_password)"
export KC_DB_PASSWORD
# Substituted into the realm import (placeholder in identivyr-admin-realm.json). Used once, at the
# first import; the password is temporary and must be changed at first login.
IDV_INITIAL_ADMIN_PASSWORD="$(read_secret initial_admin_password)"
export IDV_INITIAL_ADMIN_PASSWORD

# --import-realm skips realms that already exist, so restarts never overwrite runtime changes.
exec /opt/keycloak/bin/kc.sh start --import-realm "$@"
