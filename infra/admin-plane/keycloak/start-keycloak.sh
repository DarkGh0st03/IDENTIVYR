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

# Second line of defence behind the preflight of admin-plane.sh (which also refuses an undetermined
# state): never start on a kernel in FIPS mode, or with NSS switched to FIPS by the environment.
fips=""
[[ -r /proc/sys/crypto/fips_enabled ]] && { IFS= read -r fips < /proc/sys/crypto/fips_enabled || true; }
if [[ -n "$fips" && "$fips" != "0" ]] || [[ -n "${NSS_FIPS:-}" ]]; then
  echo "start-keycloak: FIPS mode is not supported by this lab (the image is not assessed for it)" >&2
  exit 1
fi

KC_DB_PASSWORD="$(read_secret keycloak_db_password)"
export KC_DB_PASSWORD
# Substituted into the realm import (placeholder in identivyr-admin-realm.json). Used once, at the
# first import; the password is temporary and must be changed at first login.
IDV_INITIAL_ADMIN_PASSWORD="$(read_secret initial_admin_password)"
export IDV_INITIAL_ADMIN_PASSWORD
# Same use: the first approver (a different person, ADR-052) and the Approval Authority's client secret.
IDV_INITIAL_APPROVER_PASSWORD="$(read_secret initial_approver_password)"
export IDV_INITIAL_APPROVER_PASSWORD
# And for the first auditor, a third person, and for the client that reads the realm's events (ADR-062).
IDV_INITIAL_AUDITOR_PASSWORD="$(read_secret initial_auditor_password)"
export IDV_INITIAL_AUDITOR_PASSWORD
IDV_EVENTS_CLIENT_SECRET="$(read_secret idp_events_client_secret)"
export IDV_EVENTS_CLIENT_SECRET
IDV_APPROVAL_CLIENT_SECRET="$(read_secret approval_oidc_client_secret)"
export IDV_APPROVAL_CLIENT_SECRET

# --import-realm skips realms that already exist, so restarts never overwrite runtime changes.
exec /opt/keycloak/bin/kc.sh start --import-realm "$@"
