#!/bin/bash
# Changes who may do what in a realm that exists already (ADR-062): the import of the realm file skips it. Runs inside the
# Keycloak container, called by 'admin-plane.sh roles', with a temporary administrator that it deletes at the end.
#
#   roles.sh administrator ID        with Keycloak stopped: create the temporary administrator
#   roles.sh ID STEP...              with Keycloak running: do the steps in order, then say who has which role
#
#   prepare            the three roles, the client that reads the events, and the recording of the changes. Whoever could
#                      sign in before still can, with the same rights: no account changes. Can be repeated
#   auditor            the account idv-auditor, with the temporary password of 'bootstrap', if there is none
#   give USER ROLE     ROLE is platform-viewer, platform-operator, platform-auditor or platform-admin
#   take USER ROLE     refused if it is the user's last one of the four
#
# The secret of the temporary administrator is the first line of the standard input: never an argument or a file.
set -euo pipefail
shopt -s inherit_errexit

REALM=identivyr-admin
CORE=identivyr-core-api
WEB=identivyr-admin-web
READER=identivyr-event-reader
AUTHORITY=identivyr-approval-authority
ROLES=(platform-viewer platform-operator platform-auditor platform-admin)
BIN=/opt/keycloak/bin

die() {
  echo "roles: $*" >&2
  exit 1
}

secret_file() {
  local value=""
  [[ -r "/run/secrets/$1" ]] && IFS= read -r value < "/run/secrets/$1" || true
  value="${value%$'\r'}"
  [[ -n "$value" ]] || die "secret '$1' is missing: run admin-plane.sh bootstrap, then up"
  printf '%s' "$value"
}

IFS= read -r TEMPORARY_SECRET || true
[[ -n "${TEMPORARY_SECRET:-}" ]] || die "no secret on the standard input"

if [[ "${1:-}" == administrator ]]; then
  KC_DB_PASSWORD="$(secret_file keycloak_db_password)"
  export KC_DB_PASSWORD KC_NEW="$TEMPORARY_SECRET"
  exec "$BIN/kc.sh" bootstrap-admin service --no-prompt --client-id "$2" --client-secret:env=KC_NEW
fi

TEMPORARY="${1:?the temporary administrator}"
shift
CONFIG="$(mktemp)"
TRUSTED="$(mktemp -d)"

kc() {
  "$BIN/kcadm.sh" "$@" --config "$CONFIG" < /dev/null
}

# One value of one field, without quotes; empty if there is none.
value() {
  local field="$1"
  shift
  kc get "$@" --fields "$field" --format csv --noquotes
}

client() {
  local id
  id="$(value id clients -r "$REALM" -q clientId="$1")"
  [[ -n "$id" ]] || die "the realm has no client '$1'"
  printf '%s' "$id"
}

# The administrator deletes itself, whatever happened.
finish() {
  local status=$? id
  id="$(value id clients -r master -q clientId="$TEMPORARY" 2>/dev/null)" || true
  if [[ -z "$id" ]] || ! kc delete "clients/$id" -r master 2>/dev/null; then
    echo "roles: the temporary administrator '$TEMPORARY' of the realm master was NOT deleted: delete that client" >&2
    status=1
  fi
  rm -rf "$CONFIG" "$TRUSTED"
  exit "$status"
}
trap finish EXIT

# Keycloak answers with TLS only, here too (ADR-064). What is trusted is the one certificate that this container shows.
keytool -importcert -noprompt -alias keycloak -file /opt/identivyr/tls/tls.pem -keystore "$TRUSTED/keycloak.p12" -storetype PKCS12 \
  -storepass identivyr 2>/dev/null || die "the certificate of Keycloak cannot be read"
"$BIN/kcadm.sh" config truststore --trustpass identivyr "$TRUSTED/keycloak.p12" --config "$CONFIG" < /dev/null
KC_CLI_CLIENT_SECRET="$TEMPORARY_SECRET" "$BIN/kcadm.sh" config credentials --server https://localhost:8443 --realm master \
  --client "$TEMPORARY" --config "$CONFIG" < /dev/null 2>/dev/null || die "Keycloak refused the temporary administrator"

# One role, by its name, exactly: a list may hold more than was asked for.
has() {
  [[ $'\n'"$1"$'\n' == *$'\n'"$2"$'\n'* ]]
}

roles_of() {
  kc get-roles -r "$REALM" --uusername "$1" --cclientid "$2" --fields name --format csv --noquotes
}

# Also through a group, or inside another role.
effective_of() {
  kc get-roles -r "$REALM" --uusername "$1" --cclientid "$2" --effective --fields name --format csv --noquotes
}

known_role() {
  has "$(printf '%s\n' "${ROLES[@]}")" "$1" || die "'$1' is not one of ${ROLES[*]}"
}

known_user() {
  has "$(value username users -r "$REALM" -q exact=true -q username="$1")" "$1" || die "the realm has no account '$1'"
}

role_json() {
  printf '[%s]' "$(kc get "clients/$1/roles/$2" -r "$REALM" --fields id,name)"
}

prepare() {
  local core web reader present name description management
  core="$(client "$CORE")"
  web="$(client "$WEB")"
  present="$(value name "clients/$core/roles" -r "$REALM")"
  for name in platform-viewer platform-operator platform-auditor; do
    case "$name" in
      platform-viewer) description="Reads what IDENTIVYR observed, derived and found, people included. Not the audit record." ;;
      platform-operator) description="Reads the same, closes a collection and asks for a correction. Not the audit record." ;;
      platform-auditor) description="Reads and verifies the audit record. Whoever has it changes nothing, whatever other role they have." ;;
    esac
    has "$present" "$name" || kc create "clients/$core/roles" -r "$REALM" -s name="$name" -s description="$description" 2>/dev/null
    # Without this the role never reaches a token of the console.
    kc create "clients/$web/scope-mappings/clients/$core" -r "$REALM" -b "$(role_json "$core" "$name")"
  done

  local secret
  secret="$(secret_file idp_events_client_secret)"
  if ! has "$(value clientId clients -r "$REALM" -q clientId="$READER")" "$READER"; then
    "$BIN/kcadm.sh" create clients -r "$REALM" --config "$CONFIG" -f - 2>/dev/null <<JSON
{"clientId": "$READER", "name": "IDENTIVYR reader of the administration's events",
 "description": "Used by the core's idp-events-collect command only (ADR-062). It can read the events of this realm and nothing else.",
 "enabled": true, "publicClient": false, "clientAuthenticatorType": "client-secret", "secret": "$secret", "bearerOnly": false,
 "standardFlowEnabled": false, "implicitFlowEnabled": false, "directAccessGrantsEnabled": false, "serviceAccountsEnabled": true,
 "frontchannelLogout": false, "consentRequired": false, "fullScopeAllowed": false, "protocol": "openid-connect", "redirectUris": [], "webOrigins": [],
 "attributes": {"access.token.lifespan": "60", "use.refresh.tokens": "false", "client_credentials.use_refresh_token": "false",
                "oauth2.device.authorization.grant.enabled": "false", "oidc.ciba.grant.enabled": "false"},
 "defaultClientScopes": ["basic", "roles", "kc-admin-api"], "optionalClientScopes": []}
JSON
  fi
  reader="$(client "$READER")"
  "$BIN/kcadm.sh" update "clients/$reader" -r "$REALM" --config "$CONFIG" --merge -f - <<< "{\"secret\": \"$secret\"}"
  has "$(value name "clients/$reader/default-client-scopes" -r "$REALM")" kc-admin-api \
    || die "this realm has no client scope 'kc-admin-api': its Keycloak was not updated to the version of this lab"
  management="$(client realm-management)"
  kc create "clients/$reader/scope-mappings/clients/$management" -r "$REALM" -b "$(role_json "$management" view-events)"
  kc add-roles -r "$REALM" --uusername "service-account-$READER" --cclientid realm-management --rolename view-events

  kc update "realms/$REALM" -s eventsEnabled=true -s adminEventsEnabled=true -s adminEventsDetailsEnabled=true
  # A lifetime that somebody chose stays.
  [[ "$(kc get "realms/$REALM" --fields 'attributes(adminEventsExpiration)')" == *adminEventsExpiration* ]] \
    || kc update "realms/$REALM" -s 'attributes.adminEventsExpiration=2592000'
  echo "ok   prepared: three roles, the reader of the events, the recording of the changes. No account was changed"
}

auditor() {
  local password
  if has "$(value username users -r "$REALM" -q exact=true -q username=idv-auditor)" idv-auditor; then
    echo "ok   idv-auditor exists already: left as it is"
    return
  fi
  password="$(secret_file initial_auditor_password)"
  "$BIN/kcadm.sh" create users -r "$REALM" --config "$CONFIG" -f - 2>/dev/null <<JSON
{"username": "idv-auditor", "enabled": true, "email": "idv-auditor@identivyr.invalid", "emailVerified": true, "firstName": "Initial",
 "lastName": "Auditor", "credentials": [{"type": "password", "value": "$password", "temporary": true}],
 "requiredActions": ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]}
JSON
  give idv-auditor platform-auditor
}

give() {
  known_role "$2"
  known_user "$1"
  kc add-roles -r "$REALM" --uusername "$1" --cclientid "$CORE" --rolename "$2" || die "'$2' was not given to '$1': 'prepare' comes first"
  echo "ok   $1 has $2"
}

take() {
  known_role "$2"
  known_user "$1"
  local role left="" now
  now="$(effective_of "$1" "$CORE")"
  has "$now" "$2" || die "'$1' does not have $2"
  has "$(roles_of "$1" "$CORE")" "$2" || die "'$1' has $2 through a group or another role: take it away there, in the console of Keycloak"
  for role in "${ROLES[@]}"; do
    [[ "$role" == "$2" ]] || ! has "$now" "$role" || left="$role"
  done
  [[ -n "$left" ]] || die "$2 is the only role of '$1': give another one first"
  kc remove-roles -r "$REALM" --uusername "$1" --cclientid "$CORE" --rolename "$2"
  if has "$(effective_of "$1" "$CORE")" "$2"; then
    die "'$1' still has $2, through a group or another role: take it away there, in the console of Keycloak"
  fi
  echo "ok   $1 no longer has $2"
}

# Whoever may have a role: every person, and the account of every client that has one. Keycloak lists those apart.
accounts() {
  local people services
  people="$(value username users -r "$REALM" -q max=10000)"
  [[ "$(wc -l <<< "$people")" -lt 10000 ]] || die "the realm has 10000 accounts or more: too many to list who has which role"
  services="$(value clientId,serviceAccountsEnabled clients -r "$REALM" -q max=10000)"
  sed -n 's/,true$//p' <<< "$services" | sed 's/^/service-account-/' | tr '[:upper:]' '[:lower:]' | cat <(echo "$people") -
}

# Who has which role, however they came to it: the core reads a role of a group, or inside another role, like any other.
listed() {
  local core role account held direct other accounts
  local -A who=()
  local -a warnings=()
  core="$(client "$CORE")"
  accounts="$(accounts)"
  while IFS= read -r account; do
    [[ -n "$account" ]] || continue
    held="$(effective_of "$account" "$CORE")"
    [[ -n "$held" ]] || continue
    direct="$(roles_of "$account" "$CORE")"
    for role in "${ROLES[@]}"; do
      has "$held" "$role" || continue
      if has "$direct" "$role"; then
        who[$role]+="${who[$role]:+, }$account"
      else
        who[$role]+="${who[$role]:+, }$account (not directly)"
        warnings+=("$account has $role through a group or another role: 'take' does not take it away")
      fi
    done
    has "$held" platform-auditor || continue
    other="$(grep -E '^platform-(operator|admin)$' <<< "$held" || true) $(effective_of "$account" "$AUTHORITY")"
    other="$(xargs <<< "$other")" # one line, one space between them
    [[ -z "$other" ]] || warnings+=("$account is an auditor and also has: $other. Who reads the record of what is done should not do it")
  done <<< "$accounts"
  held="$(value name "clients/$core/roles" -r "$REALM")"
  for role in "${ROLES[@]}"; do
    ! has "$held" "$role" || echo "     $role: ${who[$role]:-}"
  done
  [[ ${#warnings[@]} -eq 0 ]] || printf 'WARN %s\n' "${warnings[@]}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    prepare) prepare; shift ;;
    auditor) auditor; shift ;;
    give | take)
      [[ $# -ge 3 ]] || die "$1 USER ROLE"
      "$1" "$2" "$3"
      shift 3
      ;;
    *) die "unknown step '$1'" ;;
  esac
done
listed
