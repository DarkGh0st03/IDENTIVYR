#!/usr/bin/env bash
# IDENTIVYR lab: a dedicated, disposable enterprise Keycloak as the target of Keycloak discovery (ADR-061).
#
#   keycloak-lab.sh bootstrap       create the target's PKI, secrets and markers, and start Keycloak with a database of
#                                   its own, on its own Docker network, with no published port
#   keycloak-lab.sh realm           make the synthetic realm 'corp', with a marker in every place that can hold a secret,
#                                   and the read-only client identivyr-reader
#   keycloak-lab.sh generate SEED USERS GROUPS ROLES    add generated accounts, groups, roles and assignments
#   keycloak-lab.sh federate        federate the realm with the running Active Directory lab of the same project
#   keycloak-lab.sh sync            import the accounts of that directory again
#   keycloak-lab.sh credential      copy the reader's client secret and the target CA into the read plane's Keycloak
#                                   credential directory, and write the connector's settings
#   keycloak-lab.sh rotate          give the read plane a new client secret of the reader and check that Keycloak refuses the
#                                   old one, and the tokens issued with it; if interrupted, run it again
#   keycloak-lab.sh accepts DIR     what Keycloak answers to a copy of a client secret (file 'reader' in DIR)
#   keycloak-lab.sh composite on|off        manage-users inside view-users, written in the database
#   keycloak-lab.sh step NAME [ARGUMENT]    one change of the scenario, as the lab's administrator (see realm.py)
#   keycloak-lab.sh churn SECONDS   rename a group again and again
#   keycloak-lab.sh dump            the realm as its administrator reads it (JSON)
#   keycloak-lab.sh database        the realm as its database holds it (JSON)
#   keycloak-lab.sh fingerprint     a digest of every table of the database, but for sessions and events
#   keycloak-lab.sh fingerprint but-places  the same without the place (LDAP_ENTRY_DN) kept of the accounts of a directory
#   keycloak-lab.sh place USER      that place, of one account
#   keycloak-lab.sh orphan USER     tie an account to a directory that is not in the realm, written in the database
#   keycloak-lab.sh denials         as the reader: what Keycloak refuses to it
#   keycloak-lab.sh crossing        as the reader: the secrets in free fields that Keycloak's answers show (federated realm)
#   keycloak-lab.sh mark            forget the requests so far
#   keycloak-lab.sh requests        the requests that Keycloak answered since 'mark'
#   keycloak-lab.sh features LIST   restart Keycloak with these optional features (empty for none)
#   keycloak-lab.sh status | teardown
#
# Scope: the Compose project <IDV_LAB_PROJECT>-kc (its containers, volume and networks), tool containers it starts with
# --rm, and the files under infra/enterprise-keycloak-lab/.secrets, .lab-data/<project>/keycloak and the Keycloak client
# secret in the read plane's credential directory. The administrative Keycloak is another Compose project and is never
# touched.
#
# Secret values are never printed or passed as arguments. Requires Docker with Compose v2, openssl and python3 (3.11+).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$PROJECT')" >&2
  exit 2
fi
COMPOSE_PROJECT="$PROJECT-kc"
NETWORK="$PROJECT-kc"
AD_NETWORK="$PROJECT-ad"
HOST=idv-keycloak-target
READER=identivyr-reader
DATABASE_IMAGE=identivyr-postgresql:18.7-r1
# The image of the Active Directory lab: it has Python, which the images of this lab do not have.
TOOL_IMAGE=identivyr-ad-dc:m1.3
SECRETS="$HERE/.secrets"
CA_DIR="$SECRETS/ca"
VALUES="$SECRETS/values"
TARGET="$SECRETS/target"
WORK="$REPOSITORY/.lab-data/$PROJECT/keycloak"
READ_PLANE_SECRETS_DIR="${IDV_KC_READ_PLANE_SECRETS_DIR:-$REPOSITORY/infra/admin-plane/.secrets/read-plane-keycloak}"
MARKERS=(mail client client-two client-attribute client-rotated client-key group-attribute user user-attribute provider provider-free directory-free provider-two)

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

native_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
mixed_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

compose() {
  IDV_KC_SECRET_DIR="$(native_path "$VALUES")" IDV_KC_TARGET_DIR="$(native_path "$TARGET")" IDV_KC_NETWORK="$NETWORK" \
    docker compose -p "$COMPOSE_PROJECT" -f "$(native_path "$HERE/compose.yaml")" "$@"
}

container() { echo "$COMPOSE_PROJECT-$1-1"; }

require_target() {
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "$(container target)" 2>/dev/null)" == healthy ]] \
    || fail "the Keycloak target is not running: run '$0 bootstrap' first"
}

ossl() {
  MSYS_NO_PATHCONV=1 openssl "$@" 2>/dev/null || { MSYS_NO_PATHCONV=1 openssl "$@" >&2 || true; fail "openssl $1 failed"; }
}

create_secrets() {
  if [[ -s "$TARGET/server.pem" && -s "$VALUES/marker-provider-two" ]]; then
    pass "target PKI and secrets kept ($SECRETS)"
    return
  fi
  mkdir -p "$CA_DIR" "$VALUES" "$TARGET/truststore"
  chmod 700 "$SECRETS" "$CA_DIR"
  local ext="$CA_DIR/ext.cnf" name
  (
    umask 077
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$CA_DIR/ca.key")"
    ossl req -x509 -new -key "$(native_path "$CA_DIR/ca.key")" -sha256 -days 30 -subj "/O=IDENTIVYR lab/CN=IDENTIVYR Keycloak lab CA" \
      -addext "basicConstraints=critical,CA:true,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$(native_path "$CA_DIR/ca.pem")"
    printf '[server]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$HOST" > "$ext"
    ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$(native_path "$TARGET/server.key")"
    ossl req -new -key "$(native_path "$TARGET/server.key")" -subj "/O=IDENTIVYR lab/CN=$HOST" -out "$(native_path "$CA_DIR/server.csr")"
    ossl x509 -req -in "$(native_path "$CA_DIR/server.csr")" -CA "$(native_path "$CA_DIR/ca.pem")" -CAkey "$(native_path "$CA_DIR/ca.key")" \
      -CAcreateserial -days 30 -sha256 -extfile "$(native_path "$ext")" -extensions server -out "$(native_path "$TARGET/server.pem")"
    for name in database_password administrator_password reader; do ossl rand -hex 24 > "$VALUES/$name"; done
    for name in "${MARKERS[@]}"; do printf 'idvmarker%s' "$(ossl rand -hex 12)" > "$VALUES/marker-$name"; done
  )
  cp "$CA_DIR/ca.pem" "$TARGET/ca.pem"
  # Keycloak and PostgreSQL run as users of their own and read these through the mounts; .secrets itself is closed.
  chmod 755 "$TARGET" "$TARGET/truststore" "$VALUES"
  chmod 644 "$TARGET"/server.* "$TARGET/ca.pem" "$VALUES"/*
  pass "target PKI and secrets created: lab CA (this target only), certificate for $HOST, ${#MARKERS[@]} markers"
}

cmd_bootstrap() {
  create_secrets
  docker image inspect "$TOOL_IMAGE" >/dev/null 2>&1 \
    || fail "the image $TOOL_IMAGE does not exist: run infra/active-directory-lab/ad-lab.sh bootstrap first"
  if ! docker image inspect "$DATABASE_IMAGE" >/dev/null 2>&1; then
    [[ "${IDV_LAB_PREBUILT_IMAGES:-}" != 1 ]] || fail "IDV_LAB_PREBUILT_IMAGES is set, but $DATABASE_IMAGE does not exist"
    docker build -q -t "$DATABASE_IMAGE" "$(native_path "$REPOSITORY/infra/postgresql-image")" >/dev/null
  fi
  compose up -d --wait --wait-timeout 300 >/dev/null 2>&1 || { compose logs --tail 30 >&2; fail "Keycloak did not start"; }
  local id
  for id in database target; do
    [[ -z "$(docker port "$(container "$id")")" ]] || fail "$id publishes ports"
  done
  pass "Keycloak running on network $NETWORK as $HOST; no published port; database on a network of its own"
}

# The lab's tool, in a container on the target's network, as the invoking user.
tool() {
  MSYS_NO_PATHCONV=1 docker run --rm --network "$NETWORK" --read-only --user "$(id -u):$(id -g)" --cap-drop ALL \
    --security-opt no-new-privileges --memory 512m --pids-limit 64 \
    --mount "type=bind,source=$(native_path "$HERE/realm.py"),target=/opt/realm.py,readonly" \
    --mount "type=bind,source=$(native_path "$CA_DIR/ca.pem"),target=/run/idv/ca.pem,readonly" \
    --mount "type=bind,source=$(native_path "$VALUES"),target=/run/idv/secrets,readonly" \
    --entrypoint python3 "$TOOL_IMAGE" -I /opt/realm.py "$@"
}

join_directory() {
  ! docker network inspect "$AD_NETWORK" >/dev/null 2>&1 \
    || docker network connect "$AD_NETWORK" "$(container target)" 2>/dev/null || true
}

cmd_federate() {
  local ad="$REPOSITORY/infra/active-directory-lab/.secrets"
  docker network inspect "$AD_NETWORK" >/dev/null 2>&1 || fail "the Active Directory lab of $PROJECT is not running"
  cp "$ad/reader/password" "$VALUES/directory"
  cp "$ad/ca/ca.pem" "$TARGET/truststore/directory.pem"
  chmod 644 "$VALUES/directory" "$TARGET/truststore/directory.pem"
  compose restart target >/dev/null 2>&1
  compose up -d --wait --wait-timeout 300 >/dev/null 2>&1 || fail "Keycloak did not start again"
  join_directory
  tool federate
  pass "realm federated with the Active Directory lab of $PROJECT"
}

sql() { MSYS_NO_PATHCONV=1 docker exec -i "$(container database)" psql -qtAX -v ON_ERROR_STOP=1 -U keycloak -d keycloak "$@"; }

cmd_credential() {
  mkdir -p "$READ_PLANE_SECRETS_DIR" "$WORK"
  chmod 700 "$READ_PLANE_SECRETS_DIR"
  install -m 600 "$VALUES/reader" "$READ_PLANE_SECRETS_DIR/keycloak_client_secret"
  cp "$CA_DIR/ca.pem" "$WORK/ca.pem"
  local id
  id="$(sql -c "select id from realm where name = 'corp'")"
  [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || fail "could not read the realm's identifier"
  {
    echo "network=$NETWORK"
    echo "server=https://$HOST:8443"
    echo "client-id=$READER"
    echo "ca-file=$(mixed_path "$WORK/ca.pem")"
    echo "source-identity=$id:$(printf 'https://%s:8443/realms/corp' "$HOST" | openssl dgst -sha256 -r | cut -c1-32)"
  } > "$WORK/connector.properties"
  pass "client secret of $READER copied into the read plane's Keycloak credential directory"
}

replace_file() { # source destination: whole or not at all, readable by its owner only
  install -m 600 "$1" "$2.new"
  mv -f "$2.new" "$2"
}

# In one step, so that an interruption never leaves half of the old credential.
forget_old() {
  rm -rf "$SECRETS/gone"
  mv "$SECRETS/old" "$SECRETS/gone"
  rm -rf "$SECRETS/gone"
}

# What Keycloak answers to the client secret in a directory (file 'reader'): "accepted", "refused", or a status.
sign_in_with() { VALUES="$1" tool accepts || true; } # directory

cmd_accepts() { # directory
  [[ -s "${1:-}/reader" ]] || fail "usage: $0 accepts <directory with a copy of the file reader>"
  sign_in_with "$(cd "$1" && pwd)"
}

cmd_rotate() {
  local old="$SECRETS/old" held="$READ_PLANE_SECRETS_DIR/keycloak_client_secret" check="$SECRETS/check" answer
  [[ -s "$held" ]] || fail "the read plane has no client secret yet: run '$0 credential'"
  echo "rotate: if this stops before its last line, discovery can be refused: run '$0 rotate' again"
  if [[ -d "$old" ]]; then
    echo "rotate: a rotation was interrupted; it starts again"
  else
    rm -rf "$old.new"
    (umask 077; mkdir "$old.new")
    install -m 600 "$held" "$old.new/reader"
    mv "$old.new" "$old"
    answer="$(sign_in_with "$old")"
    [[ "$answer" == accepted ]] || { forget_old; fail "the client secret in use is not accepted before the rotation: $answer"; }
    pass "control: Keycloak accepts the client secret in use"
  fi
  (umask 077; ossl rand -hex 24 > "$VALUES/reader-next")
  tool rotate || fail "the client secret was not changed"
  replace_file "$VALUES/reader-next" "$VALUES/reader"
  replace_file "$VALUES/reader-next" "$held"
  rm -f "$VALUES/reader-next"
  pass "new client secret set in Keycloak and given to the read plane"
  # What the read plane holds, not this lab's own copy.
  rm -rf "$check"
  (umask 077; mkdir "$check")
  replace_file "$held" "$check/reader"
  answer="$(sign_in_with "$check")"
  [[ "$answer" == accepted ]] || fail "Keycloak does not accept what the read plane holds: $answer"
  answer="$(sign_in_with "$old")"
  [[ "$answer" == refused ]] || fail "Keycloak does not refuse the old client secret: $answer"
  pass "Keycloak accepts the new client secret and refuses the old one"
  rm -rf "$check"
  forget_old
  pass "client secret of $READER rotated: the read plane uses the new one at its next run"
}

# Every table but those that signing in changes: what a reading must leave as it was.
cmd_fingerprint() { # [but-places]
  local query but=""
  [[ "${1:-}" != but-places ]] || but="where t.name <> 'LDAP_ENTRY_DN'"
  query="$(sql -v but="$but" <<'EOF'
select string_agg(format('select %L, count(*), md5(coalesce(string_agg(t::text, chr(10) order by t::text collate "C"), '''')) from %I t %s',
    table_name, table_name, case when table_name = 'user_attribute' then :'but' else '' end), ' union all ')
  from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE'
    and table_name !~ '^(offline_|revoked_token|event_entity|admin_event_entity|single_use|jgroups|databasechangeloglock)'
EOF
)"
  sql -c "$query" | sort
}

cmd_place() { # user
  [[ "${1:-}" =~ ^[a-z0-9.-]{1,40}$ ]] || fail "place USER"
  sql -c "select a.value from user_attribute a join user_entity u on u.id = a.user_id where u.username = '$1' and a.name = 'LDAP_ENTRY_DN'"
}

# Keycloak itself deletes or unties the accounts of a directory it removes: only a restored or edited database has these.
cmd_orphan() { # user
  [[ "${1:-}" =~ ^[a-z0-9.-]{1,40}$ ]] || fail "orphan USER"
  sql -c "update user_entity set federation_link = '00000000-0000-4000-8000-000000000000' where username = '$1'"
  tool step clear-caches
}

cmd_mark() { mkdir -p "$WORK"; docker logs "$(container target)" 2>&1 | wc -l > "$WORK/requests.mark"; }

cmd_requests() {
  docker logs "$(container target)" 2>&1 | tail -n "+$(($(cat "$WORK/requests.mark" 2>/dev/null || echo 0) + 1))" \
    | sed -n 's/.*idv-access //p'
}

# A role that writes inside view-users. Keycloak refuses to change its own administrative roles, even for an administrator:
# only who writes to its database, or restores a realm, can do it.
cmd_composite() {
  local roles="select o.id, i.id from keycloak_role o, keycloak_role i, client c, realm r
    where r.name = 'corp' and c.realm_id = r.id and c.client_id = 'realm-management' and o.client = c.id and i.client = c.id
      and o.name = 'view-users' and i.name = 'manage-users'"
  case "${1:-}" in
    on) sql -c "insert into composite_role (composite, child_role) $roles" ;;
    off) sql -c "delete from composite_role where (composite, child_role) in ($roles)" ;;
    *) fail "composite on|off" ;;
  esac
  tool step clear-caches
}

cmd_features() {
  IDV_KC_FEATURES="${1:-}" compose up -d --wait --wait-timeout 300 target >/dev/null 2>&1 || fail "Keycloak did not start with features '${1:-}'"
  join_directory
  pass "Keycloak restarted with features '${1:-}'"
}

cmd_teardown() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${HERE:?}/.secrets" "${REPOSITORY:?}/.lab-data/${PROJECT:?}/keycloak"
  rm -f "${READ_PLANE_SECRETS_DIR:?}/keycloak_client_secret"
  pass "Keycloak target, its database, networks and files deleted"
}

case "${1:-}" in
  bootstrap) cmd_bootstrap ;;
  realm) require_target; tool create; pass "realm 'corp' made, with ${#MARKERS[@]} markers and the read-only client $READER" ;;
  federate) require_target; cmd_federate ;;
  credential) require_target; cmd_credential ;;
  rotate) require_target; cmd_rotate ;;
  accepts) require_target; cmd_accepts "${2:-}" ;;
  generate | sync | step | churn | dump | denials | crossing) require_target; tool "$@" ;;
  database) require_target; sql < "$HERE/realm.sql" ;;
  fingerprint) require_target; cmd_fingerprint "${2:-}" ;;
  place) require_target; cmd_place "${2:-}" ;;
  orphan) require_target; cmd_orphan "${2:-}" ;;
  composite) require_target; cmd_composite "${2:-}" ;;
  mark) require_target; cmd_mark ;;
  requests) require_target; cmd_requests ;;
  features) require_target; cmd_features "${2:-}" ;;
  status) compose ps ;;
  teardown) cmd_teardown ;;
  *) sed -n '4,33p' "$0" >&2; exit 2 ;;
esac
