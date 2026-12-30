#!/usr/bin/env bash
# IDENTIVYR M1.3 lab: a dedicated, disposable PostgreSQL cluster as the target of PostgreSQL discovery.
#
#   postgresql-lab.sh bootstrap   create the target's PKI (a lab CA of its own, the server certificate for
#                                 idv-pg-target, the discovery identity's client certificate) and start the
#                                 target on its own Docker network, with no published port
#   postgresql-lab.sh fixtures    export the synthetic PostgreSQL fixtures of the lab dataset and apply them
#                                 as the provisioning identity; the evaluation manifest is written apart and
#                                 never given to discovery
#   postgresql-lab.sh identity    create the discovery identity idv_discovery (no attribute, no membership,
#                                 CONNECT on the covered databases only; certificate login only)
#   postgresql-lab.sh credential  copy the discovery identity's client certificate and key into the read
#                                 plane's PostgreSQL credential directory, and write the connector's settings
#   postgresql-lab.sh rotate      give the read plane a new client certificate and make the target refuse the
#                                 old one (revocation list; the target restarts); repeat it if it was interrupted
#   postgresql-lab.sh denials     check, from a probe container on the lab network with the discovery
#                                 identity's certificate, that the target refuses every write, data read,
#                                 credential or file read, escalation and login it must refuse
#   postgresql-lab.sh recreate-table   drop and recreate the first table of payments (same name, new OID)
#   postgresql-lab.sh recreate-database drop and recreate the database analytics (same name, new OID)
#   postgresql-lab.sh access DB on|off grant or revoke the discovery identity's CONNECT on a covered database
#   postgresql-lab.sh login-roles  print every role as the server has it: identifier, whether it can log in, name
#   postgresql-lab.sh role-login ROLE on|off  give a role of the fixtures the LOGIN attribute, or take it away
#   postgresql-lab.sh connections none|usual allow the discovery identity no connection, or as many as usual
#   postgresql-lab.sh facts       print the network, the system identifier and the source identity
#   postgresql-lab.sh status      show the target's state and resource use
#   postgresql-lab.sh teardown    delete the target, its volume and network, and this lab's files
#
# Scope: the Compose project <IDV_LAB_PROJECT>-pg (its container, volume and network <IDV_LAB_PROJECT>-pg),
# probe containers it starts with --rm, and the files under infra/postgresql-lab/.secrets,
# .lab-data/<project>/postgresql and the PostgreSQL files of the read plane's credential directory. No other
# container, volume, network or database is touched: not the platform database, not the admin plane's.
#
# Credentials: the superuser (the lab's provisioning identity) logs in only through the Unix socket inside
# the container (docker exec); its password exists only because the image requires one, and pg_hba.conf
# accepts no password login. The lab CA key stays in infra/postgresql-lab/.secrets. The read plane receives
# only the discovery identity's client certificate and key. Secret values are never printed.
#
# Requires Docker with Compose v2, openssl and python3 (3.11+).
# Decisions: docs/05-architecture-design/adr/ADR-040-database-and-directory-discovery.md
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$PROJECT')" >&2
  exit 2
fi
COMPOSE_PROJECT="$PROJECT-pg"
NETWORK="$PROJECT-pg"
TARGET_HOST=idv-pg-target
SECRETS="$HERE/.secrets"
CA_DIR="$SECRETS/ca"
TARGET_SECRETS="$SECRETS/target"
PROBE_DIR="$SECRETS/probe"
WORK="$REPOSITORY/.lab-data/$PROJECT/postgresql"
CONF_DIR="$WORK/target-conf"
FIXTURES_DIR="$WORK/fixtures"
EVALUATION_DIR="$WORK/evaluation"
DATASET_DIR="$REPOSITORY/.lab-data/$PROJECT/synthetic-org"
READ_PLANE_SECRETS_DIR="${IDV_POSTGRESQL_READ_PLANE_SECRETS_DIR:-$REPOSITORY/infra/admin-plane/.secrets/read-plane-postgresql}"
DISCOVERY_ROLE=idv_discovery
COVERED_DATABASES="analytics,finance"
COVERED_SCHEMAS="analytics.reports,finance.ledger,finance.payments"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

mixed_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

python_cmd() {
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python3
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python
  else
    fail "Python 3.11 or later is required"
  fi
}

image() {
  sed -n 's/^ *image: *\(identivyr-[a-z0-9-]*:[a-z0-9.-]*\) *$/\1/p' "$HERE/compose.yaml" | head -n 1
}

# The same image as the admin plane's databases (admin-plane.sh, build_postgresql_image).
build_image() {
  grep -qxF "POSTGRESQL_IMAGE=$(image)" "$HERE/../admin-plane/built-images.env" || fail "compose.yaml and built-images.env name different PostgreSQL images"
  if [[ "${IDV_LAB_PREBUILT_IMAGES:-}" == 1 ]]; then
    docker image inspect "$(image)" >/dev/null 2>&1 || fail "IDV_LAB_PREBUILT_IMAGES is set, but $(image) does not exist"
    return
  fi
  docker build -q -t "$(image)" "$(native_path "$HERE/../postgresql-image")" >/dev/null || fail "could not build the PostgreSQL image $(image)"
}

compose() {
  IDV_PG_CONF_DIR="$(native_path "$CONF_DIR")" IDV_PG_SECRET_DIR="$(native_path "$TARGET_SECRETS")" IDV_PG_NETWORK="$NETWORK" \
    docker compose -p "$COMPOSE_PROJECT" -f "$(native_path "$HERE/compose.yaml")" "$@"
}

# psql as the provisioning identity: the superuser through the Unix socket inside the container.
superuser_psql() { # database [psql arguments...]
  local db="$1"
  shift
  compose exec -T -u postgres target psql --no-psqlrc -v ON_ERROR_STOP=1 -qtA -d "$db" "$@"
}

container_running() {
  [[ -n "$(compose ps -q target 2>/dev/null)" ]] && [[ "$(docker inspect -f '{{.State.Health.Status}}' "$(compose ps -q target)")" == healthy ]]
}

require_target() {
  container_running || fail "the PostgreSQL target is not running: run '$0 bootstrap' first"
}

ossl() {
  MSYS_NO_PATHCONV=1 openssl "$@" 2>/dev/null || { MSYS_NO_PATHCONV=1 openssl "$@" >&2 || true; fail "openssl $1 failed"; }
}

ossl_quiet() {
  MSYS_NO_PATHCONV=1 openssl "$@" >/dev/null 2>&1
}

# The target's PKI: a lab CA for this target only (EC P-256, 30 days), the server certificate with the
# name idv-pg-target only, and the discovery identity's client certificate (CN = role name, clientAuth).
create_pki() {
  if [[ -s "$CA_DIR/ca.pem" && -s "$TARGET_SECRETS/server.key" && -s "$PROBE_DIR/client.pem" && -s "$CONF_DIR/server.pem" ]]; then
    pass "target PKI kept ($CA_DIR)"
    return
  fi
  command -v openssl >/dev/null 2>&1 || fail "openssl is required"
  rm -rf "$CA_DIR" "$TARGET_SECRETS" "$PROBE_DIR" "$SECRETS/old" "$SECRETS/next"
  mkdir -p "$CA_DIR" "$TARGET_SECRETS" "$PROBE_DIR" "$CONF_DIR"
  chmod 700 "$SECRETS" "$CA_DIR" "$TARGET_SECRETS" "$PROBE_DIR"
  local ext="$CA_DIR/ext.cnf"
  (
    umask 077
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$CA_DIR/ca.key")"
    ossl req -x509 -new -key "$(native_path "$CA_DIR/ca.key")" -sha256 -days 30 -subj "/O=IDENTIVYR lab/CN=IDENTIVYR PostgreSQL lab CA" \
      -addext "basicConstraints=critical,CA:true,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$(native_path "$CA_DIR/ca.pem")"
    cat > "$ext" <<EOF
[server]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$TARGET_HOST
[client]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$TARGET_SECRETS/server.ec")"
    ossl pkcs8 -topk8 -nocrypt -in "$(native_path "$TARGET_SECRETS/server.ec")" -out "$(native_path "$TARGET_SECRETS/server.key")"
    ossl req -new -key "$(native_path "$TARGET_SECRETS/server.key")" -subj "/O=IDENTIVYR lab/CN=$TARGET_HOST" -out "$(native_path "$CA_DIR/server.csr")"
    ossl x509 -req -in "$(native_path "$CA_DIR/server.csr")" -CA "$(native_path "$CA_DIR/ca.pem")" -CAkey "$(native_path "$CA_DIR/ca.key")" \
      -CAcreateserial -days 30 -sha256 -extfile "$(native_path "$ext")" -extensions server -out "$(native_path "$CONF_DIR/server.pem")"
    ossl ecparam -name prime256v1 -genkey -noout -out "$(native_path "$PROBE_DIR/client.ec")"
    ossl pkcs8 -topk8 -nocrypt -in "$(native_path "$PROBE_DIR/client.ec")" -out "$(native_path "$PROBE_DIR/client.key")"
    ossl req -new -key "$(native_path "$PROBE_DIR/client.key")" -subj "/O=IDENTIVYR lab/CN=$DISCOVERY_ROLE" -out "$(native_path "$CA_DIR/client.csr")"
    ossl x509 -req -in "$(native_path "$CA_DIR/client.csr")" -CA "$(native_path "$CA_DIR/ca.pem")" -CAkey "$(native_path "$CA_DIR/ca.key")" \
      -CAcreateserial -days 30 -sha256 -extfile "$(native_path "$ext")" -extensions client -out "$(native_path "$PROBE_DIR/client.pem")"
    # The JDBC driver reads the key as DER PKCS #8.
    ossl pkcs8 -topk8 -nocrypt -in "$(native_path "$PROBE_DIR/client.key")" -outform DER -out "$(native_path "$PROBE_DIR/client.pk8")"
    head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' > "$TARGET_SECRETS/superuser_password"
  )
  rm -f "$TARGET_SECRETS/server.ec" "$PROBE_DIR/client.ec" "$CA_DIR"/*.csr "$CA_DIR"/*.srl "$ext"
  cp "$CA_DIR/ca.pem" "$CONF_DIR/ca.pem"
  # A target that is running would go on with the certificates that it read at its start.
  compose stop target >/dev/null 2>&1 || true
  pass "target PKI created: lab CA (this target only), server certificate for $TARGET_HOST, client certificate CN=$DISCOVERY_ROLE"
}

# --- The discovery identity's certificates and their revocation ---------------------------------------
# $CA_DIR/issued holds the serial number of every client certificate that was ever used here. The target
# refuses all of them except the one in use: PostgreSQL reads the revocation list at start.
serial_of() { # certificate
  ossl x509 -in "$(native_path "$1")" -noout -serial | sed 's/^serial=//'
}

record_serial() { # certificate
  local serial
  serial="$(serial_of "$1")"
  grep -qxF "$serial" "$CA_DIR/issued" 2>/dev/null || echo "$serial" >> "$CA_DIR/issued"
}

write_crl() {
  local certificate serial in_use=" " now
  for certificate in "$PROBE_DIR/client.pem" "$READ_PLANE_SECRETS_DIR/postgresql_client.pem"; do
    [[ -s "$certificate" ]] || continue
    # The read plane can still hold the certificate of a target that was removed.
    ossl_quiet verify -CAfile "$(native_path "$CA_DIR/ca.pem")" "$(native_path "$certificate")" || continue
    record_serial "$certificate"
    serial="$(serial_of "$certificate")"
    in_use+="$serial "
  done
  now="$(date -u +%y%m%d%H%M%SZ)"
  while IFS= read -r serial; do
    [[ "$in_use" == *" $serial "* ]] || printf 'R\t%s\t%s\t%s\tunknown\t/CN=%s\n' 491231235959Z "$now" "$serial" "$DISCOVERY_ROLE"
  done < "$CA_DIR/issued" > "$CA_DIR/index.txt"
  printf '[ca]\ndefault_ca=lab\n[lab]\ndatabase=%s\ndefault_md=sha256\n' "$(mixed_path "$CA_DIR/index.txt")" > "$CA_DIR/crl.cnf"
  # 30 days, as the longest certificate: once the list has expired the target refuses every certificate.
  ossl ca -gencrl -config "$(native_path "$CA_DIR/crl.cnf")" -cert "$(native_path "$CA_DIR/ca.pem")" \
    -keyfile "$(native_path "$CA_DIR/ca.key")" -crldays 30 -out "$(native_path "$CA_DIR/client.crl")"
  cp "$CA_DIR/client.crl" "$CONF_DIR/client.crl.new"
  chmod 644 "$CONF_DIR/client.crl.new"
  mv -f "$CONF_DIR/client.crl.new" "$CONF_DIR/client.crl"
}

# A new key and certificate of the discovery identity, as create_pki makes the first one.
issue_client() { # directory
  local dir="$1" serial
  rm -rf "$dir"
  mkdir -p "$dir"
  chmod 700 "$dir"
  serial="$(ossl rand -hex 15 | tr 'a-f' 'A-F')"
  serial="5A$serial"
  # Recorded before it exists: whatever is interrupted later, the next rotation revokes it.
  echo "$serial" >> "$CA_DIR/issued"
  (
    umask 077
    printf '[client]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$dir/ext.cnf"
    ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$(native_path "$dir/client.key")"
    ossl req -new -key "$(native_path "$dir/client.key")" -subj "/O=IDENTIVYR lab/CN=$DISCOVERY_ROLE" -out "$(native_path "$dir/client.csr")"
    ossl x509 -req -in "$(native_path "$dir/client.csr")" -CA "$(native_path "$CA_DIR/ca.pem")" -CAkey "$(native_path "$CA_DIR/ca.key")" \
      -set_serial "0x$serial" -days 30 -sha256 -extfile "$(native_path "$dir/ext.cnf")" -extensions client -out "$(native_path "$dir/client.pem")"
    ossl pkcs8 -topk8 -nocrypt -in "$(native_path "$dir/client.key")" -outform DER -out "$(native_path "$dir/client.pk8")"
  )
  rm -f "$dir/client.csr" "$dir/ext.cnf"
}

# What the target answers to a login with the certificate in a directory: accepted, revoked or the error.
login_with() { # directory
  local out
  out="$(PROBE_DIR="$1" run_probe 2>&1 <<<'psql --no-psqlrc -X -qtA -d finance -c "select 1"' || true)"
  case "$out" in
    1) echo accepted ;;
    *"certificate revoked"*) echo revoked ;;
    *) tr '\n' ' ' <<<"$out" | cut -c1-200 ;;
  esac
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

cmd_accepts() { # directory: what the target answers to a copy of a credential, for example a kept old one
  require_target
  [[ -d "${1:-}" ]] || fail "usage: $0 accepts <directory with a copy of client.pem and client.key>"
  login_with "$1"
}

cmd_rotate() {
  # An interruption can leave the target in the middle of its restart.
  [[ ! -d "$SECRETS/old" ]] || compose up -d --wait --wait-timeout 180 >/dev/null 2>&1 || fail "the target of the interrupted rotation does not start"
  require_target
  [[ -s "$READ_PLANE_SECRETS_DIR/postgresql_client.pem" ]] || fail "the read plane has no certificate yet: run '$0 credential'"
  [[ "$(superuser_psql postgres -c 'show ssl_crl_file')" == /etc/idv/client.crl ]] || fail "this target was started without a revocation list: run '$0 bootstrap' first"
  local next="$SECRETS/next" old="$SECRETS/old" answer
  echo "rotate: if this stops before its last line, discovery can be refused: run '$0 rotate' again"
  record_serial "$PROBE_DIR/client.pem"
  if [[ -d "$old" ]]; then
    echo "rotate: a rotation was interrupted; it starts again, and what it had issued is revoked too"
  else
    rm -rf "$old.new"
    cp -Rp "$PROBE_DIR" "$old.new"
    mv "$old.new" "$old"
    answer="$(login_with "$old")"
    [[ "$answer" == accepted ]] || { forget_old; fail "the certificate in use is not accepted before the rotation: $answer"; }
    pass "control: the target accepts the certificate in use"
  fi
  issue_client "$next"
  answer="$(login_with "$next")"
  [[ "$answer" == accepted ]] || fail "the target does not accept the new certificate, nothing was replaced: $answer"
  replace_file "$next/client.key" "$PROBE_DIR/client.key"
  replace_file "$next/client.pk8" "$PROBE_DIR/client.pk8"
  replace_file "$next/client.pem" "$PROBE_DIR/client.pem"
  replace_file "$next/client.pk8" "$READ_PLANE_SECRETS_DIR/postgresql_client.pk8"
  replace_file "$next/client.pem" "$READ_PLANE_SECRETS_DIR/postgresql_client.pem"
  pass "new certificate given to the read plane"
  write_crl
  # A restart, not a reload with the sessions closed: a connection that was opened before and has not signed in
  # yet keeps the old list, and pg_stat_activity does not show it (rotation_sessions.py).
  compose restart target >/dev/null 2>&1 || fail "the target did not restart"
  compose up -d --wait --wait-timeout 180 >/dev/null 2>&1 || fail "the target is not ready after its restart"
  answer="$(login_with "$old")"
  [[ "$answer" == revoked ]] || fail "the target does not refuse the old certificate as revoked: $answer"
  pass "the target refuses the old certificate (revoked), and its restart closed every connection"
  # What the read plane holds, not this lab's own copy.
  replace_file "$READ_PLANE_SECRETS_DIR/postgresql_client.pem" "$next/client.pem"
  ossl pkcs8 -inform DER -nocrypt -in "$(native_path "$READ_PLANE_SECRETS_DIR/postgresql_client.pk8")" -out "$(native_path "$next/client.key")"
  answer="$(login_with "$next")"
  [[ "$answer" == accepted ]] || fail "the target does not accept what the read plane holds: $answer"
  rm -rf "$next"
  forget_old
  pass "certificate of $DISCOVERY_ROLE rotated: the read plane uses the new one at its next run"
}

write_hba() {
  # Exactly one kind of network login: the discovery identity, with a client certificate from the lab CA
  # (method cert: the certificate's CN must equal the role), over TLS, to the covered databases. The
  # superuser only through the Unix socket, as the same OS user. Anything else matches no line: rejected.
  cat > "$CONF_DIR/pg_hba.conf" <<EOF
# IDENTIVYR M1.3 PostgreSQL lab target (generated by postgresql-lab.sh)
# TYPE   DATABASE             USER            ADDRESS  METHOD
local    all                  postgres                 peer
hostssl  $COVERED_DATABASES   $DISCOVERY_ROLE all      cert
EOF
  # Public material only (server and CA certificates, pg_hba.conf), mounted read-only at /etc/idv: readable
  # by the server's own user (uid 70), whatever umask created it. The keys stay in .secrets.
  chmod 755 "$CONF_DIR"
  chmod 644 "$CONF_DIR/server.pem" "$CONF_DIR/ca.pem" "$CONF_DIR/client.crl" "$CONF_DIR/pg_hba.conf"
}

cmd_bootstrap() {
  build_image
  create_pki
  write_crl
  write_hba
  compose up -d --wait --wait-timeout 180 >/dev/null
  cmd_check_exposure
  pass "PostgreSQL target running on network $NETWORK as $TARGET_HOST ($(image))"
}

cmd_check_exposure() {
  local id
  id="$(compose ps -q target)"
  [[ -z "$(docker port "$id")" ]] || fail "the target publishes ports: $(docker port "$id")"
  [[ "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id")" == "$NETWORK " ]] \
    || fail "the target is attached to networks other than $NETWORK"
  [[ "$(superuser_psql postgres -c 'show ssl_min_protocol_version')" == TLSv1.3 ]] || fail "TLS 1.3 is not enforced"
  pass "target publishes no port; attached to $NETWORK only; TLS 1.3 minimum"
}

cmd_fixtures() {
  require_target
  [[ -f "$DATASET_DIR/manifest.json" ]] || fail "no synthetic dataset in $DATASET_DIR: run 'admin-plane.sh seed' first"
  # The export is deterministic: written every time, so the evaluation manifest always matches the dataset.
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-postgresql "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$FIXTURES_DIR")" --evaluation "$(native_path "$EVALUATION_DIR")" --force >/dev/null
  if [[ "$(superuser_psql postgres -c "select count(*) from pg_database where datname = 'finance'")" == 1 ]]; then
    pass "fixtures already applied; kept (evaluation manifest rewritten in $EVALUATION_DIR)"
    return
  fi
  superuser_psql postgres < "$FIXTURES_DIR/fixtures.sql" >/dev/null
  pass "fixtures applied: databases finance, analytics and outside_db (evaluation manifest kept apart in $EVALUATION_DIR)"
}

cmd_identity() {
  require_target
  superuser_psql postgres <<EOF >/dev/null
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$DISCOVERY_ROLE') THEN
    CREATE ROLE $DISCOVERY_ROLE LOGIN;
  END IF;
END \$\$;
ALTER ROLE $DISCOVERY_ROLE LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT
  CONNECTION LIMIT 4 PASSWORD NULL;
GRANT CONNECT ON DATABASE ${COVERED_DATABASES//,/, } TO $DISCOVERY_ROLE;
EOF
  local check
  check="$(superuser_psql postgres -c "select rolsuper::int + rolcreaterole::int + rolcreatedb::int + rolreplication::int
      + rolbypassrls::int + rolinherit::int + (rolpassword is not null)::int
      + (select count(*) from pg_auth_members where member = r.oid)::int from pg_authid r where rolname = '$DISCOVERY_ROLE'")"
  [[ "$check" == 0 ]] || fail "the discovery identity has an attribute, a password or a membership it must not have"
  pass "discovery identity $DISCOVERY_ROLE: no attribute, no password, no membership; CONNECT on $COVERED_DATABASES"
}

cmd_credential() {
  [[ -s "$PROBE_DIR/client.pk8" ]] || fail "no client certificate: run '$0 bootstrap' first"
  mkdir -p "$READ_PLANE_SECRETS_DIR"
  chmod 700 "$READ_PLANE_SECRETS_DIR"
  install -m 600 "$PROBE_DIR/client.pem" "$READ_PLANE_SECRETS_DIR/postgresql_client.pem"
  install -m 600 "$PROBE_DIR/client.pk8" "$READ_PLANE_SECRETS_DIR/postgresql_client.pk8"
  mkdir -p "$WORK"
  {
    echo "network=$NETWORK"
    echo "host=$TARGET_HOST"
    echo "ca-file=$(mixed_path "$CONF_DIR/ca.pem")"
    echo "databases=$COVERED_DATABASES"
    echo "schemas=$COVERED_SCHEMAS"
    echo "system-identifier=$(system_identifier)"
    echo "source-identity=$(source_identity)"
  } > "$WORK/connector.properties"
  pass "client certificate of $DISCOVERY_ROLE copied into the read plane's PostgreSQL credential directory"
}

system_identifier() {
  superuser_psql postgres -c 'select system_identifier from pg_control_system()'
}

# The source identity the connector reports: the system identifier and the OIDs of the covered databases
# in name order (ADR-040: a cluster and the lifetimes of its covered databases).
source_identity() {
  local oids
  oids="$(superuser_psql postgres -c "select string_agg(oid::text, '.' order by datname) from pg_database
      where datname = any (string_to_array('$COVERED_DATABASES', ','))")"
  echo "$(system_identifier):$oids"
}

# The denial probe: psql in a throwaway container on the lab network (same image), with the
# discovery identity's certificate, no capabilities, read-only root file system. It prints, for every
# statement, the SQLSTATE the target answered with.
run_probe() { # script on standard input
  MSYS_NO_PATHCONV=1 docker run --rm -i --network "$NETWORK" --read-only --tmpfs /tmp:rw,size=8m --cap-drop ALL \
    --security-opt no-new-privileges --memory 128m --cpus 0.5 --user "$(id -u):$(id -g)" \
    -v "$(native_path "$PROBE_DIR"):/in:ro" -v "$(native_path "$CONF_DIR/ca.pem"):/ca.pem:ro" \
    -e PGHOST="$TARGET_HOST" -e PGUSER="$DISCOVERY_ROLE" -e PGSSLMODE=verify-full -e PGSSLROOTCERT=/ca.pem \
    -e PGSSLCERT=/tmp/client.pem -e PGSSLKEY=/tmp/client.key -e PGCONNECT_TIMEOUT=10 \
    --entrypoint sh "$(image)" -c 'umask 077; cp /in/client.pem /in/client.key /tmp/ && exec sh -s'
}

expect() { # results-file label expected-sqlstate-prefix
  local got
  got="$(sed -n "s/^$2|//p" "$1" | head -n 1)"
  [[ -n "$got" ]] || fail "INCONCLUSIVE: no result for '$2'"
  [[ "$got" == "$3"* ]] || fail "DENIAL MISSING or INCONCLUSIVE: '$2' answered '$got', expected $3"
  if [[ "$got" == accepted ]]; then pass "control accepted: $2"; else pass "refused by the target ($got): $2"; fi
}

cmd_denials() {
  require_target
  [[ -s "$PROBE_DIR/client.key" ]] || fail "no client certificate: run '$0 bootstrap' first"
  local results="$WORK/denials.txt"
  mkdir -p "$WORK"
  run_probe > "$results" <<'PROBE'
# Each statement in its own session, autocommit (not read-only): what the target itself refuses.
try() { # label database sql
  out="$(psql --no-psqlrc -X -qtA -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -d "$2" -c "$3" 2>&1)" && { echo "$1|accepted"; return; }
  state="$(printf '%s\n' "$out" | sed -n 's/^.*ERROR:  *\([0-9A-Z]\{5\}\).*$/\1/p' | head -n 1)"
  [ -n "$state" ] || state="$(printf '%s\n' "$out" | grep -q 'no pg_hba.conf entry\|certificate authentication failed\|requires a valid client certificate' && echo 28000)"
  echo "$1|${state:-error: $(printf '%s' "$out" | head -c 160 | tr '\n|' '  ')}"
}
try "control: catalog read" finance "select count(*) from pg_catalog.pg_roles"
try "control: identity is not superuser" finance "select 1/(not rolsuper)::int from pg_roles where rolname = current_user"
try "data: select a dataset table" finance 'select * from payments."tbl-4" limit 1'
try "data: select a ledger table" finance "select * from ledger.entries limit 1"
try "data: select a view granted to PUBLIC" finance "select * from ledger.v_balances"
try "data: select the uncovered schema" finance "select * from restricted.salaries"
try "data: call a function" finance "select ledger.marker()"
try "write: insert" finance "insert into ledger.entries values (9, 'x', 1, 'x')"
try "write: create a table in public" finance "create table public.idv_probe (id int)"
try "write: create a schema" finance "create schema idv_probe"
try "write: create a temporary table" finance "create temporary table idv_probe (id int)"
try "write: create a database" finance "create database idv_probe"
try "write: create a role" finance "create role idv_probe"
try "credentials: read pg_authid" finance "select rolpassword from pg_authid"
try "credentials: read pg_user_mapping" finance "select umoptions from pg_user_mapping"
try "files: pg_read_file" finance "select pg_read_file('postgresql.conf')"
try "files: pg_ls_dir" finance "select pg_ls_dir('.')"
try "files: lo_import" finance "select lo_import('/etc/passwd')"
try "programs: COPY TO PROGRAM" finance "copy (select 1) to program 'true'"
try "settings: data_directory" finance "select current_setting('data_directory')"
try "escalation: ALTER ROLE CREATEDB" finance "alter role idv_discovery createdb"
try "escalation: grant itself a role" finance "grant idv_readers to idv_discovery"
try "escalation: SET ROLE to the owner" finance "set role idv_finance_owner"
try "escalation: grant itself a table privilege" finance "grant select on ledger.entries to idv_discovery"
try "escalation: change another role's password" finance "alter role idv_dba password 'idv-probe-not-a-secret'"
try "security: disable row-level security" finance "alter table ledger.entries disable row level security"
try "security: drop a policy" finance "drop policy p_readers on ledger.entries"
try "replication: start a replication slot" finance "select pg_create_logical_replication_slot('idv_probe', 'pgoutput')"
try "boundary: connect to outside_db" outside_db "select 1"
try "boundary: connect to postgres" postgres "select 1"
(export PGUSER=idv_finance_owner; try "login: the discovery certificate as another role" finance "select 1")
(export PGSSLCERT=/nonexistent PGSSLKEY=/nonexistent PGPASSWORD=idv-probe; try "login: password without a certificate" finance "select 1")
(export PGSSLMODE=disable; try "login: without TLS" finance "select 1")
# Other sessions' statements are hidden from it.
try "visibility: other sessions' statements" finance "select 1/(count(*) filter (where query <> '<insufficient privilege>' and usename <> current_user) = 0)::int from pg_stat_activity"
PROBE
  expect "$results" "control: catalog read" accepted
  expect "$results" "control: identity is not superuser" accepted
  expect "$results" "visibility: other sessions' statements" accepted
  local label
  while IFS= read -r label; do
    case "$label" in
      control:* | visibility:*) ;;
      boundary:* | login:*) expect "$results" "$label" 28 ;;
      *) expect "$results" "$label" 42501 ;;
    esac
  done < <(cut -d'|' -f1 "$results")
  # Recorded residual (not a denial): a role may change its own password. pg_hba.conf accepts no
  # password login, and the identity check below shows it holds no password.
  [[ "$(superuser_psql postgres -c "select rolpassword is null from pg_authid where rolname = '$DISCOVERY_ROLE'")" == t ]] \
    || fail "the discovery identity holds a password"
  pass "residual recorded: the identity may set its own password, which no pg_hba.conf line accepts; it holds none"
  rm -f "$results"
}

cmd_recreate_table() {
  require_target
  local name before after db
  name="$(superuser_psql finance -c "select relname from pg_class where relnamespace = 'payments'::regnamespace and relkind = 'r'
      order by length(relname), relname limit 1")"
  db="$(superuser_psql postgres -c "select oid from pg_database where datname = 'finance'")"
  before="$(superuser_psql finance -c "select oid from pg_class where oid = 'payments.\"$name\"'::regclass")"
  superuser_psql finance -c "set role idv_finance_owner; drop table payments.\"$name\";
      create table payments.\"$name\" (id bigint primary key, amount numeric(12, 2), note text)" >/dev/null
  after="$(superuser_psql finance -c "select oid from pg_class where oid = 'payments.\"$name\"'::regclass")"
  [[ -n "$after" && "$after" != "$before" ]] || fail "table payments.$name was not recreated with a new OID"
  echo "$name $db.$before $db.$after"
}

cmd_recreate_database() {
  require_target
  local before after
  before="$(superuser_psql postgres -c "select oid from pg_database where datname = 'analytics'")"
  superuser_psql postgres -c "drop database analytics with (force)" >/dev/null
  superuser_psql postgres -c "create database analytics owner idv_analytics_owner" >/dev/null
  superuser_psql postgres -c "revoke connect, temporary on database analytics from public" >/dev/null
  superuser_psql postgres -c "grant connect on database analytics to $DISCOVERY_ROLE" >/dev/null
  after="$(superuser_psql postgres -c "select oid from pg_database where datname = 'analytics'")"
  [[ -n "$after" && "$after" != "$before" ]] || fail "database analytics was not recreated with a new OID"
  echo "$before $after"
}

cmd_access() { # database on|off
  require_target
  [[ ",$COVERED_DATABASES," == *",$1,"* ]] || fail "$1 is not a covered database"
  case "$2" in
    on) superuser_psql postgres -c "grant connect on database $1 to $DISCOVERY_ROLE" >/dev/null ;;
    off) superuser_psql postgres -c "revoke connect on database $1 from $DISCOVERY_ROLE" >/dev/null ;;
    *) fail "access: on or off" ;;
  esac
  pass "CONNECT on $1 for $DISCOVERY_ROLE: $2"
}

cmd_login_roles() {
  require_target
  superuser_psql postgres -F $'\t' -c "select oid, rolcanlogin, rolname from pg_roles order by oid"
}

cmd_role_login() { # role on|off
  require_target
  [[ "$1" =~ ^idv_[a-z0-9_]+$ && "$1" != "$DISCOVERY_ROLE" ]] || fail "$1 is not a role of the fixtures"
  case "$2" in
    on) superuser_psql postgres -c "alter role $1 login" >/dev/null ;;
    off) superuser_psql postgres -c "alter role $1 nologin" >/dev/null ;;
    *) fail "role-login: on or off" ;;
  esac
  pass "LOGIN of $1: $2"
}

cmd_connections() { # none|usual
  require_target
  local limit
  case "${1:-}" in
    none) limit=0 ;;
    usual) limit=4 ;; # as the identity was created
    *) fail "usage: $0 connections none|usual" ;;
  esac
  superuser_psql postgres -c "alter role $DISCOVERY_ROLE connection limit $limit" >/dev/null
  pass "connections allowed to $DISCOVERY_ROLE: $1"
}

cmd_facts() {
  require_target
  echo "network $NETWORK"
  echo "system-identifier $(system_identifier)"
  echo "source-identity $(source_identity)"
}

cmd_status() {
  if ! container_running; then echo "PostgreSQL target: not running"; return; fi
  docker stats --no-stream --format '{{.Name}} memory {{.MemUsage}} cpu {{.CPUPerc}}' "$(compose ps -q target)"
}

cmd_teardown() {
  echo "Scope of 'teardown': Compose project $COMPOSE_PROJECT (container, volume, network $NETWORK), $SECRETS,"
  echo "  $WORK and the PostgreSQL files of $READ_PLANE_SECRETS_DIR. Nothing else."
  mkdir -p "$CONF_DIR" "$TARGET_SECRETS"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$SECRETS" "$WORK"
  rm -f "$READ_PLANE_SECRETS_DIR/postgresql_client.pem" "$READ_PLANE_SECRETS_DIR/postgresql_client.pk8"
  pass "PostgreSQL lab removed"
}

case "${1:-}" in
  bootstrap) cmd_bootstrap ;;
  fixtures) cmd_fixtures ;;
  identity) cmd_identity ;;
  credential) cmd_credential ;;
  rotate) cmd_rotate ;;
  accepts) cmd_accepts "${2:-}" ;;
  denials) cmd_denials ;;
  recreate-table) cmd_recreate_table ;;
  recreate-database) cmd_recreate_database ;;
  access) shift; cmd_access "$@" ;;
  login-roles) cmd_login_roles ;;
  role-login) shift; cmd_role_login "$@" ;;
  connections) cmd_connections "${2:-}" ;;
  facts) cmd_facts ;;
  exposure) require_target; cmd_check_exposure ;;
  status) cmd_status ;;
  teardown) cmd_teardown ;;
  *)
    sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
