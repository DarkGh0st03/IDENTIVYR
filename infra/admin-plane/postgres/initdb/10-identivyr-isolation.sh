#!/bin/sh
# Creates the Keycloak login role and database, with no access for anyone else.
#
# Runs once, when the data volume is first initialized (official postgres entrypoint). The password
# is read from /run/secrets and sent to psql on standard input only, never as a command-line argument.
#
#   role            database    used by
#   keycloak        keycloak    admin Keycloak
#
# The identivyr database and identivyr_core role reserved here in M0.2 were retired in M0.3: the core
# uses the separate platform database (platform-db; ADR-033 amendment, ADR-035). Keycloak's database
# server serves Keycloak only.
#
# PUBLIC loses CONNECT on every database, so a role can reach only the database it owns. The
# superuser is used for administration only and by no application.
set -eu

secret() {
  value="$(tr -d '\r\n' < "/run/secrets/$1")"
  if [ -z "$value" ]; then
    echo "initdb: secret '$1' is missing or empty" >&2
    exit 1
  fi
  printf '%s' "$value"
}

kc_password="$(secret keycloak_db_password)"

{
  printf '\set kc_password %s\n' "$kc_password"
  cat <<'SQL'
\set ON_ERROR_STOP on
CREATE ROLE keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'kc_password';

CREATE DATABASE keycloak OWNER keycloak;

REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE template1 FROM PUBLIC;
SQL
} | psql --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname postgres

# Client authentication, replacing the image default ("host all all all scram-sha-256"). Takes effect when the entrypoint
# restarts the server after initialization. First match wins.
cat > "$PGDATA/pg_hba.conf" <<'HBA'
# TYPE  DATABASE  USER      ADDRESS  METHOD
# Administration: the superuser, through the Unix socket inside the container, as OS user postgres.
local   all       postgres           peer
# Keycloak: password (SCRAM) over TCP with TLS, its own database only.
hostssl keycloak  keycloak  all      scram-sha-256
# Everything else, including the superuser over TCP, is rejected.
host    all       all       all      reject
local   all       all                reject
HBA

# TLS only (SR-014, ADR-064), with a certificate that Keycloak is given and no other. The key is copied because PostgreSQL
# wants one that only its own user can read.
install -m 600 /run/secrets/database_server_key "$PGDATA/server.key"
install -m 644 /run/secrets/database_server_certificate "$PGDATA/server.crt"
cat >> "$PGDATA/postgresql.conf" <<'CONF'
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
CONF
