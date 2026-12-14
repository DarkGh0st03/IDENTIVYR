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
