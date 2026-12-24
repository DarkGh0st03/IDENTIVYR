#!/bin/sh
# The executor's own database (ADR-053): roles, database, schema and client authentication, with the role
# separation of platform-db (ADR-035). Runs once, when the data volume is first initialized. The same script
# initializes the Testcontainers database of the executor's integration tests.
#
#   role                login  purpose
#   executor_owner      no     owns the database, the schema and every object
#   executor_migrator   yes    runs migrations; acts only through SET ROLE executor_owner
#   identivyr_executor  yes    the executor: only what the migrations grant it (no DELETE, no TRUNCATE, no DDL)
#
# The superuser can log in only through the Unix socket inside the container.
set -eu

secret() {
  value="$(tr -d '\r\n' < "/run/secrets/$1")"
  if [ -z "$value" ]; then
    echo "initdb: secret '$1' is missing or empty" >&2
    exit 1
  fi
  printf '%s' "$value"
}

migrator_password="$(secret executor_migrator_db_password)"
executor_password="$(secret executor_db_password)"

{
  printf '\set migrator_password %s\n' "$migrator_password"
  printf '\set executor_password %s\n' "$executor_password"
  cat <<'SQL'
\set ON_ERROR_STOP on
CREATE ROLE executor_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE executor_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 2 PASSWORD :'migrator_password';
GRANT executor_owner TO executor_migrator WITH INHERIT FALSE, SET TRUE;
CREATE ROLE identivyr_executor LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 5 PASSWORD :'executor_password';

CREATE DATABASE identivyr_executor OWNER executor_owner;
REVOKE ALL ON DATABASE identivyr_executor FROM PUBLIC;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE identivyr_executor TO executor_migrator, identivyr_executor;

-- Bounds for a stuck session, not a security limit (ADR-035).
ALTER ROLE identivyr_executor IN DATABASE identivyr_executor SET statement_timeout = '10s';
ALTER ROLE identivyr_executor IN DATABASE identivyr_executor SET lock_timeout = '5s';
ALTER ROLE identivyr_executor IN DATABASE identivyr_executor SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE identivyr_executor IN DATABASE identivyr_executor SET search_path = executor;

\connect identivyr_executor
DROP SCHEMA public;
CREATE SCHEMA executor AUTHORIZATION executor_owner;
REVOKE ALL ON SCHEMA executor FROM PUBLIC;
SQL
} | psql --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname postgres

cat > "$PGDATA/pg_hba.conf" <<'HBA'
# TYPE  DATABASE            USER                                  ADDRESS  METHOD
local   all                 postgres                                       peer
hostssl identivyr_executor  executor_migrator,identivyr_executor  all      scram-sha-256
host    all                 all                                   all      reject
local   all                 all                                            reject
HBA

# TLS only (SR-014), with a certificate that the clients of this database are given and no other. The key is copied
# because PostgreSQL wants one that only its own user can read.
install -m 600 /run/secrets/database_server_key "$PGDATA/server.key"
install -m 644 /run/secrets/database_server_certificate "$PGDATA/server.crt"
cat >> "$PGDATA/postgresql.conf" <<'CONF'
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
CONF
