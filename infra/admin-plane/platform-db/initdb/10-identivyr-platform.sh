#!/bin/sh
# Platform database of the IDENTIVYR core: roles, database, schema and client authentication.
#
# Runs once, when the data volume is first initialized (official postgres entrypoint). Passwords are
# read from /run/secrets and sent to psql on standard input only, never as command-line arguments.
# The same script initializes the Testcontainers database of the core's integration tests.
#
#   role                login  purpose
#   identivyr_owner     no     owns the identivyr database, schema and every schema object
#   identivyr_migrator  yes    runs Flyway migrations; acts only through SET ROLE identivyr_owner
#   identivyr_app       yes    core runtime: only the privileges the migrations grant it
#                              (ledger: SELECT and INSERT; no UPDATE, DELETE or TRUNCATE)
#
# No application role is a superuser, owns objects, or can create roles or databases. The superuser
# can log in only through the Unix socket inside the container (peer authentication); every TCP login
# other than the two roles above to the identivyr database is rejected (pg_hba.conf below).
# Decisions: docs/05-architecture-design/adr/ADR-035-platform-persistence-and-evidence-ledger.md
set -eu

secret() {
  value="$(tr -d '\r\n' < "/run/secrets/$1")"
  if [ -z "$value" ]; then
    echo "initdb: secret '$1' is missing or empty" >&2
    exit 1
  fi
  printf '%s' "$value"
}

migrator_password="$(secret identivyr_migrator_db_password)"
app_password="$(secret identivyr_app_db_password)"

{
  printf '\set migrator_password %s\n' "$migrator_password"
  printf '\set app_password %s\n' "$app_password"
  cat <<'SQL'
\set ON_ERROR_STOP on
CREATE ROLE identivyr_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- NOINHERIT: the migrator has no owner privileges until it runs SET ROLE identivyr_owner.
CREATE ROLE identivyr_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 2 PASSWORD :'migrator_password';
GRANT identivyr_owner TO identivyr_migrator WITH INHERIT FALSE, SET TRUE;
CREATE ROLE identivyr_app LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 20 PASSWORD :'app_password';

CREATE DATABASE identivyr OWNER identivyr_owner;

REVOKE ALL ON DATABASE identivyr FROM PUBLIC;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE identivyr TO identivyr_migrator, identivyr_app;

-- Session defaults that bound a stuck or buggy runtime session (statements, lock waits, idle
-- transactions). They are not a security limit: the role can override them with SET (ADR-035).
ALTER ROLE identivyr_app IN DATABASE identivyr SET statement_timeout = '10s';
ALTER ROLE identivyr_app IN DATABASE identivyr SET lock_timeout = '5s';
ALTER ROLE identivyr_app IN DATABASE identivyr SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE identivyr_app IN DATABASE identivyr SET search_path = identivyr;

\connect identivyr
DROP SCHEMA public;
CREATE SCHEMA identivyr AUTHORIZATION identivyr_owner;
REVOKE ALL ON SCHEMA identivyr FROM PUBLIC;
SQL
} | psql --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname postgres

# Client authentication, replacing the image default ("host all all all scram-sha-256"). Takes
# effect when the entrypoint restarts the server after initialization. First match wins.
cat > "$PGDATA/pg_hba.conf" <<'HBA'
# TYPE  DATABASE   USER                              ADDRESS  METHOD
# Administration: the superuser, through the Unix socket inside the container, as OS user postgres.
local   all        postgres                                   peer
# The IDENTIVYR core: migration and runtime roles, password (SCRAM) over TCP, identivyr database only.
hostssl identivyr  identivyr_migrator,identivyr_app  all      scram-sha-256
# Everything else, including the superuser over TCP, is rejected.
host    all        all                               all      reject
local   all        all                                        reject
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
