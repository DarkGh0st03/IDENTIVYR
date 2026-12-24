#!/bin/sh
# Database of the Approval Authority: roles, database, schema and client authentication (ADR-052 §7).
#
# A server of its own: whoever controls the core's database, or its server, reads and changes nothing here.
# Same rules as platform-db (ADR-035), with other roles. Runs once, when the data volume is first
# initialized; passwords are read from /run/secrets and sent to psql on standard input only. The same script
# initializes the database of the authority's integration tests.
#
#   role               login  purpose
#   approval_owner     no     owns the approval database, schema and every schema object
#   approval_migrator  yes    runs Flyway migrations; acts only through SET ROLE approval_owner
#   approval_app       yes    authority runtime: only the privileges the migrations grant it
set -eu

secret() {
  value="$(tr -d '\r\n' < "/run/secrets/$1")"
  if [ -z "$value" ]; then
    echo "initdb: secret '$1' is missing or empty" >&2
    exit 1
  fi
  printf '%s' "$value"
}

migrator_password="$(secret approval_migrator_db_password)"
app_password="$(secret approval_app_db_password)"

{
  printf '\set migrator_password %s\n' "$migrator_password"
  printf '\set app_password %s\n' "$app_password"
  cat <<'SQL'
\set ON_ERROR_STOP on
CREATE ROLE approval_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- NOINHERIT: the migrator has no owner privileges until it runs SET ROLE approval_owner.
CREATE ROLE approval_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 2 PASSWORD :'migrator_password';
GRANT approval_owner TO approval_migrator WITH INHERIT FALSE, SET TRUE;
CREATE ROLE approval_app LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 20 PASSWORD :'app_password';

CREATE DATABASE approval OWNER approval_owner;

REVOKE ALL ON DATABASE approval FROM PUBLIC;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE approval TO approval_migrator, approval_app;

-- Session defaults that bound a stuck or buggy runtime session (statements, lock waits, idle
-- transactions). They are not a security limit: the role can override them with SET (ADR-035).
ALTER ROLE approval_app IN DATABASE approval SET statement_timeout = '10s';
ALTER ROLE approval_app IN DATABASE approval SET lock_timeout = '5s';
ALTER ROLE approval_app IN DATABASE approval SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE approval_app IN DATABASE approval SET search_path = approval;

\connect approval
DROP SCHEMA public;
CREATE SCHEMA approval AUTHORIZATION approval_owner;
REVOKE ALL ON SCHEMA approval FROM PUBLIC;
SQL
} | psql --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname postgres

# Client authentication, replacing the image default ("host all all all scram-sha-256"). Takes
# effect when the entrypoint restarts the server after initialization. First match wins.
cat > "$PGDATA/pg_hba.conf" <<'HBA'
# TYPE  DATABASE   USER                              ADDRESS  METHOD
# Administration: the superuser, through the Unix socket inside the container, as OS user postgres.
local   all        postgres                                   peer
# The Approval Authority: migration and runtime roles, password (SCRAM) over TCP, approval database only.
hostssl approval   approval_migrator,approval_app    all      scram-sha-256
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
