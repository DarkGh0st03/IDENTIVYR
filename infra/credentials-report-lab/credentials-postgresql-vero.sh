#!/usr/bin/env bash
# Real-source laboratory for credentials-report on PostgreSQL. Starts a disposable postgres:N-alpine on loopback,
# creates roles whose rolvaliduntil covers every case (future, past, infinity, none) plus a NOLOGIN role, discovers
# them with the REAL connector as the unprivileged discovery role, puts the result through the real
# store/projection/loader (PublishedPostgresql), runs the SAME reader the command uses (CredentialsPostgresql), and
# compares password_expiry and can_login with pg_roles, in both directions. Disposable container, removed on exit.
# Needs Docker and a JDK 25 (JAVA_HOME). IDV_LAB_PREBUILT_IMAGES=1 skips rebuilding the projection store.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../backend" && pwd)"
NAME=idv-credreport-pg
VERSION="${IDV_PG_VERSION:-18}"

docker rm -f -v "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1::5432" --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$VERSION-alpine" \
  -c fsync=off -c synchronous_commit=off >/dev/null
trap 'docker rm -f -v "$NAME" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 60); do
  [ "$(docker logs "$NAME" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] && break
  sleep 1
done

export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS || true
CP="$(bash "$HERE/lab-classpath.sh")"
export IDV_PG_SERVERS="$VERSION=$(docker port "$NAME" 5432/tcp | head -1)"
cd "$BACKEND/apps/core-app"
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.postgresql.CredentialsPostgresqlReal | tee "$HERE/postgresql-real.txt"
