#!/usr/bin/env bash
# Real-source laboratory for privileged-report on PostgreSQL. Starts a disposable postgres:N-alpine on the loopback
# interface, builds roles that exercise all eight PostgreSQL criteria and their opposites, discovers them with the
# REAL connector as the unprivileged discovery role, puts the result through the real store/projection/loader
# (PublishedPostgresql), runs the SAME reader the command uses (PostgresqlPrivileges), and compares each
# (role, criterion) with what the server itself answers (pg_roles, pg_has_role for USAGE and SET toward any powerful
# role, pg_auth_members.admin_option). Prints the per-criterion tally and fails on any disagreement, or if the report
# names a criterion it does not compare. Disposable container only (loopback, trust auth, synthetic data); removed on
# exit. Needs Docker and a JDK 25 (JAVA_HOME). In an environment with the projection-store image prebuilt, set
# IDV_LAB_PREBUILT_IMAGES=1 so the store is not rebuilt.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../backend" && pwd)"
NAME=idv-privreport-pg
VERSION="${IDV_PG_VERSION:-18}"

docker rm -f -v "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1::5432" --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$VERSION-alpine" \
  -c fsync=off -c synchronous_commit=off >/dev/null
trap 'docker rm -f -v "$NAME" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 60); do
  [ "$(docker logs "$NAME" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] && break
  sleep 1
done

CP="$(bash "$HERE/lab-classpath.sh")"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
export IDV_PG_SERVERS="$VERSION=$(docker port "$NAME" 5432/tcp | head -1)"
cd "$BACKEND/apps/core-app"
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.postgresql.PrivilegedPostgresqlReal
