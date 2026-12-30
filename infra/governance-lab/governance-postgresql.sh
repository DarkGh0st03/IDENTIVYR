#!/usr/bin/env bash
# G08 against real PostgreSQL servers (see GovernancePostgresqlReal). Starts one disposable postgres:N-alpine for each version on
# the loopback interface, and removes them on exit. Needs Docker and a JDK 25 (JAVA_HOME). Where the projection-store image is
# prebuilt, set IDV_LAB_PREBUILT_IMAGES=1.
#
#   IDV_PG_VERSIONS="16 17 18" governance-postgresql.sh [ROUNDS [SEED]]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
VERSIONS="${IDV_PG_VERSIONS:-18}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
OUT="$ROOT/backend/target/governance-lab"
export IDV_LAB_CLASSES="$OUT/privileged"

remove() { for v in $VERSIONS; do docker rm -f -v "idv-governance-pg-$v" >/dev/null 2>&1 || true; done; }
remove
trap remove EXIT
for v in $VERSIONS; do
  docker run -d --name "idv-governance-pg-$v" -p "127.0.0.1::5432" --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$v-alpine" \
    -c fsync=off -c synchronous_commit=off >/dev/null
done
servers=""
for v in $VERSIONS; do
  for _ in $(seq 60); do
    [ "$(docker logs "idv-governance-pg-$v" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] && break
    sleep 1
  done
  servers="$servers${servers:+,}$v=$(docker port "idv-governance-pg-$v" 5432/tcp | head -1)"
done
export IDV_PG_SERVERS="$servers"

CP="$(bash "$ROOT/infra/privileged-report-lab/lab-classpath.sh")"
mkdir -p "$OUT/classes"
"$JAVA_HOME/bin/javac" -nowarn -proc:none -d "$OUT/classes" -cp "$CP" "$HERE"/*.java
cd "$ROOT/backend/apps/core-app"
"$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED -cp "$OUT/classes:$CP" io.identivyr.access.postgresql.GovernancePostgresqlReal \
  "$ROOT/tools/governance/postgresql-approvals.sql" "${1:-60}" "${2:-20261226}"
