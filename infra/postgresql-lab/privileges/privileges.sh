#!/usr/bin/env bash
# IDENTIVYR M2-6: compares the PostgreSQL privilege evaluator with real servers. Disposable containers only.
#
#   privileges.sh requests                    try every privilege on every kind of relation, and write requests.tsv
#   privileges.sh golden                      discover the cluster of the golden cases, and write the fixtures of the tests
#   privileges.sh samples SEED N PUBLISHED    compare N random configurations on every server; the first PUBLISHED of them also
#                                             through the real observation store, the projection and the loader
#   privileges.sh rows-golden                 run the cases about rows (M2-7), and write their fixture
#   privileges.sh logins                      try every way in which a login is refused, with and without a password (M2-7)
#   privileges.sh rows SEED N PUBLISHED       the same as samples, for questions about rows: every statement run by the role (M2-7)
#   privileges.sh steps-by-hand               make the steps of the cases about potential access (M2-10), and compare
#   privileges.sh steps SEED N [PUBLISHED]    the same on N random configurations of every server: every step of every role is tried; the first
#                                             PUBLISHED of them are also stored, loaded and asked as the access API asks (M2-11-b)
#   privileges.sh reach SEED N                what a role reaches on N random configurations of every server, compared with has_*_privilege of
#                                             every privilege on every object (FR-049)
#   privileges.sh chains SEED N               the roles that a role can become step by step, on N random configurations of every server: every
#                                             step of every role that is reached is tried, and every chain is made statement by statement (FR-048)
#   privileges.sh row-answers SEED N FILE     what every role can do with rows on N random configurations of every server, and on 7 with settings of roles, into FILE (FR-046)
#   privileges.sh row-answers-ask FILE REPORT [N]   ask the access API the same over HTTP, and compare; needs no server of PostgreSQL but the core's
#   privileges.sh down                        remove the servers
#
# Needs Docker, JDK 25 and the images below; the project is compiled first. The servers listen on 127.0.0.1 only, have no
# password, hold synthetic data and are removed by "down". No other server is ever touched: the program refuses an address that
# is not the loopback interface and a server with a database that is not its own.
# Environment: IDV_PG_VERSIONS (default "16 17 18 19"), IDV_PG_REPORT (default target/postgresql-differential.tsv under backend),
#   IDV_PG_DROP_A_LINE (with reach and chains: the last line of every list is taken away, and the comparison has to fail),
#   IDV_PG_CLASSES (a directory of changed classes that go first; what was compiled before is then used as it is).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../../backend" && pwd)"
VERSIONS="${IDV_PG_VERSIONS:-16 17 18 19}"
PREFIX=idv-m2-6-pg
OUT="$BACKEND/target/privileges"
FIXTURES="$BACKEND/modules/access/src/test/resources/io/identivyr/access/postgresql"
REPORT="${IDV_PG_REPORT:-$BACKEND/target/postgresql-differential.tsv}"

if [ "${1:-}" = down ]; then
  for v in $VERSIONS; do docker rm -f -v "$PREFIX$v" >/dev/null 2>&1 || true; done
  exit 0
fi
case "${1:-}" in requests | golden | samples | rows-golden | logins | rows | steps | steps-by-hand | reach | chains | row-answers | row-answers-ask) ;; *) sed -n '2,30p' "$0" >&2; exit 2 ;; esac

SERVERS=
[ "$1" != row-answers-ask ] || VERSIONS=
for v in $VERSIONS; do
  if [ -z "$(docker ps -q --filter "name=^$PREFIX$v\$")" ]; then
    docker rm -f -v "$PREFIX$v" >/dev/null 2>&1 || true
    docker run -d --name "$PREFIX$v" -p "127.0.0.1::5432" --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$v-alpine" \
      -c fsync=off -c synchronous_commit=off -c full_page_writes=off >/dev/null
  fi
  SERVERS="$SERVERS,$v=$(docker port "$PREFIX$v" 5432/tcp | head -1)"
done
for v in $VERSIONS; do
  for _ in $(seq 60); do
    # The server that initializes the data directory logs this line once, and the real one again.
    [ "$(docker logs "$PREFIX$v" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] && break
    sleep 1
  done
done

mkdir -p "$OUT"
echo '<configuration><root level="WARN"/></configuration>' > "$OUT/logback-test.xml"
if [ -z "${IDV_PG_CLASSES:-}" ]; then
(cd "$BACKEND" && ./mvnw -q -DskipTests test-compile dependency:build-classpath -Dmdep.includeScope=test \
  -Dmdep.outputFile=target/privileges-classpath.txt -pl apps/core-app,apps/read-plane-app -am)
fi
CP="$OUT:$BACKEND/modules/access/target/test-classes"
for app in core-app read-plane-app; do
  CP="$CP:$BACKEND/apps/$app/target/classes:$BACKEND/apps/$app/target/test-classes:$(cat "$BACKEND/apps/$app/target/privileges-classpath.txt")"
done
javac -nowarn -proc:none -d "$OUT" -cp "$CP" "$HERE"/*.java

[ -z "${IDV_PG_CLASSES:-}" ] || CP="$IDV_PG_CLASSES:$CP"

export IDV_PG_SERVERS="${SERVERS#,}"
RUN=(java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.postgresql.PostgresqlDifferential)
[ "$1" != row-answers-ask ] || { FILE="$(realpath "${2:?the samples}")" TO="$(realpath "${3:?the report}")"; }
cd "$BACKEND/apps/core-app"
case "$1" in
  requests) "${RUN[@]}" requests "$HERE" "$FIXTURES" ;;
  golden) "${RUN[@]}" golden "$HERE" "$FIXTURES" ;;
  rows-golden | logins) "${RUN[@]}" "$1" "$HERE" "$FIXTURES" ;;
  row-answers) "${RUN[@]}" "$1" "$HERE" "${2:?seed}" "${3:?number of samples}" "$(realpath "${4:?where to}")" ;;
  row-answers-ask) java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.app.core.projection.RowAnswersOverHttp "$FILE" "$TO" "${4:-1000000}" ;;
  steps-by-hand) "${RUN[@]}" "$1" "$HERE" ;;
  steps) "${RUN[@]}" "$1" "$FIXTURES" "${2:?seed}" "${3:?number of samples}" "${4:-0}" "$REPORT" ;;
  reach | chains) "${RUN[@]}" "$1" "$FIXTURES" "${2:?seed}" "${3:?number of samples}" "$REPORT" ;;
  samples | rows) "${RUN[@]}" "$1" "$FIXTURES" "${2:?seed}" "${3:?number of samples}" "${4:?how many of them published}" "$REPORT" ;;
esac
