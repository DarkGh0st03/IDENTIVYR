#!/usr/bin/env bash
# Builds the Java classpath for the privileged-report real-source laboratory and prints it on stdout.
# Mirrors infra/postgresql-lab/privileges/privileges.sh: compiles the core-app and read-plane-app modules, resolves
# their test-scope classpath, then compiles this folder's own .java and the PostgreSQL differential helper
# (infra/postgresql-lab/privileges) on top. All progress goes to stderr; the classpath is the only thing on stdout,
# so a caller can write  CP="$(lab-classpath.sh)".
#
# Honours JAVA_HOME (defaults to a JDK 25 if unset) and IDV_LAB_CLASSES (where to put the compiled lab classes).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../backend" && pwd)"
PRIV="$(cd "$HERE/../postgresql-lab/privileges" && pwd)"
OUT="${IDV_LAB_CLASSES:-$BACKEND/target/privileged-report-lab}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"

mkdir -p "$OUT"
echo '<configuration><root level="WARN"/></configuration>' > "$OUT/logback-test.xml"
( cd "$BACKEND" && ./mvnw -q -DskipTests test-compile dependency:build-classpath -Dmdep.includeScope=test \
    -Dmdep.outputFile=target/privileged-report-lab-cp.txt -pl apps/core-app,apps/read-plane-app -am ) >&2
CP="$OUT:$BACKEND/modules/access/target/test-classes"
for app in core-app read-plane-app; do
  CP="$CP:$BACKEND/apps/$app/target/classes:$BACKEND/apps/$app/target/test-classes:$(cat "$BACKEND/apps/$app/target/privileged-report-lab-cp.txt")"
done
javac -nowarn -proc:none -d "$OUT" -cp "$CP" "$PRIV"/*.java "$HERE"/*.java >&2
echo "$CP"
