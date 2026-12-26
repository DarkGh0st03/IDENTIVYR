#!/usr/bin/env bash
# Unusual members of Active Directory groups, on the laboratory's domain controller (see UnusualMembersReal). First:
#   infra/active-directory-lab/ad-lab.sh bootstrap && ... identity && ... credential
# Needs Docker, a JDK 25 (JAVA_HOME) and write access to /etc/hosts, where the controller's certificate name is added and removed
# again on exit.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
CREDENTIAL="${IDV_AD_CONNECTOR:-$ROOT/.lab-data/identivyr-admin/active-directory/connector.properties}"
PASSWORD="${IDV_AD_PASSWORD_FILE:-$ROOT/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password}"
CONTAINER="${IDV_AD_CONTAINER:-identivyr-admin-ad-dc-1}"
HOST="$(sed -n 's/^host=//p' "$CREDENTIAL")"
WORK="$(mktemp -d)"

forget() { sed "/[[:space:]]$HOST\$/d" /etc/hosts > "$WORK/hosts" && cat "$WORK/hosts" > /etc/hosts; }
finish() {
  docker exec -i "$CONTAINER" python3 - clear < "$HERE/unusual_members.py" || true
  forget
  rm -rf "$WORK"
}
trap finish EXIT
docker exec -i "$CONTAINER" python3 - < "$HERE/unusual_members.py" > "$WORK/stored"
forget
echo "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER") $HOST" >> /etc/hosts

cd "$ROOT/backend"
./mvnw -q -DskipTests test-compile dependency:build-classpath -Dmdep.includeScope=test -Dmdep.outputFile="$WORK/classpath" -pl apps/read-plane-app -am >&2
CP="$WORK:$ROOT/backend/apps/read-plane-app/target/classes:$(cat "$WORK/classpath")"
"$JAVA_HOME/bin/javac" -nowarn -proc:none -d "$WORK" -cp "$CP" "$HERE/UnusualMembersReal.java"
"$JAVA_HOME/bin/java" -cp "$CP" io.identivyr.app.readplane.connector.activedirectory.UnusualMembersReal "$CREDENTIAL" "$PASSWORD" "$WORK/stored"
