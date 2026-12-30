#!/usr/bin/env bash
# The approved members of G04 against a real Samba domain controller (see GovernanceDirectoryReal). Needs the laboratory of the controller:
#   infra/active-directory-lab/ad-lab.sh bootstrap && ... identity && ... credential      (and teardown afterwards)
# Needs Docker, a JDK 25 (JAVA_HOME) and write access to /etc/hosts, where the certificate name of the controller is added and
# removed again on exit. Where the images are prebuilt, set IDV_LAB_PREBUILT_IMAGES=1.
#
#   governance-directory.sh [ROUNDS [SEED]]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
OUT="$ROOT/backend/target/governance-lab"
export IDV_LAB_CLASSES="$OUT/privileged"
CREDENTIAL="$ROOT/.lab-data/identivyr-admin/active-directory/connector.properties"
PASSWORD="$ROOT/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password"
CONTAINER="${IDV_AD_CONTAINER:-identivyr-admin-ad-dc-1}"
HOST="$(sed -n 's/^host=//p' "$CREDENTIAL")"

forget() { sed "/[[:space:]]$HOST\$/d" /etc/hosts > "$OUT/hosts" && cat "$OUT/hosts" > /etc/hosts; }
mkdir -p "$OUT/classes"
forget
trap forget EXIT
echo "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER") $HOST" >> /etc/hosts

CP="$(bash "$ROOT/infra/privileged-report-lab/lab-classpath.sh")"
"$JAVA_HOME/bin/javac" -nowarn -proc:none -d "$OUT/classes" -cp "$CP" "$HERE"/*.java
cd "$ROOT/backend/apps/core-app"
"$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED -cp "$OUT/classes:$CP" io.identivyr.access.directory.GovernanceDirectoryReal \
  "$CONTAINER" "$CREDENTIAL" "$PASSWORD" "${1:-20}" "${2:-20261226}"
