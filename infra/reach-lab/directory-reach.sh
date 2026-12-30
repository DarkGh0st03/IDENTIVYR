#!/usr/bin/env bash
# What each account, computer and group of a real directory reaches (FR-049), compared with what the domain controller stores and computes.
#
#   directory-reach.sh        compare in five states of the directory, and with one line of every list taken away, which has to fail
#
# Needs the disposable Samba controller of ../active-directory-lab, made as the same IDV_LAB_PROJECT:
#   admin-plane.sh seed && ad-lab.sh bootstrap && ad-lab.sh fixtures && ad-lab.sh identity && ad-lab.sh credential
#   ad-lab.sh membership fixtures && ad-lab.sh membership generated SEED ACCOUNTS GROUPS
# and a JDK 25 in JAVA_HOME. It writes one line in /etc/hosts for the name in the controller's certificate, and removes it.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LAB="$REPO/infra/active-directory-lab/ad-lab.sh"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
HOST=dc1.lab.identivyr.test
WORK="$(mktemp -d)"
hosts() { sed "/[[:space:]]$HOST\$/d" /etc/hosts > "$WORK/hosts" && cat "$WORK/hosts" > /etc/hosts; }
trap 'hosts; rm -rf "$WORK"' EXIT

CP="$(bash "$REPO/infra/privileged-report-lab/lab-classpath.sh")"
javac -nowarn -proc:none -d "$WORK" -cp "$CP" "$HERE"/DirectoryReachReal.java
hosts
docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}} $HOST" "$(docker ps -q --filter "name=$PROJECT-ad-dc")" >> /etc/hosts
value() { grep "^$1=" "$REPO/.lab-data/$PROJECT/active-directory/connector.properties" | cut -d= -f2-; }

compare() { # state [option]
  bash "$LAB" membership dump > "$WORK/dump.json"
  (cd "$REPO/backend/apps/core-app" && java --enable-native-access=ALL-UNNAMED -cp "$WORK:$CP" io.identivyr.access.directory.DirectoryReachReal "$HOST" \
    "$(value user)" "$(value ca-file)" "$(value base-dns)" "$(value domain-sid)" \
    "$REPO/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password") > "$WORK/lists.tsv"
  python3 -I "$HERE/directory_reach.py" "$WORK/dump.json" "$WORK/lists.tsv" "$@"
}

compare "everything readable"
if python3 -I "$HERE/directory_reach.py" "$WORK/dump.json" "$WORK/lists.tsv" "one line taken away" --drop-a-line > "$WORK/control"; then
  echo "FAIL: a missing line was not noticed" >&2; exit 1
fi
echo "control: one line of every list taken away, $(grep '^differences' "$WORK/control")"
bash "$LAB" membership hidden
compare "the members of one group are not readable"
bash "$LAB" membership shown
bash "$LAB" membership foreign
compare "a foreign principal and a contact in a group"
bash "$LAB" membership no-foreign
bash "$LAB" membership outside
compare "a group of the subtree holds one from outside it"
bash "$LAB" membership closed
compare "an organizational unit and a primary group are not readable"
