#!/usr/bin/env bash
# Real-source laboratory for privileged-report on Active Directory. Assumes a real Samba AD domain controller is
# already up (see the README: infra/active-directory-lab/ad-lab.sh bootstrap/identity/credential) with a declared
# privileged group (default PrivAdmins: direct members alice,bob and nested group Operators with carol,dave; eve is
# not a member; frank is a member only by primary group). This runs the REAL connector + projection + reader through
# PrivilegedDirectoryReal, then compares its ad-member subjects with the DC's own transitive membership
# (LDAP_MATCHING_RULE_IN_CHAIN unioned with primaryGroupID). Appends one line to /etc/hosts to resolve the DC's
# certificate name (needs write access there).
#
# Environment:
#   IDV_AD_CONTAINER   docker name filter for the DC. Default identivyr-admin-ad-dc.
#   IDV_AD_CRED_DIR    where ad-lab.sh wrote the connector credentials. Default <repo>/.lab-data/identivyr-admin/active-directory.
#   IDV_AD_PASSWORD_FILE  the connector password file ad-lab.sh generated.
#   IDV_AD_BASE        the base DN of the sample OU. Default OU=idv-sample-bank,DC=lab,DC=identivyr,DC=test.
#   IDV_AD_GROUP       the declared privileged group's sAMAccountName. Default PrivAdmins.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
CRED="${IDV_AD_CRED_DIR:-$REPO/.lab-data/identivyr-admin/active-directory}"
PW_FILE="${IDV_AD_PASSWORD_FILE:-$REPO/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password}"
BASE="${IDV_AD_BASE:-OU=idv-sample-bank,DC=lab,DC=identivyr,DC=test}"
GROUP="${IDV_AD_GROUP:-PrivAdmins}"
HOST=dc1.lab.identivyr.test
CP="$(bash "$HERE/lab-classpath.sh")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true' EXIT

DC=$(docker ps --filter "name=${IDV_AD_CONTAINER:-identivyr-admin-ad-dc}" -q | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$DC")
USER=$(grep '^user=' "$CRED/connector.properties" | cut -d= -f2)
SID=$(grep '^domain-sid=' "$CRED/connector.properties" | cut -d= -f2)

# resolve the DC's certificate name to its CURRENT address on the lab bridge (the host can reach the container IP).
# Any earlier entry for this name is dropped first (the DC's address changes between runs), and the EXIT trap removes
# the entry again at the end, so nothing stale is left in /etc/hosts.
sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true
echo "$IP $HOST" >> /etc/hosts

# ground truth: transitive user/computer/group members of the group, from the DC itself. IN_CHAIN walks the "member"
# attribute only, so it does NOT see a member whose tie is the primary group; the report does, so the ground truth
# adds, by the group's RID, every object whose primaryGroupID points at this group (as the DC's token would).
GDN="CN=$GROUP,$BASE"
echo "# privileged-report vs the domain controller's own membership (LDAP_MATCHING_RULE_IN_CHAIN + primaryGroupID)"
by_member=$(docker exec "$DC" ldbsearch -H /var/lib/samba/private/sam.ldb \
  "(&(objectClass=*)(memberOf:1.2.840.113556.1.4.1941:=$GDN))" sAMAccountName 2>/dev/null \
  | grep -i '^sAMAccountName:' | cut -d' ' -f2- | tr 'A-Z' 'a-z' | sort -u)
GSID=$(docker exec "$DC" samba-tool group show "$GROUP" --attributes=objectSid 2>/dev/null | grep -i '^objectSid:' | awk '{print $2}')
GRID=${GSID##*-}
by_primary=$(docker exec "$DC" ldbsearch -H /var/lib/samba/private/sam.ldb \
  "(primaryGroupID=$GRID)" sAMAccountName 2>/dev/null \
  | grep -i '^sAMAccountName:' | cut -d' ' -f2- | tr 'A-Z' 'a-z' | sort -u)
truth_raw=$(printf '%s\n%s\n' "$by_member" "$by_primary" | grep -v '^$' | sort -u)
echo "server members by 'member' (IN_CHAIN): $(echo $by_member | tr '\n' ' ')"
echo "server members by primaryGroupID=$GRID: $(echo $by_primary | tr '\n' ' ')"
echo "server members (union): $(echo $truth_raw | tr '\n' ' ')"

# run the real connector + projection + reader.
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
cd "$REPO/backend/apps/core-app"
BASE_LC=$(echo "$BASE" | tr 'A-Z' 'a-z')
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.directory.PrivilegedDirectoryReal \
  "$HOST" "$USER" "$CRED/ca.pem" "$BASE_LC" "$SID" "$PW_FILE" "$GROUP" > "$WORK/report.tsv" 2> "$WORK/report.err"
cat "$WORK/report.err"
said=$(cut -f1 "$WORK/report.tsv" | tr 'A-Z' 'a-z' | sort -u)
echo "report ad-member subjects: $(echo $said | tr '\n' ' ')"

# compare both directions (the group itself is not a member of itself; nested group Operators IS a member -> a row).
onlyreport=$(comm -23 <(echo "$said") <(echo "$truth_raw") | tr '\n' ' ')
onlyserver=$(comm -13 <(echo "$said") <(echo "$truth_raw") | tr '\n' ' ')
echo
[ -n "$onlyreport" ] && echo "only in report: $onlyreport"
[ -n "$onlyserver" ] && echo "only in server: $onlyserver"
if [ -z "$onlyreport$onlyserver" ]; then
  echo "RESULT: the ad-member rows match the domain controller's transitive membership, both directions."
else
  echo "RESULT: disagreement."; exit 1
fi
