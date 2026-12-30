#!/usr/bin/env bash
# Security check for credentials-report on a REAL source. Plant a known, unique password on a real Active Directory
# account, run the REAL connector + projection + reader (CredentialsDirectoryReal), and confirm the planted password
# appears in NONE of the three places the report is built from:
#   1. the facts the loader read back from the store (the projection) — dumped via IDV_FACTS_DUMP;
#   2. the reader's own output rows (what credentials-report would print);
#   3. the connector's log.
# This does NOT inspect the store's SQL tables directly, nor the credentials-report CLI command's stdout (the lab drives
# the connector and reader from its own program, not the command). Two positive controls guard against a broken search:
# a value that IS collected (sam_account_name) must be found in the facts, and the sentinel itself, written to a decoy
# file, must be found there — so "not found" elsewhere is a real absence, not a broken grep.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
CRED="${IDV_AD_CRED_DIR:-$REPO/.lab-data/identivyr-admin/active-directory}"
PW_FILE="${IDV_AD_PASSWORD_FILE:-$REPO/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password}"
OU="OU=cred-lab,DC=lab,DC=identivyr,DC=test"
HOST=dc1.lab.identivyr.test
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true' EXIT
DC=$(docker ps --filter "name=${IDV_AD_CONTAINER:-identivyr-admin-ad-dc}" -q | head -1)
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$DC")
USER=$(grep '^user=' "$CRED/connector.properties" | cut -d= -f2)
SID=$(grep '^domain-sid=' "$CRED/connector.properties" | cut -d= -f2)

# a unique, complex password planted on a real account (must meet the domain policy)
SENTINEL="Zq7!Vault-${RANDOM}${RANDOM}-SecretXy9"
docker exec -i "$DC" samba-tool user setpassword cl.normal --newpassword="$SENTINEL" >/dev/null
echo "planted sentinel password on cl.normal"

sed -i "/[[:space:]]$HOST\$/d" /etc/hosts 2>/dev/null || true
echo "$IP $HOST" >> /etc/hosts
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS || true
CP="$(bash "$HERE/lab-classpath.sh")"
OU_LC=$(echo "$OU" | tr 'A-Z' 'a-z')
cd "$REPO/backend/apps/core-app"
IDV_FACTS_DUMP="$WORK/facts.tsv" java --enable-native-access=ALL-UNNAMED -cp "$CP" \
  io.identivyr.access.directory.CredentialsDirectoryReal \
  "$HOST" "$USER" "$CRED/ca.pem" "$OU_LC" "$SID" "$PW_FILE" > "$WORK/reader-rows.tsv" 2> "$WORK/connector.log"

# decoy file that DOES contain the sentinel, to prove the search can detect the exact string
printf 'decoy line with the planted password: %s\n' "$SENTINEL" > "$WORK/decoy.txt"

RESULT="$HERE/secret-search-real.txt"
{
  echo "# credentials-report secret search on a real Active Directory source"
  echo "# Samba AD DC (lab image), $(date -u +%Y-%m-%dT%H:%MZ). A real password was planted on cl.normal."
  echo "# Searched: (1) the facts the loader read back from the store, (2) the reader's output rows, (3) the connector log."
  echo "# NOT searched: the store's SQL tables, or the credentials-report CLI command's stdout (the lab runs neither)."
  echo "facts read back from the store: $(wc -l < "$WORK/facts.tsv") rows; reader rows: $(grep -c . "$WORK/reader-rows.tsv"); connector log: $(wc -l < "$WORK/connector.log") lines"
  echo
  # positive control 1: a value we KNOW is collected must be found in the facts
  if grep -q 'cl.normal' "$WORK/facts.tsv"; then echo "positive control 1: sam_account_name 'cl.normal' IS in the facts (search reaches the facts)"; else echo "positive control 1 FAILED: expected 'cl.normal' in facts"; exit 1; fi
  # positive control 2: the sentinel itself, written to a decoy file, must be found (the exact string is detectable)
  if grep -qF "$SENTINEL" "$WORK/decoy.txt"; then echo "positive control 2: the exact sentinel IS found in a decoy file (the search can detect it)"; else echo "positive control 2 FAILED: sentinel not found in decoy"; exit 1; fi
  echo
  # the planted password must be nowhere the report is built from
  hits=0
  for f in "facts.tsv:the facts read back from the store" "reader-rows.tsv:the reader's output rows" "connector.log:the connector log"; do
    path="$WORK/${f%%:*}"; label="${f#*:}"
    if grep -qF "$SENTINEL" "$path"; then echo "LEAK: the planted password appears in $label"; hits=$((hits+1)); fi
  done
  echo
  if [ "$hits" -eq 0 ]; then
    echo "RESULT: the planted password appears in none of the facts read back from the store, the reader's rows, or the connector log."
  else
    echo "RESULT: LEAK — the planted password was found ($hits)."; exit 1
  fi
} | tee "$RESULT"
