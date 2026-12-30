#!/usr/bin/env bash
# The neighbours that the graph view finds, against a real source, from both ends of every relationship (UIR-005).
#
#   neighbours.sh kubernetes DIRECTORY PORT KUBECTL   an API server of infra/kubernetes-lab/apiserver-lab.sh (up VERSION PORT DIRECTORY)
#   neighbours.sh postgresql [VERSION]                starts and removes its own server, on the loopback interface
#   neighbours.sh directory                           the domain controller of infra/active-directory-lab/ad-lab.sh, after
#                                                     bootstrap, identity, credential and the membership steps
#
# The connector reads as the discovery identity; what the source has is read apart, by its administrator. Exit status 0 when
# both agree. Needs Docker and a JDK 25 (JAVA_HOME). IDV_LAB_PREBUILT_IMAGES=1 uses the images that are already built.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
export IDV_LAB_CLASSES="${IDV_LAB_CLASSES:-$REPO/backend/target/identity-graph-lab}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
WORK="$(mktemp -d)"
SERVER=""
HOST=""
finish() {
  [[ -z "$SERVER" ]] || docker rm -f -v "$SERVER" >/dev/null 2>&1 || true
  [[ -z "$HOST" ]] || { grep -v "[[:space:]]$HOST\$" /etc/hosts >"$WORK/hosts" || true; cat "$WORK/hosts" >/etc/hosts; }
  rm -rf "$WORK"
}
trap finish EXIT

neighbours() { # arguments of NeighboursReal
  local cp
  cp="$(bash "$HERE/../privileged-report-lab/lab-classpath.sh")"
  "$JAVA_HOME/bin/javac" -nowarn -proc:none -d "$IDV_LAB_CLASSES" -cp "$cp" "$HERE/NeighboursReal.java" >&2
  (cd "$REPO/backend/apps/core-app" && "$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED -cp "$cp" \
    io.identivyr.app.core.projection.NeighboursReal "$@") >"$WORK/neighbours.tsv"
}

kubernetes() { # directory port kubectl
  k() { "$kubectl" --kubeconfig "$1/admin.conf" "${@:2}"; }
  local directory="$1" port="$2" kubectl="$3"
  # A binding may name what does not exist, but its namespace must be there first.
  k "$directory" apply -f "$HERE/kubernetes.yaml" >/dev/null
  for n in $(seq 1 30); do
    k "$directory" create clusterrolebinding "idv-graph-$n" --clusterrole=view --serviceaccount=app:busy --dry-run=client -o json
  done | k "$directory" apply -f - >/dev/null
  sleep 3 # the controllers finish the default accounts and the aggregated roles
  (umask 077; k "$directory" -n app create token discovery --duration=30m >"$WORK/token")
  neighbours kubernetes "https://127.0.0.1:$port" "$directory/pki/ca.crt" "$WORK/token" app,data
  python3 "$HERE/kubernetes_edges.py" "$kubectl" "$directory/admin.conf" app data >"$WORK/edges.tsv"
  k "$directory" version -o json | grep gitVersion | tail -1
}

postgresql() { # version
  local sql
  SERVER="idv-identity-graph-pg-$$"
  docker run -d --name "$SERVER" -p 127.0.0.1::5432 --memory 1g -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$1-alpine" >/dev/null
  for _ in $(seq 60); do
    [[ "$(docker logs "$SERVER" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ]] && break
    sleep 1
  done
  sql() { docker exec -i "$SERVER" psql -X -q -v ON_ERROR_STOP=1 -U postgres "$@"; }
  sql -c 'CREATE ROLE idv_graph_discovery LOGIN NOINHERIT' -c 'CREATE DATABASE idv_graph'
  sql -d idv_graph <"$HERE/postgresql.sql"
  neighbours postgresql "$(docker port "$SERVER" 5432/tcp | head -1)" idv_graph_discovery idv_graph idv_graph.a,idv_graph.b
  sql -d idv_graph -A -t -F $'\t' <"$HERE/postgresql_edges.sql" >"$WORK/edges.tsv"
  sql -A -t -c 'SHOW server_version'
}

directory() {
  local project="${IDV_LAB_PROJECT:-identivyr-admin}" dc base
  local settings="$REPO/.lab-data/$project/active-directory"
  setting() { sed -n "s/^$1=//p" "$settings/connector.properties"; }
  dc="$(docker ps --filter "name=$project-ad-dc" -q | head -1)"
  base="ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test"
  HOST=dc1.lab.identivyr.test
  grep -v "[[:space:]]$HOST\$" /etc/hosts >"$WORK/hosts"
  { cat "$WORK/hosts"; echo "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$dc") $HOST"; } >"$WORK/hosts.new"
  cat "$WORK/hosts.new" >/etc/hosts
  neighbours directory "$HOST" "$(setting user)" "$settings/ca.pem" "$base" "$(setting domain-sid)" \
    "${IDV_AD_PASSWORD_FILE:-$REPO/infra/admin-plane/.secrets/read-plane-active-directory/active_directory_password}"
  docker exec -i "$dc" python3 - "$base" <"$HERE/directory_edges.py" >"$WORK/edges.tsv"
  docker exec "$dc" samba --version
}

case "${1:-}" in
  kubernetes) [[ $# == 4 ]] || { sed -n '2,11p' "$0"; exit 2; }; kubernetes "$2" "$3" "$4" ;;
  postgresql) postgresql "${2:-18}" ;;
  directory) directory ;;
  *) sed -n '2,11p' "$0"; exit 2 ;;
esac
[[ -z "${IDV_GRAPH_KEEP:-}" ]] || cp "$WORK"/{edges,neighbours}.tsv "$IDV_GRAPH_KEEP/"
python3 "$HERE/compare.py" "$WORK/edges.tsv" "$WORK/neighbours.tsv" --at-least 50
