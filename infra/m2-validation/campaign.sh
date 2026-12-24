#!/usr/bin/env bash
# IDENTIVYR M2-13: one campaign for the three domains of M2, on one commit. Disposable laboratories only.
#
#   campaign.sh kubernetes OUT [VERSION]   random RBAC on an API server without nodes (default v1.37.0)
#   campaign.sh kubernetes-potential OUT [VERSION]   access in one more step (M2-10), on the same kind of server
#   campaign.sh kubernetes-forward OUT [VERSION]     the same steps in the answers of the access API (M2-11-b), after a real discovery
#   campaign.sh postgresql OUT             random clusters on PostgreSQL 16, 17, 18 and 19
#   campaign.sh postgresql-potential OUT   access in one more step (M2-10): every step of every role is made, on the same servers
#   campaign.sh postgresql-forward OUT     the same, and every sample is also asked as the access API asks (M2-11-b)
#   campaign.sh postgresql-rows OUT        logins and statements on rows, with row security, on the same servers
#   campaign.sh active-directory OUT       a generated directory on the Samba controller of the laboratory
#   campaign.sh report OUT                 report.md and report.json from what the campaigns left in OUT; exit code 1 if a gate is not met
#
# Every domain goes the same way: the real connector discovers a real target, the core publishes and loads what it delivered, the
# evaluator answers, and the target answers the same questions itself. The two campaigns about one more step leave out a part of the way.
# What each comparison counts is in the README of this directory.
#
# Needs Docker and JDK 25; for Kubernetes the binaries that apiserver-lab.sh names. One campaign at a time in a checkout: they build in it,
# and the PostgreSQL and Active Directory ones share the image of the platform database.
# Environment: IDV_M2_SEED (20261223), IDV_M2_K8S_SAMPLES (1000), IDV_M2_K8S_POTENTIAL (200 samples), IDV_M2_K8S_PORT (16443),
#   IDV_M2_K8S_FORWARD (150 samples), IDV_M2_PG_FORWARD (10 on each server),
#   IDV_M2_PG_SAMPLES (50 on each server), IDV_M2_PG_PUBLISHED (15), IDV_M2_PG_POTENTIAL (25 on each server),
#   IDV_M2_AD_GENERATED ("120 120": accounts and groups), IDV_M2_K8S_EVERY (50: one sample of so many goes
#   the whole way), IDV_M2_AD_FAULTS (no: skips the faults of Active Directory, which are tried in the same laboratory), IDV_M2_CLASSES (a
#   directory of changed classes, set by faults.py).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
BACKEND="$REPOSITORY/backend"
SEED="${IDV_M2_SEED:-20261223}"
usage() { sed -n '2,25p' "${BASH_SOURCE[0]}" >&2; exit 2; }
[[ $# -ge 2 ]] || usage
mkdir -p "$2"
OUT="$(cd "$2" && pwd)"
[[ -n "${JAVA_HOME:-}" ]] && PATH="$JAVA_HOME/bin:$PATH"

commit() { # the campaign is evidence for a commit, so it says if the tree was another one
  local head
  head="$(git -C "$REPOSITORY" rev-parse HEAD)"
  [[ -z "$(git -C "$REPOSITORY" status --porcelain)" ]] || head="$head-modified"
  echo "$head"
}

convert() { # domain file arguments...: into the common format
  python3 -I "$HERE/m2_report.py" convert "$1" "$2" --commit "$(commit)" --seed "$SEED" --out "$OUT/$3.json" "${@:4}"
}

kubernetes() { # kubernetes|kubernetes-potential version
  local version="${2:-v1.37.0}" lab access core read
  lab="$(mktemp -d)"
  (cd "$BACKEND" && ./mvnw -q -DskipTests -pl apps/core-app,apps/read-plane-app -am test-compile dependency:build-classpath \
    -Dmdep.outputFile=target/classpath.txt -Dmdep.includeScope=test)
  access="$BACKEND/modules" core="$BACKEND/apps/core-app/target" read="$BACKEND/apps/read-plane-app/target"
  trap '"$REPOSITORY/infra/kubernetes-lab/apiserver-lab.sh" down "'"$lab"'/api" >/dev/null 2>&1; rm -rf "'"$lab"'"' EXIT
  "$REPOSITORY/infra/kubernetes-lab/apiserver-lab.sh" up "$version" "${IDV_M2_K8S_PORT:-16443}" "$lab/api" | tee "$lab/ready"
  local status=0 changed="${IDV_M2_CLASSES:+$IDV_M2_CLASSES:}"
  # The clients of the laboratory talk to the loopback interface: a proxy of the environment has no part in it.
  local client=(env -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS -u HTTPS_PROXY -u https_proxy NO_PROXY='*' KUBECTL="$(sed -n 's/.*KUBECTL=\([^ ]*\).*/\1/p' "$lab/ready")")
  local evaluator="$changed$access/access/target/test-classes:$access/access/target/classes:$access/observation/target/classes:$access/model/target/classes"
  if [[ "$1" == kubernetes-forward ]]; then
    "${client[@]}" python3 -I "$HERE/forward_kubernetes.py" --java "$(command -v java)" --kubeconfig "$lab/api/admin.conf" --pki "$lab/api/pki" \
      --pipeline "$changed$core/test-classes:$core/classes:$(cat "$core/classpath.txt")" --read-plane "$changed$read/classes:$(cat "$read/classpath.txt")" \
      --seed "$SEED" --samples "${IDV_M2_K8S_FORWARD:-150}" --out "$OUT/forward-kubernetes-$version.json" || status=$?
    return "$status"
  fi
  if [[ "$1" == kubernetes-potential ]]; then
    "${client[@]}" python3 -I "$HERE/kubernetes_potential.py" --java "$(command -v java)" --kubeconfig "$lab/api/admin.conf" --pki "$lab/api/pki" \
      --classpath "$evaluator" --seed "$SEED" --samples "${IDV_M2_K8S_POTENTIAL:-200}" --out "$OUT/raw-$1-$version.json" || status=$?
    convert "$1" "$OUT/raw-$1-$version.json" "$1-$version"
    return "$status"
  fi
  "${client[@]}" python3 -I "$REPOSITORY/infra/kubernetes-lab/k8s_differential.py" --java "$(command -v java)" --kubeconfig "$lab/api/admin.conf" \
    --classpath "$evaluator" \
    --pipeline "$changed$core/test-classes:$core/classes:$(cat "$core/classpath.txt")" --read-plane "$changed$read/classes:$(cat "$read/classpath.txt")" \
    --samples "${IDV_M2_K8S_SAMPLES:-1000}" --questions 100 --seed "$SEED" --disturb 0.04 --requests --reduce 0 --every "${IDV_M2_K8S_EVERY:-50}" --out "$OUT/raw-kubernetes-$version.json" || status=$?
  convert kubernetes "$OUT/raw-kubernetes-$version.json" "kubernetes-$version"
  return "$status"
}

postgresql() { # samples|rows|steps name
  local status=0 size=("${IDV_M2_PG_SAMPLES:-50}" "${IDV_M2_PG_PUBLISHED:-15}")
  [[ "$1" != steps ]] || size=("${IDV_M2_PG_POTENTIAL:-25}")
  IDV_PG_CLASSES="${IDV_M2_CLASSES:-}" IDV_PG_REPORT="$OUT/raw-$2.tsv" "$REPOSITORY/infra/postgresql-lab/privileges/privileges.sh" "$1" "$SEED" "${size[@]}" \
    || status=$?
  [[ -n "${IDV_M2_CLASSES:-}" ]] || "$REPOSITORY/infra/postgresql-lab/privileges/privileges.sh" down
  convert "$2" "$OUT/raw-$2.tsv" "$2"
  return "$status"
}

active_directory() {
  local status=0 state faults="$OUT/raw-active-directory/faults"
  (cd "$BACKEND" && ./mvnw -q -DskipTests -pl apps/core-app,apps/read-plane-app,apps/approval-authority-app -am package)
  rm -rf "$OUT/raw-active-directory"
  mkdir -p "$faults"
  [[ "${IDV_M2_AD_FAULTS:-yes}" == no ]] || python3 -I "$HERE/faults.py" build active-directory "$faults"
  IDV_AD_FAULTS="$faults" IDV_AD_GENERATED="$SEED ${IDV_M2_AD_GENERATED:-120 120}" IDV_AD_MEMBERSHIP_OUT="$OUT/raw-active-directory" \
    "$REPOSITORY/infra/admin-plane/admin-plane.sh" active-directory-membership || status=$?
  for state in "$OUT"/raw-active-directory/*-compared.json; do
    convert active-directory "$state" "active-directory-$(basename "$state" -compared.json)"
  done
  if [[ -n "$(ls "$faults")" && "$status" == 0 ]]; then
    python3 -I "$HERE/faults.py" collect active-directory "$faults" "$OUT" || status=$?
  fi
  rm -rf "$faults"
  return "$status"
}

case "$1" in
  kubernetes | kubernetes-potential | kubernetes-forward) kubernetes "$1" "${3:-}" ;;
  postgresql) postgresql samples postgresql ;;
  postgresql-rows) postgresql rows postgresql-rows ;;
  postgresql-potential) postgresql steps postgresql-potential ;;
  postgresql-forward) IDV_PG_CLASSES="${IDV_M2_CLASSES:-}" IDV_PG_REPORT="$OUT/forward-postgresql.tsv" \
    "$REPOSITORY/infra/postgresql-lab/privileges/privileges.sh" steps "$SEED" "${IDV_M2_PG_FORWARD:-10}" "${IDV_M2_PG_FORWARD:-10}" ;;
  active-directory) active_directory ;;
  report) python3 -I "$HERE/m2_report.py" report "$OUT" ;;
  *) usage ;;
esac
