#!/usr/bin/env bash
# IDENTIVYR M4-D: hostile tests of the verified remediation, on a disposable cluster of its own.
#
#   gate.sh up          verify the pinned tools, create the Kind cluster "identivyr-gate" with audit on, and the
#                       lab's namespaces and identities
#   gate.sh contracts   compile the modules approval and remediation, and check them against documents and grants
#                       made here (needs a JDK 25 and Maven; no cluster)
#   gate.sh run [...]   run the cases on the cluster (arguments of gate/run.py: --cases, --negative, --repeat ...)
#   gate.sh all         down, up, contracts, unit tests, model, cases, negative controls, crashes, blast radius, down
#   gate.sh product     the built authority and executor of the product (GATE_SOURCE, see README.md): the cases of
#                       the authority and the executor, each also with deliberate faults in a copy of it,
#                       then both together, then killed at each step, then with the real Keycloak, then with their databases restored from older copies,
#                       then what the executor's own identity and database give to whoever steals or reads them
#   gate.sh down        delete the cluster, its network and .lab-data/remediation-gate
#
# Scope: the Kind cluster "identivyr-gate", the Docker network "identivyr-gate-kind" and
# .lab-data/remediation-gate. The Kubernetes lab (cluster "identivyr"), the user's kubeconfig and every other
# container stay untouched. Keys and certificates are made at each start and never leave that directory.
#
# Requires Docker, Python 3.11+, OpenSSL 3, and the kind and kubectl pinned in ../kubernetes-lab/versions.env
# (IDV_KIND and IDV_KUBECTL, or on PATH). Linux only.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../kubernetes-lab/versions.env
source "$HERE/../kubernetes-lab/versions.env"
CLUSTER=identivyr-gate
NETWORK=identivyr-gate-kind
WORK="$REPOSITORY/.lab-data/remediation-gate"
KIND_BIN="${IDV_KIND:-$(command -v kind || true)}"
KUBECTL_BIN="${IDV_KUBECTL:-$(command -v kubectl || true)}"
# shellcheck source=revision.sh
source "$HERE/revision.sh"
export GATE_WORK="$WORK" GATE_KUBECTL="$KUBECTL_BIN" PYTHONDONTWRITEBYTECODE=1

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

verify() { # name path sha256
  [[ -n "$2" && -x "$2" ]] || fail "$1 not found: set IDV_${1^^} to the pinned binary"
  echo "$3  $2" | sha256sum --check --status || fail "$1 at $2 is not the pinned one"
}

kind_config() {
  cat <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: $CLUSTER
networking: {apiServerAddress: "127.0.0.1", apiServerPort: 0}
nodes:
  - role: control-plane
    extraMounts:
      - {hostPath: "$HERE/audit-policy.yaml", containerPath: /etc/identivyr/audit-policy.yaml, readOnly: true}
kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
        - {name: audit-policy-file, value: /etc/identivyr/audit-policy.yaml}
        - {name: audit-log-path, value: /var/log/identivyr-audit/audit.log}
        # The event is on disk before the caller gets its answer; if it cannot be written, the request fails.
        - {name: audit-log-mode, value: blocking-strict}
      extraVolumes:
        - {name: idv-policy, hostPath: /etc/identivyr, mountPath: /etc/identivyr, readOnly: true, pathType: Directory}
        - {name: idv-audit, hostPath: /var/log/identivyr-audit, mountPath: /var/log/identivyr-audit, readOnly: false, pathType: DirectoryOrCreate}
EOF
  # A cgroup v1 host that withholds CAP_SYS_RESOURCE, as a Claude Code cloud container is. It changes how the
  # node starts its processes, not the API server or RBAC.
  if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
    cat <<'EOF'
  - |
    kind: KubeletConfiguration
    failCgroupV1: false
containerdConfigPatches:
  - |-
    [plugins."io.containerd.cri.v1.runtime"]
      restrict_oom_score_adj = true
EOF
  fi
}

cmd_up() {
  [[ "$(uname -s)" == Linux ]] || fail "Linux only"
  verify kind "$KIND_BIN" "$KIND_SHA256_LINUX_AMD64"
  verify kubectl "$KUBECTL_BIN" "$KUBECTL_SHA256_LINUX_AMD64"
  if "$KIND_BIN" get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
    [[ -s "$WORK/admin.kubeconfig" ]] || fail "the cluster exists without its kubeconfig: run '$0 down' first"
  else
    (umask 077; mkdir -p "$WORK"; kind_config > "$WORK/kind.yaml")
    KIND_EXPERIMENTAL_DOCKER_NETWORK="$NETWORK" "$KIND_BIN" create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" \
      --config "$WORK/kind.yaml" --kubeconfig "$WORK/admin.kubeconfig" --wait 180s
    chmod 600 "$WORK/admin.kubeconfig"
  fi
  (cd "$HERE" && python3 -m gate.cluster)
  pass "cluster $CLUSTER ready"
}

cmd_contracts() {
  local mvn=(mvn)
  command -v mvn >/dev/null || mvn=("$REPOSITORY/backend/mvnw")
  "${mvn[@]}" -q -f "$REPOSITORY/backend/pom.xml" -pl modules/approval,modules/remediation -am -DskipTests compile
  (umask 077; mkdir -p "$WORK")
  (cd "$HERE" && python3 -m gate.contracts)
}

cmd_down() {
  if [[ -n "$KIND_BIN" ]] && "$KIND_BIN" get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
    "$KIND_BIN" delete cluster --name "$CLUSTER" --kubeconfig "$WORK/admin.kubeconfig"
  fi
  # Those of gate/product.py, gate/authority.py and gate/keycloak.py.
  docker ps -aq --filter name='^identivyr-gate-(executor-db|approval-db|keycloak)' | xargs -r docker rm -f -v >/dev/null
  docker network rm identivyr-gate-keycloak >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  pass "cluster, network and files removed"
}

cmd_product() {
  local started=$SECONDS failed=0 executor="python3 -m gate.product"
  cd "$HERE"
  python3 -m gate.product up
  # Each part is run even if the one before found something.
  python3 -m gate.authority || failed=1
  python3 -m gate.authority_faults || failed=1
  python3 -m gate.run --executor "$executor" || failed=1
  python3 -m gate.executor_faults || failed=1
  python3 -m gate.run --executor "$executor" --authority || failed=1
  # Both of the product, the executor killed at each step.
  python3 -m gate.run --executor "$executor" --authority --cases K --repeat "${GATE_REPEAT:-20}" || failed=1
  python3 -m gate.keycloak || failed=1
  python3 -m gate.run --executor "$executor" --authority --keycloak --cases E01,E02,F01,O02,K07 || failed=1
  python3 -m gate.recovery || failed=1
  # Alone: it fills a disk and reads the database of every run before it.
  python3 -m gate.identity || failed=1
  python3 -m gate.product down
  [[ $failed == 0 ]] || fail "the product is not as expected"
  pass "authority, executor and both together in $((SECONDS - started)) s"
}

cmd_all() {
  local started=$SECONDS
  cmd_down
  cmd_up
  cmd_contracts
  (
    cd "$HERE"
    python3 -m unittest discover -s tests -t .
    python3 -m gate.contracts --negative
    python3 -m gate.model
    python3 -m gate.run
    python3 -m gate.run --negative
    python3 -m gate.run --cases K --repeat "${GATE_REPEAT:-20}"
    python3 -m gate.blast
  )
  cmd_down
  pass "all steps in $((SECONDS - started)) s, from nothing to nothing"
}

case "${1:-}" in
  product | all) revision ;;
esac

case "${1:-}" in
  up) cmd_up ;;
  contracts) cmd_contracts ;;
  run) shift; cd "$HERE"; exec python3 -m gate.run "$@" ;;
  product) cmd_product ;;
  all) cmd_all ;;
  down) cmd_down ;;
  *) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
