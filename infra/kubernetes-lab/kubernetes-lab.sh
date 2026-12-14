#!/usr/bin/env bash
# IDENTIVYR M1.2 lab: a dedicated, disposable Kind cluster as the target of Kubernetes discovery.
#
#   kubernetes-lab.sh tools       verify the pinned kind and kubectl binaries (SHA-256 from versions.env)
#   kubernetes-lab.sh bootstrap   create the cluster "identivyr" (pinned node image, loopback API server,
#                                 dedicated Docker network, bounded memory and CPU), with its own kubeconfig
#   kubernetes-lab.sh fixtures    export the synthetic Kubernetes fixtures of the lab dataset and apply them;
#                                 the evaluation manifest is written apart and never given to discovery
#   kubernetes-lab.sh identity    create the discovery identity: service account identivyr-discovery with
#                                 list/get on RBAC objects of the covered namespaces only
#   kubernetes-lab.sh token       mint a 10-minute token for the discovery identity into the read plane's
#                                 credential directory, and write the connector's non-secret settings
#   kubernetes-lab.sh denials     check, with the discovery token, that the target refuses everything the
#                                 identity must not do (403 from the API server, told apart from network errors)
#   kubernetes-lab.sh recreate    delete and recreate one service account under the same name (new UID)
#   kubernetes-lab.sh facts       print the API server URL and the cluster identity (kube-system UID)
#   kubernetes-lab.sh status      show the cluster's node and resource use
#   kubernetes-lab.sh teardown    delete the cluster, its network and this lab's files
#
# Scope: the Kind cluster named "identivyr", the Docker network "identivyr-kind" and the files under
# infra/kubernetes-lab/.secrets and .lab-data/<project>/kubernetes. Every kubectl call names the dedicated
# kubeconfig and the context kind-identivyr explicitly; the user's default kubeconfig and current context are
# never read or changed. No other cluster, container, network or volume is touched.
#
# Credentials: the cluster's admin kubeconfig (the lab's provisioning identity) stays in
# infra/kubernetes-lab/.secrets/admin; it never reaches the read plane or the core. The read plane receives
# only a short-lived token of the discovery identity (file kubernetes_token in its credential directory).
# Secret values are never printed.
#
# Requires Docker, python3 (3.11+) and the pinned binaries: IDV_KIND and IDV_KUBECTL (paths), or kind and
# kubectl on PATH. Decisions: docs/05-architecture-design/adr/ADR-039-kubernetes-discovery-and-connector-authorization.md
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY="$(cd "$HERE/../.." && pwd)"
# shellcheck source=versions.env
source "$HERE/versions.env"
PROJECT="${IDV_LAB_PROJECT:-identivyr-admin}"
if [[ ! "$PROJECT" =~ ^identivyr-[a-z0-9-]{1,40}$ ]]; then
  echo "FAIL: IDV_LAB_PROJECT must match identivyr-[a-z0-9-]+ (got '$PROJECT')" >&2
  exit 2
fi
CLUSTER=identivyr
CONTEXT=kind-identivyr
NETWORK=identivyr-kind
NODE="$CLUSTER-control-plane"
NODE_MEMORY="${IDV_K8S_NODE_MEMORY:-2g}"
NODE_CPUS="${IDV_K8S_NODE_CPUS:-2}"
NAMESPACE_COUNT="${IDV_K8S_NAMESPACES:-4}"
SECRETS="$HERE/.secrets"
ADMIN_KUBECONFIG="$SECRETS/admin/kubeconfig"
PROBE_DIR="$SECRETS/discovery-probe"
WORK="$REPOSITORY/.lab-data/$PROJECT/kubernetes"
FIXTURES_DIR="$WORK/fixtures"
EVALUATION_DIR="$WORK/evaluation"
DATASET_DIR="$REPOSITORY/.lab-data/$PROJECT/synthetic-org"
READ_PLANE_SECRETS_DIR="${IDV_READ_PLANE_SECRETS_DIR:-$REPOSITORY/infra/admin-plane/.secrets/read-plane}"
DISCOVERY_NAMESPACE=identivyr-system
DISCOVERY_ACCOUNT=identivyr-discovery
TOKEN_DURATION=10m

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

mixed_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

python_cmd() {
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python3
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo python
  else
    fail "Python 3.11 or later is required"
  fi
}

platform() {
  case "$(uname -s)" in
    Linux) echo LINUX_AMD64 ;;
    MINGW* | MSYS* | CYGWIN*) echo WINDOWS_AMD64 ;;
    *) fail "unsupported platform $(uname -s) (the lab pins linux-amd64 and windows-amd64 binaries)" ;;
  esac
}

KIND_BIN="${IDV_KIND:-$(command -v kind || true)}"
KUBECTL_BIN="${IDV_KUBECTL:-$(command -v kubectl || true)}"

verify_binary() { # name path expected-sha256
  [[ -n "$2" && -x "$2" ]] || fail "$1 not found: set IDV_${1^^} to the pinned binary"
  local actual
  actual="$(sha256sum "$2" | cut -d' ' -f1)"
  [[ "$actual" == "$3" ]] || fail "$1 at $2 has SHA-256 $actual, not the pinned $3"
}

cmd_tools() {
  local p
  p="$(platform)"
  local kind_sha="KIND_SHA256_$p" kubectl_sha="KUBECTL_SHA256_$p"
  verify_binary kind "$KIND_BIN" "${!kind_sha}"
  verify_binary kubectl "$KUBECTL_BIN" "${!kubectl_sha}"
  pass "kind $KIND_VERSION and kubectl $KUBECTL_VERSION match their pinned SHA-256"
}

# kubectl as the lab's provisioning identity, always with the dedicated kubeconfig and explicit context.
kadmin() {
  "$KUBECTL_BIN" --kubeconfig "$(native_path "$ADMIN_KUBECONFIG")" --context "$CONTEXT" "$@"
}

# kubectl as the discovery identity (token in a probe kubeconfig, used only for the denial checks).
kdiscovery() {
  "$KUBECTL_BIN" --kubeconfig "$(native_path "$PROBE_DIR/kubeconfig")" --context identivyr-discovery "$@"
}

cluster_exists() {
  "$KIND_BIN" get clusters 2>/dev/null | grep -qx "$CLUSTER"
}

cmd_bootstrap() {
  cmd_tools
  if cluster_exists; then
    [[ -s "$ADMIN_KUBECONFIG" ]] || fail "a Kind cluster named $CLUSTER exists but its kubeconfig is not in $ADMIN_KUBECONFIG; delete it first"
    pass "cluster $CLUSTER exists; kept"
    return
  fi
  mkdir -p "$SECRETS/admin"
  chmod 700 "$SECRETS" "$SECRETS/admin"
  echo "Creating Kind cluster $CLUSTER ($KIND_NODE_IMAGE) on network $NETWORK ..."
  KIND_EXPERIMENTAL_DOCKER_NETWORK="$NETWORK" "$KIND_BIN" create cluster --name "$CLUSTER" \
    --image "$KIND_NODE_IMAGE" --config "$(native_path "$HERE/kind-config.yaml")" \
    --kubeconfig "$(native_path "$ADMIN_KUBECONFIG")" --wait 180s
  chmod 600 "$ADMIN_KUBECONFIG"
  docker update --memory "$NODE_MEMORY" --memory-swap "$NODE_MEMORY" --cpus "$NODE_CPUS" "$NODE" >/dev/null
  kadmin wait --for=condition=Ready node --all --timeout=180s >/dev/null
  cmd_check_exposure
  pass "cluster $CLUSTER ready (node $NODE: memory $NODE_MEMORY, $NODE_CPUS CPUs, network $NETWORK)"
}

# The API server is published on loopback only, and nothing else is published.
cmd_check_exposure() {
  local ports
  ports="$(docker port "$NODE")"
  [[ "$(printf '%s\n' "$ports" | grep -c .)" == "1" ]] || fail "the node publishes more than the API server: $ports"
  [[ "$ports" =~ ^6443/tcp\ -\>\ 127\.0\.0\.1:[0-9]+$ ]] || fail "the API server is not published on loopback only: $ports"
  [[ "$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$NODE")" == "$NETWORK " ]] \
    || fail "the node is attached to networks other than $NETWORK"
  pass "API server published on ${ports#6443/tcp -> } only; node attached to $NETWORK only"
}

require_cluster() {
  cluster_exists && [[ -s "$ADMIN_KUBECONFIG" ]] || fail "cluster $CLUSTER is not running: run '$0 bootstrap' first"
}

api_server() {
  kadmin config view --minify --raw -o 'jsonpath={.clusters[0].cluster.server}'
}

cluster_uid() {
  kadmin get namespace kube-system -o 'jsonpath={.metadata.uid}'
}

covered_namespaces() {
  "$(python_cmd)" -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))["namespaces"]))' \
    "$(native_path "$EVALUATION_DIR/evaluation.json")"
}

cmd_fixtures() {
  require_cluster
  [[ -f "$DATASET_DIR/manifest.json" ]] || fail "no synthetic dataset in $DATASET_DIR: run 'admin-plane.sh seed' first"
  "$(python_cmd)" "$(native_path "$REPOSITORY/tools/synthetic-org/generate.py")" export-kubernetes "$(native_path "$DATASET_DIR")" \
    --output "$(native_path "$FIXTURES_DIR")" --evaluation "$(native_path "$EVALUATION_DIR")" \
    --namespaces "$NAMESPACE_COUNT" --force
  kadmin apply -f "$(native_path "$FIXTURES_DIR/fixtures.json")" >/dev/null
  # The aggregated ClusterRole is filled by the controller manager: wait until it holds the rules.
  local n
  for n in $(seq 1 30); do
    [[ "$(kadmin get clusterrole idv-aggregate-view -o 'jsonpath={.rules[*].resources}')" == *services* ]] && break
    sleep 1
  done
  pass "fixtures applied: $(covered_namespaces | tr ',' ' ') and idv-outside (evaluation manifest kept apart in $EVALUATION_DIR)"
}

discovery_rbac() { # namespaces (comma separated)
  local namespaces="$1" names ns
  names="\"kube-system\""
  for ns in ${namespaces//,/ }; do names+=", \"$ns\""; done
  cat <<EOF
{"apiVersion": "v1", "kind": "List", "items": [
  {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "$DISCOVERY_NAMESPACE"}},
  {"apiVersion": "v1", "kind": "ServiceAccount", "automountServiceAccountToken": false,
   "metadata": {"name": "$DISCOVERY_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "identivyr-discovery-cluster"},
   "rules": [
     {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"], "resourceNames": [$names]},
     {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles", "clusterrolebindings"], "verbs": ["list"]}]},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "identivyr-discovery-cluster"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "identivyr-discovery-cluster"},
   "subjects": [{"kind": "ServiceAccount", "name": "$DISCOVERY_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}]},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "identivyr-discovery-namespace"},
   "rules": [
     {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["list"]},
     {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"], "verbs": ["list"]}]}
$(for ns in ${namespaces//,/ }; do cat <<INNER
  ,{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "identivyr-discovery", "namespace": "$ns"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "identivyr-discovery-namespace"},
   "subjects": [{"kind": "ServiceAccount", "name": "$DISCOVERY_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}]}
INNER
done)
]}
EOF
}

cmd_identity() {
  require_cluster
  [[ -f "$EVALUATION_DIR/evaluation.json" ]] || fail "no fixtures: run '$0 fixtures' first"
  local namespaces
  namespaces="$(covered_namespaces)"
  mkdir -p "$WORK"
  discovery_rbac "$namespaces" > "$WORK/discovery-rbac.json"
  kadmin apply -f "$(native_path "$WORK/discovery-rbac.json")" >/dev/null
  pass "discovery identity $DISCOVERY_NAMESPACE/$DISCOVERY_ACCOUNT: list RBAC objects in $namespaces; get kube-system and those namespaces"
}

cmd_token() {
  require_cluster
  [[ -d "$READ_PLANE_SECRETS_DIR" ]] || fail "the read plane's credential directory $READ_PLANE_SECRETS_DIR does not exist (admin-plane.sh service-pki)"
  (
    umask 077
    kadmin create token "$DISCOVERY_ACCOUNT" -n "$DISCOVERY_NAMESPACE" --duration "$TOKEN_DURATION" \
      > "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  )
  chmod 600 "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  mkdir -p "$WORK"
  kadmin config view --minify --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' \
    | base64 -d > "$WORK/cluster-ca.pem"
  {
    echo "api-server=$(api_server)"
    echo "ca-file=$(mixed_path "$WORK/cluster-ca.pem")"
    echo "namespaces=$(covered_namespaces)"
    echo "cluster-uid=$(cluster_uid)"
  } > "$WORK/connector.properties"
  pass "token for $DISCOVERY_NAMESPACE/$DISCOVERY_ACCOUNT minted ($TOKEN_DURATION) into the read plane's credential directory"
}

probe_kubeconfig() {
  mkdir -p "$PROBE_DIR"
  chmod 700 "$PROBE_DIR"
  local token
  token="$(kadmin create token "$DISCOVERY_ACCOUNT" -n "$DISCOVERY_NAMESPACE" --duration "$TOKEN_DURATION")"
  (
    umask 077
    cat > "$PROBE_DIR/kubeconfig" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: identivyr
    cluster:
      server: $(api_server)
      certificate-authority-data: $(kadmin config view --minify --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}')
users:
  - name: identivyr-discovery
    user:
      token: $token
contexts:
  - name: identivyr-discovery
    context: {cluster: identivyr, user: identivyr-discovery}
current-context: identivyr-discovery
EOF
  )
}

# One denial: the command must fail with a 403 from the API server. A network, TLS or client error is
# not a denial and fails the check as inconclusive.
expect_denied() { # description kubectl-arguments...
  local description="$1" out
  shift
  if out="$(kdiscovery "$@" --request-timeout=10s 2>&1)"; then
    fail "DENIAL MISSING: $description succeeded as the discovery identity"
  fi
  if grep -qiE 'Unable to connect|connection refused|i/o timeout|no such host|x509|certificate|TLS handshake|Unauthorized' <<<"$out"; then
    fail "INCONCLUSIVE: $description failed for a network, TLS or authentication reason, not a denial: $(head -c 200 <<<"$out")"
  fi
  grep -qE 'Error from server \(Forbidden\)|\(Forbidden\)|is forbidden' <<<"$out" \
    || fail "INCONCLUSIVE: $description failed without a 403 from the API server: $(head -c 200 <<<"$out")"
  pass "denied by the API server (403): $description"
}

expect_no() { # verb resource [namespace]: the API server's own answer for the identity (SelfSubjectAccessReview)
  local out
  # Standard output only: kubectl may warn on standard error (for example about a cluster-scoped resource).
  out="$(kdiscovery auth can-i "$1" "$2" ${3:+-n "$3"} 2>/dev/null || true)"
  [[ "$out" == "no" ]] || fail "the discovery identity may '$1 $2'${3:+ in $3} (answer: $out)"
  pass "not permitted: $1 $2${3:+ in $3}"
}

cmd_denials() {
  require_cluster
  [[ -f "$EVALUATION_DIR/evaluation.json" ]] || fail "no fixtures: run '$0 fixtures' first"
  local namespaces first empty
  namespaces="$(covered_namespaces)"
  first="${namespaces%%,*}"
  probe_kubeconfig
  empty="$PROBE_DIR/empty.json"
  echo '{}' > "$empty"
  # Control: the same identity and path do work for what is granted, so a denial below is not a network failure.
  kdiscovery get serviceaccounts -n "$first" --request-timeout=10s >/dev/null || fail "control read failed: the denial checks would be inconclusive"
  pass "control: the discovery identity lists service accounts in $first"
  expect_denied "read a Secret (get)" get secret idv-canary -n "$first"
  expect_denied "list Secrets" get secrets -n "$first"
  expect_denied "watch Secrets" get secrets -n "$first" --watch
  expect_denied "list Secrets in all namespaces" get secrets -A
  expect_denied "write: create a ConfigMap" create configmap idv-probe -n "$first" --from-literal=a=b
  expect_denied "workload: list Pods" get pods -n "$first"
  expect_denied "workload: create a Deployment" create deployment idv-probe -n "$first" --image=registry.invalid/none:0
  expect_denied "RBAC modification: delete a RoleBinding" delete rolebinding idv-read-binding -n "$first"
  expect_denied "RBAC modification: create a Role" create role idv-probe -n "$first" --verb=get --resource=pods
  expect_denied "escalation: create a ClusterRoleBinding to cluster-admin" create clusterrolebinding idv-probe --clusterrole=cluster-admin --user=idv-probe
  expect_denied "impersonation" get namespace kube-system --as=system:admin
  expect_denied "TokenRequest: mint a token" create token "$DISCOVERY_ACCOUNT" -n "$DISCOVERY_NAMESPACE"
  expect_denied "pods/exec" create --raw "/api/v1/namespaces/kube-system/pods/idv-probe/exec?command=true&stdout=true" -f "$(native_path "$empty")"
  expect_denied "pods/portforward" create --raw "/api/v1/namespaces/kube-system/pods/idv-probe/portforward" -f "$(native_path "$empty")"
  expect_denied "outside the namespace scope: list ServiceAccounts in idv-outside" get serviceaccounts -n idv-outside
  expect_denied "outside the namespace scope: list Roles in idv-outside" get roles -n idv-outside
  expect_denied "outside the namespace scope: get namespace idv-outside" get namespace idv-outside
  expect_denied "outside the namespace scope: list Roles in all namespaces" get roles -A
  expect_denied "list Namespaces" get namespaces
  expect_denied "get a ServiceAccount (only list is granted)" get serviceaccount default -n "$first"
  expect_no escalate roles.rbac.authorization.k8s.io "$first"
  expect_no bind clusterroles.rbac.authorization.k8s.io
  expect_no impersonate users
  expect_no create serviceaccounts/token "$DISCOVERY_NAMESPACE"
  expect_no '*' '*'
  rm -rf "$PROBE_DIR"
  pass "probe kubeconfig removed"
}

cmd_recreate() { # namespace name
  require_cluster
  local ns="$1" name="$2" before after
  before="$(kadmin get serviceaccount "$name" -n "$ns" -o 'jsonpath={.metadata.uid}')"
  kadmin get serviceaccount "$name" -n "$ns" -o json > "$WORK/recreate.json"
  kadmin delete serviceaccount "$name" -n "$ns" --wait=true >/dev/null
  "$(python_cmd)" - "$(native_path "$WORK/recreate.json")" <<'PY'
import json, sys
path = sys.argv[1]
o = json.load(open(path))
m = o["metadata"]
o["metadata"] = {k: m[k] for k in ("name", "namespace", "labels") if k in m}
json.dump(o, open(path, "w"))
PY
  kadmin create -f "$(native_path "$WORK/recreate.json")" >/dev/null
  rm -f "$WORK/recreate.json"
  after="$(kadmin get serviceaccount "$name" -n "$ns" -o 'jsonpath={.metadata.uid}')"
  [[ -n "$after" && "$after" != "$before" ]] || fail "service account $ns/$name was not recreated with a new UID"
  echo "$before $after"
}

cmd_facts() {
  require_cluster
  echo "api-server $(api_server)"
  echo "cluster-uid $(cluster_uid)"
}

cmd_status() {
  if ! cluster_exists; then echo "cluster $CLUSTER: not running"; return; fi
  docker stats --no-stream --format '{{.Name}} memory {{.MemUsage}} cpu {{.CPUPerc}}' "$NODE"
  kadmin get nodes -o wide
}

cmd_teardown() {
  echo "Scope of 'teardown': Kind cluster $CLUSTER, Docker network $NETWORK (if no other container uses it),"
  echo "  $SECRETS, $WORK and the file kubernetes_token in the read plane's credential directory. Nothing else."
  if cluster_exists; then
    "$KIND_BIN" delete cluster --name "$CLUSTER" --kubeconfig "$(native_path "$ADMIN_KUBECONFIG")"
  fi
  if docker network inspect "$NETWORK" >/dev/null 2>&1; then
    [[ -z "$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$NETWORK")" ]] \
      && docker network rm "$NETWORK" >/dev/null || echo "network $NETWORK still has containers; kept"
  fi
  rm -rf "$SECRETS" "$WORK"
  rm -f "$READ_PLANE_SECRETS_DIR/kubernetes_token"
  pass "Kubernetes lab removed"
}

case "${1:-}" in
  tools) cmd_tools ;;
  bootstrap) cmd_bootstrap ;;
  fixtures) cmd_fixtures ;;
  identity) cmd_identity ;;
  token) cmd_token ;;
  denials) cmd_denials ;;
  recreate) shift; cmd_recreate "$@" ;;
  facts) cmd_facts ;;
  exposure) require_cluster; cmd_check_exposure ;;
  status) cmd_status ;;
  teardown) cmd_teardown ;;
  *)
    sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
