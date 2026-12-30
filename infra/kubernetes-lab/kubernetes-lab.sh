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
#                                 with IDV_LAB_WORKLOADS=1 it may also list the workloads there (optional, off by default)
#   kubernetes-lab.sh discovery-rbac NAMESPACES   print the objects of that identity; needs no cluster
#   kubernetes-lab.sh workloads-rbac NAMESPACES   print the optional role for the workloads and its bindings
#   kubernetes-lab.sh token       mint a 10-minute token for the discovery identity into the read plane's
#                                 credential directory, and write the connector's non-secret settings
#   kubernetes-lab.sh denials     check, with the discovery token, that the target refuses everything the
#                                 identity must not do (403 from the API server, told apart from network errors)
#   kubernetes-lab.sh executor-identity  create the M4-B executor's identity: service account identivyr-executor with
#                                 get/delete on RoleBindings of the covered namespaces, get on kube-system, and
#                                 an admission policy that keeps protected bindings out of its reach
#   kubernetes-lab.sh executor-token     mint its 10-minute token and write its target settings (.secrets/executor)
#   kubernetes-lab.sh executor-denials   check, with its token, that the target refuses everything else
#   kubernetes-lab.sh verifier-identity  create the M4-C access verifier's identity: service account identivyr-verifier,
#                                 which may create SubjectAccessReviews and nothing else
#   kubernetes-lab.sh verifier-token     mint its 10-minute token and write its cluster settings (.secrets/verifier)
#   kubernetes-lab.sh verifier-denials   check, with its token, that the target refuses everything else
#   kubernetes-lab.sh recreate    delete and recreate one service account under the same name (new UID)
#   kubernetes-lab.sh apply-bindings FILE   apply the RoleBindings of the governance scenario (M3-B) as the
#                                 provisioning identity: a change made to the cluster after it was approved
#   kubernetes-lab.sh apply-remediation FILE   apply the objects of the remediation scenario (M4-C, idv-rem-*)
#   kubernetes-lab.sh recreate-binding FILE NAME   create one of its RoleBindings again, after its deletion
#   kubernetes-lab.sh binding-exists NAMESPACE NAME   exit status 0 if there is such a RoleBinding
#   kubernetes-lab.sh delete-binding NAMESPACE NAME   delete one fixture RoleBinding
#   kubernetes-lab.sh bindings    print every RoleBinding and ClusterRoleBinding of the cluster, as JSON
#   kubernetes-lab.sh cluster-bindings   the part of the declarations that approves every ClusterRoleBinding there is, with
#                                 the command that docs/using-governance-and-remediation.md gives, as it is written there
#   kubernetes-lab.sh apply-cluster-binding FILE   apply one ClusterRoleBinding named idv-*
#   kubernetes-lab.sh delete-cluster-binding NAME  delete one ClusterRoleBinding named idv-*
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
# kubectl on PATH. Decisions: ADR-039 (docs/architecture.md)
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
# kind-config.yaml, or on a host with cgroup v1 and without CAP_SYS_RESOURCE (a Claude Code cloud
# container) kind-config-restricted-host.yaml: the same cluster, see that file.
KIND_CONFIG="${IDV_K8S_KIND_CONFIG:-kind-config.yaml}"
[[ "$KIND_CONFIG" =~ ^kind-config(-restricted-host)?\.yaml$ ]] || { echo "FAIL: unknown Kind configuration '$KIND_CONFIG'" >&2; exit 2; }
NAMESPACE_COUNT="${IDV_K8S_NAMESPACES:-4}"
WORKLOADS="${IDV_LAB_WORKLOADS:-0}"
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
EXECUTOR_ACCOUNT=identivyr-executor
EXECUTOR_DIR="$SECRETS/executor"
VERIFIER_ACCOUNT=identivyr-verifier
VERIFIER_DIR="$SECRETS/verifier"
# The identity that the denial checks use.
PROBE_ACCOUNT="$DISCOVERY_ACCOUNT"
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

# kubectl as the identity under test (token in a probe kubeconfig, used only for the denial checks).
kprobe() {
  "$KUBECTL_BIN" --kubeconfig "$(native_path "$PROBE_DIR/kubeconfig")" --context probe "$@"
}

cluster_exists() {
  # The whole answer first: grep -q leaves at the first match, and kind, still writing the other names, then
  # fails the pipe. A kind that cannot answer is not a cluster that is missing.
  local clusters
  clusters="$("$KIND_BIN" get clusters 2>/dev/null)" || fail "kind cannot list the clusters: is Docker running, and is IDV_KIND the pinned binary?"
  grep -qxF -- "$CLUSTER" <<<"$clusters"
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
    --image "$KIND_NODE_IMAGE" --config "$(native_path "$HERE/$KIND_CONFIG")" \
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

workloads_rbac() { # namespaces (comma separated)
  # Apart from the rest, because it is optional: a pod's specification may hold secrets in clear text, and whoever holds
  # the discovery token can then read them. The connector keeps none of them.
  local ns
  cat <<EOF
{"apiVersion": "v1", "kind": "List", "items": [
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "identivyr-discovery-workloads"},
   "rules": [
     {"apiGroups": ["apps"], "resources": ["deployments", "statefulsets", "daemonsets", "replicasets"], "verbs": ["list"]},
     {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": ["list"]},
     {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]}
$(for ns in ${1//,/ }; do cat <<INNER
  ,{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "identivyr-discovery-workloads", "namespace": "$ns"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "identivyr-discovery-workloads"},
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
  if [[ "$WORKLOADS" == 1 ]]; then
    workloads_rbac "$namespaces" > "$WORK/workloads-rbac.json"
    kadmin apply -f "$(native_path "$WORK/workloads-rbac.json")" >/dev/null
    pass "and list the workloads there (IDV_LAB_WORKLOADS=1)"
  fi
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
    if [[ "$WORKLOADS" == 1 ]]; then echo "workloads=true"; fi
  } > "$WORK/connector.properties"
  pass "token for $DISCOVERY_NAMESPACE/$DISCOVERY_ACCOUNT minted ($TOKEN_DURATION) into the read plane's credential directory"
}

probe_kubeconfig() {
  mkdir -p "$PROBE_DIR"
  chmod 700 "$PROBE_DIR"
  local token
  token="$(kadmin create token "$PROBE_ACCOUNT" -n "$DISCOVERY_NAMESPACE" --duration "$TOKEN_DURATION")"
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
  - name: probe
    user:
      token: $token
contexts:
  - name: probe
    context: {cluster: identivyr, user: probe}
current-context: probe
EOF
  )
}

# One denial: the command must fail with a 403 from the API server. A network, TLS or client error is
# not a denial and fails the check as inconclusive.
expect_denied() { # description kubectl-arguments...
  local description="$1" out
  shift
  if out="$(kprobe "$@" --request-timeout=10s 2>&1)"; then
    fail "DENIAL MISSING: $description succeeded as $PROBE_ACCOUNT"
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
  out="$(kprobe auth can-i "$1" "$2" ${3:+-n "$3"} 2>/dev/null || true)"
  [[ "$out" == "no" ]] || fail "$PROBE_ACCOUNT may '$1 $2'${3:+ in $3} (answer: $out)"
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
  kprobe get serviceaccounts -n "$first" --request-timeout=10s >/dev/null || fail "control read failed: the denial checks would be inconclusive"
  pass "control: the discovery identity lists service accounts in $first"
  expect_denied "read a Secret (get)" get secret idv-canary -n "$first"
  expect_denied "list Secrets" get secrets -n "$first"
  expect_denied "watch Secrets" get secrets -n "$first" --watch
  expect_denied "list Secrets in all namespaces" get secrets -A
  expect_denied "write: create a ConfigMap" create configmap idv-probe -n "$first" --from-literal=a=b
  if [[ "$WORKLOADS" == 1 ]]; then
    kprobe get deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,pods -n "$first" --request-timeout=10s >/dev/null \
      || fail "control read of the workloads failed"
    pass "control: the discovery identity lists the workloads in $first (IDV_LAB_WORKLOADS=1)"
    expect_denied "workload: list Pods in all namespaces" get pods -A
    expect_denied "workload: list Pods in idv-outside" get pods -n idv-outside
    local resource
    for resource in deployments.apps statefulsets.apps daemonsets.apps replicasets.apps jobs.batch cronjobs.batch pods; do
      expect_no get "$resource" "$first"
      expect_no watch "$resource" "$first"
      expect_no patch "$resource" "$first"
      expect_no delete "$resource" "$first"
    done
    expect_no get pods/log "$first"
    expect_no list configmaps "$first"
    expect_no list persistentvolumeclaims "$first"
  else
    expect_denied "workload: list Pods" get pods -n "$first"
  fi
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

executor_rbac() { # namespaces (comma separated)
  local ns
  cat <<EOF
{"apiVersion": "v1", "kind": "List", "items": [
  {"apiVersion": "v1", "kind": "ServiceAccount", "automountServiceAccountToken": false,
   "metadata": {"name": "$EXECUTOR_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "identivyr-executor-cluster"},
   "rules": [{"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"], "resourceNames": ["kube-system"]}]},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "identivyr-executor-cluster"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "identivyr-executor-cluster"},
   "subjects": [{"kind": "ServiceAccount", "name": "$EXECUTOR_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}]},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "identivyr-executor-namespace"},
   "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["get", "delete"]}]}
$(for ns in ${1//,/ }; do cat <<INNER
  ,{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "identivyr-executor", "namespace": "$ns"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "identivyr-executor-namespace"},
   "subjects": [{"kind": "ServiceAccount", "name": "$EXECUTOR_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}]}
INNER
done)
]}
EOF
}

# RBAC can name the namespaces but not exclude an object inside them, and the discovery's own RoleBinding is in each
# of them. This admission policy refuses it on the cluster, so that the limit also holds for a stolen token. It
# applies to the executor's identity only and repeats the rules of TargetRules and of the operation document.
executor_admission() { # namespaces (comma separated)
  "$(python_cmd)" - "$1" "$DISCOVERY_NAMESPACE" "$EXECUTOR_ACCOUNT" <<'PY'
import json, sys
namespaces, home, account = sys.argv[1].split(","), sys.argv[2], sys.argv[3]
name = "identivyr-executor-limits"
free = lambda value: f"!{value}.lowerAscii().matches('^(kube-|identivyr)')"
subjects = "oldObject.subjects"
rules = [
    (f"request.namespace in {json.dumps(namespaces)}", "namespace not covered"),
    (f"{free('oldObject.metadata.name')} && {free('oldObject.roleRef.name')}", "protected binding or role"),
    (f"has({subjects}) && {subjects}.size() == 1 && {subjects}[0].kind == 'ServiceAccount'", "not exactly one service account"),
    (f"!has({subjects}) || {subjects}.all(s, {free('s.name')} && (!has(s.namespace) || {free('s.namespace')}))", "protected service account"),
]
api = "admissionregistration.k8s.io/v1"
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name}, "spec": {
        "failurePolicy": "Fail",
        "matchConstraints": {"resourceRules": [{"apiGroups": ["rbac.authorization.k8s.io"], "apiVersions": ["v1"],
                                                "operations": ["DELETE"], "resources": ["rolebindings"]}]},
        "matchConditions": [{"name": "executor", "expression": f"request.userInfo.username == 'system:serviceaccount:{home}:{account}'"}],
        "validations": [{"expression": e, "message": f"identivyr-executor: {m}", "reason": "Forbidden"} for e, m in rules]}},
    {"apiVersion": api, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": name},
     "spec": {"policyName": name, "validationActions": ["Deny"]}}]}))
PY
}

cmd_executor_identity() {
  require_cluster
  kadmin get namespace "$DISCOVERY_NAMESPACE" >/dev/null 2>&1 || fail "no $DISCOVERY_NAMESPACE namespace: run '$0 identity' first"
  local namespaces
  namespaces="$(covered_namespaces)"
  # The limits first: the identity never exists without them.
  executor_admission "$namespaces" > "$WORK/executor-admission.json"
  kadmin apply -f "$(native_path "$WORK/executor-admission.json")" >/dev/null
  executor_rbac "$namespaces" > "$WORK/executor-rbac.json"
  kadmin apply -f "$(native_path "$WORK/executor-rbac.json")" >/dev/null
  # The API server takes a few seconds to enforce a new policy.
  local try out
  for try in $(seq 30); do
    out="$(kadmin delete rolebinding identivyr-executor -n "${namespaces%%,*}" --dry-run=server \
      --as "system:serviceaccount:$DISCOVERY_NAMESPACE:$EXECUTOR_ACCOUNT" 2>&1 || true)"
    [[ "$out" == *"identivyr-executor: protected binding or role"* ]] && break
    [[ "$try" -lt 30 ]] || fail "the admission policy of the executor is not enforced: $(head -c 200 <<<"$out")"
    sleep 1
  done
  pass "admission policy enforced: the executor's identity cannot delete protected RoleBindings"
  pass "executor identity $DISCOVERY_NAMESPACE/$EXECUTOR_ACCOUNT: get and delete RoleBindings in $namespaces; get kube-system"
}

cmd_executor_token() {
  require_cluster
  mkdir -p "$EXECUTOR_DIR"
  chmod 700 "$EXECUTOR_DIR"
  (
    umask 077
    kadmin create token "$EXECUTOR_ACCOUNT" -n "$DISCOVERY_NAMESPACE" --duration "$TOKEN_DURATION" > "$EXECUTOR_DIR/kubernetes_token"
  )
  kadmin config view --minify --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' \
    | base64 -d > "$EXECUTOR_DIR/cluster-ca.pem"
  {
    echo "kubernetes.api-server=$(api_server)"
    echo "kubernetes.ca-file=$(mixed_path "$EXECUTOR_DIR/cluster-ca.pem")"
    echo "kubernetes.namespaces=$(covered_namespaces)"
    echo "cluster-uid=$(cluster_uid)"
  } > "$EXECUTOR_DIR/target.properties"
  pass "token for $DISCOVERY_NAMESPACE/$EXECUTOR_ACCOUNT minted ($TOKEN_DURATION) into $EXECUTOR_DIR"
}

cmd_executor_denials() {
  require_cluster
  local namespaces first verb
  namespaces="$(covered_namespaces)"
  first="${namespaces%%,*}"
  PROBE_ACCOUNT="$EXECUTOR_ACCOUNT"
  probe_kubeconfig
  # Control: what is granted works, so a denial below is not a network failure.
  kprobe get rolebinding identivyr-executor -n "$first" --request-timeout=10s >/dev/null || fail "control read failed: the denial checks would be inconclusive"
  [[ "$(kprobe auth can-i delete rolebindings.rbac.authorization.k8s.io -n "$first")" == yes ]] || fail "the executor cannot delete RoleBindings in $first"
  pass "control: the executor identity reads a RoleBinding in $first and may delete there"
  expect_denied "create a RoleBinding" create rolebinding idv-probe -n "$first" --clusterrole=view --serviceaccount=default:default
  expect_denied "modify a RoleBinding" patch rolebinding identivyr-executor -n "$first" --type=merge -p '{"metadata":{"labels":{"a":"b"}}}'
  expect_denied "list RoleBindings" get rolebindings -n "$first"
  expect_denied "delete every RoleBinding of a namespace" delete --raw "/apis/rbac.authorization.k8s.io/v1/namespaces/$first/rolebindings"
  expect_denied "delete a Role" delete role idv-probe -n "$first"
  expect_denied "delete a ClusterRoleBinding" delete clusterrolebinding identivyr-executor-cluster
  expect_denied "delete a ServiceAccount" delete serviceaccount default -n "$first"
  expect_denied "read a Secret" get secret idv-canary -n "$first"
  expect_denied "list Secrets" get secrets -A
  expect_denied "list Pods" get pods -n "$first"
  expect_denied "outside the covered namespaces: read a RoleBinding" get rolebinding idv-probe -n idv-outside
  expect_denied "outside the covered namespaces: delete a RoleBinding" delete rolebinding idv-probe -n idv-outside
  expect_denied "kube-system: delete a RoleBinding" delete rolebinding kube-proxy -n kube-system
  expect_denied "identivyr-system: read a RoleBinding" get rolebinding idv-probe -n "$DISCOVERY_NAMESPACE"
  # Inside a covered namespace RBAC allows the deletion: these are refused by the admission policy.
  expect_policy() { # description binding
    local out
    if out="$(kprobe delete rolebinding "$2" -n "$first" --request-timeout=10s 2>&1)"; then
      fail "DENIAL MISSING: $1 succeeded as $PROBE_ACCOUNT"
    fi
    [[ "$out" == *Forbidden* && "$out" == *"identivyr-executor-limits"* ]] || fail "INCONCLUSIVE: $1: $(head -c 200 <<<"$out")"
    kadmin get rolebinding "$2" -n "$first" >/dev/null || fail "$1: the binding is gone"
    pass "refused by the admission policy (403): $1"
  }
  local probe=idv-policy-probe
  probe_binding() { # role subject options
    kadmin delete rolebinding "$probe" -n "$first" --ignore-not-found >/dev/null
    kadmin create rolebinding "$probe" -n "$first" "$@" >/dev/null
  }
  expect_policy "delete the discovery's own RoleBinding" identivyr-discovery
  expect_policy "delete the executor's own RoleBinding" identivyr-executor
  probe_binding --clusterrole=identivyr-discovery-namespace --serviceaccount=default:default
  expect_policy "delete a binding to an IDENTIVYR role" "$probe"
  probe_binding --clusterrole=view --serviceaccount="$DISCOVERY_NAMESPACE:any"
  expect_policy "delete a binding of an IDENTIVYR service account" "$probe"
  probe_binding --clusterrole=view --serviceaccount=kube-system:any
  expect_policy "delete a binding of a system service account" "$probe"
  probe_binding --clusterrole=view --user=someone
  expect_policy "delete a user's binding" "$probe"
  probe_binding --clusterrole=view --serviceaccount=default:default --serviceaccount=default:other
  expect_policy "delete a binding with two subjects" "$probe"
  probe_binding --clusterrole=view --serviceaccount=default:default
  kprobe delete rolebinding "$probe" -n "$first" --request-timeout=10s >/dev/null || fail "control: an ordinary binding could not be deleted"
  pass "control: the policy lets the identity delete an ordinary binding"
  expect_denied "change the admission policy" delete validatingadmissionpolicy identivyr-executor-limits
  expect_denied "read another namespace" get namespace "$first"
  expect_denied "impersonation" get namespace kube-system --as=system:admin
  expect_denied "mint a token" create token "$EXECUTOR_ACCOUNT" -n "$DISCOVERY_NAMESPACE"
  for verb in create update patch deletecollection list watch; do
    expect_no "$verb" rolebindings.rbac.authorization.k8s.io "$first"
  done
  expect_no escalate roles.rbac.authorization.k8s.io "$first"
  expect_no bind clusterroles.rbac.authorization.k8s.io
  expect_no impersonate users
  expect_no '*' '*'
  rm -rf "$PROBE_DIR"
  pass "probe kubeconfig removed"
}

# The one permission of ADR-054: to ask what the cluster would answer to someone. It is cluster-wide because the review
# is; it reads no object, so this identity cannot even find out which cluster it is in.
verifier_rbac() {
  cat <<EOF
{"apiVersion": "v1", "kind": "List", "items": [
  {"apiVersion": "v1", "kind": "ServiceAccount", "automountServiceAccountToken": false,
   "metadata": {"name": "$VERIFIER_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "$VERIFIER_ACCOUNT"},
   "rules": [{"apiGroups": ["authorization.k8s.io"], "resources": ["subjectaccessreviews"], "verbs": ["create"]}]},
  {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "$VERIFIER_ACCOUNT"},
   "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "$VERIFIER_ACCOUNT"},
   "subjects": [{"kind": "ServiceAccount", "name": "$VERIFIER_ACCOUNT", "namespace": "$DISCOVERY_NAMESPACE"}]}
]}
EOF
}

cmd_verifier_identity() {
  require_cluster
  kadmin get namespace "$DISCOVERY_NAMESPACE" >/dev/null 2>&1 || fail "no $DISCOVERY_NAMESPACE namespace: run '$0 identity' first"
  verifier_rbac > "$WORK/verifier-rbac.json"
  kadmin apply -f "$(native_path "$WORK/verifier-rbac.json")" >/dev/null
  pass "verifier identity $DISCOVERY_NAMESPACE/$VERIFIER_ACCOUNT: create SubjectAccessReviews, nothing else"
}

cmd_verifier_token() {
  require_cluster
  mkdir -p "$VERIFIER_DIR"
  chmod 700 "$VERIFIER_DIR"
  (
    umask 077
    kadmin create token "$VERIFIER_ACCOUNT" -n "$DISCOVERY_NAMESPACE" --duration "$TOKEN_DURATION" > "$VERIFIER_DIR/kubernetes_token"
  )
  kadmin config view --minify --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}' \
    | base64 -d > "$VERIFIER_DIR/cluster-ca.pem"
  {
    echo "api-server=$(api_server)"
    echo "ca-file=$(mixed_path "$VERIFIER_DIR/cluster-ca.pem")"
    echo "uid=$(cluster_uid)"
  } > "$VERIFIER_DIR/cluster.properties"
  pass "token for $DISCOVERY_NAMESPACE/$VERIFIER_ACCOUNT minted ($TOKEN_DURATION) into $VERIFIER_DIR"
}

cmd_verifier_denials() {
  require_cluster
  local namespaces first verb review out
  namespaces="$(covered_namespaces)"
  first="${namespaces%%,*}"
  PROBE_ACCOUNT="$VERIFIER_ACCOUNT"
  probe_kubeconfig
  # Control: what is granted works, so a denial below is not a network failure.
  review="$PROBE_DIR/review.json"
  echo '{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:default:default","resourceAttributes":{"verb":"get","resource":"pods","namespace":"default"}}}' > "$review"
  out="$(kprobe create --validate=false -f "$(native_path "$review")" -o 'jsonpath={.status.allowed}' --request-timeout=10s)" || fail "control review failed: the denial checks would be inconclusive"
  [[ "$out" == false ]] || fail "control review: unexpected answer '$out'"
  pass "control: the verifier identity asks the cluster what another account may do"
  expect_denied "read the cluster's identity" get namespace kube-system
  expect_denied "list namespaces" get namespaces
  expect_denied "list service accounts" get serviceaccounts -n "$first"
  expect_denied "read a RoleBinding" get rolebinding identivyr-discovery -n "$first"
  expect_denied "list RoleBindings" get rolebindings -A
  expect_denied "list ClusterRoleBindings" get clusterrolebindings
  expect_denied "delete a RoleBinding" delete rolebinding identivyr-discovery -n "$first"
  expect_denied "create a RoleBinding" create rolebinding idv-probe -n "$first" --clusterrole=view --serviceaccount=default:default
  expect_denied "read a Secret" get secret idv-canary -n "$first"
  expect_denied "list Secrets" get secrets -A
  expect_denied "list Pods" get pods -n "$first"
  expect_denied "impersonation" get namespace kube-system --as=system:admin
  expect_denied "mint a token" create token "$VERIFIER_ACCOUNT" -n "$DISCOVERY_NAMESPACE"
  for verb in get list watch create update patch delete deletecollection; do
    expect_no "$verb" rolebindings.rbac.authorization.k8s.io "$first"
  done
  expect_no create localsubjectaccessreviews.authorization.k8s.io "$first"
  expect_no escalate roles.rbac.authorization.k8s.io "$first"
  expect_no bind clusterroles.rbac.authorization.k8s.io
  expect_no impersonate users
  expect_no '*' '*'
  # The other identities did not gain it: only the verifier may ask about others.
  local other
  for other in "$DISCOVERY_ACCOUNT" "$EXECUTOR_ACCOUNT"; do
    [[ "$(kadmin auth can-i create subjectaccessreviews.authorization.k8s.io --as "system:serviceaccount:$DISCOVERY_NAMESPACE:$other" 2>/dev/null || true)" == no ]] \
      || fail "$other may ask about other accounts"
    pass "$other may not ask about other accounts"
  done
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

cmd_apply_bindings() { # file: a List of RoleBindings, all in the fixture namespaces
  require_cluster
  "$(python_cmd)" -c 'import json,sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
sys.exit(not items or any(i["kind"] != "RoleBinding" or not i["metadata"]["namespace"].startswith("idv-") for i in items))' \
    "$(native_path "$1")" || fail "$1 holds other objects than fixture RoleBindings"
  kadmin apply -f "$(native_path "$1")" >/dev/null
}

cmd_apply_remediation() { # file: the objects of the remediation scenario (M4-C), all named idv-rem-*
  require_cluster
  "$(python_cmd)" -c 'import json,sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
kinds = {"ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}
sys.exit(not items or any(i["kind"] not in kinds or not i["metadata"]["name"].startswith("idv-rem-")
                          or not i["metadata"].get("namespace", "idv-").startswith("idv-") for i in items))' \
    "$(native_path "$1")" || fail "$1 holds other objects than those of the remediation scenario"
  kadmin apply -f "$(native_path "$1")" >/dev/null
}

cmd_binding_exists() { # namespace name
  require_cluster
  [[ -n "$(kadmin get rolebinding "$2" -n "$1" --ignore-not-found -o name)" ]]
}

cmd_bindings() {
  require_cluster
  kadmin get clusterrolebindings,rolebindings -A -o json
}

cmd_cluster_bindings() { # the documented command itself: only kubectl is another one, with this lab's kubeconfig
  require_cluster
  command -v jq >/dev/null || fail "jq is not installed"
  local command
  command="$(sed -n '/<!-- approve-cluster-bindings -->/,/^```$/p' "$REPOSITORY/docs/using-governance-and-remediation.md" | sed '1,2d;$d')"
  [[ "$command" == kubectl* ]] || fail "the guide no longer has the command"
  kubectl() { kadmin "$@"; }
  eval "$command"
}

cmd_apply_cluster_binding() { # file: a List with one ClusterRoleBinding
  require_cluster
  "$(python_cmd)" -c 'import json,sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
sys.exit(len(items) != 1 or items[0]["kind"] != "ClusterRoleBinding" or not items[0]["metadata"]["name"].startswith("idv-"))' \
    "$(native_path "$1")" || fail "$1 holds something else than one ClusterRoleBinding of this lab"
  kadmin apply -f "$(native_path "$1")" >/dev/null
}

cmd_delete_cluster_binding() { # name
  require_cluster
  [[ "${1:-}" == idv-* ]] || fail "usage: $0 delete-cluster-binding NAME (idv-* only)"
  kadmin delete clusterrolebinding "$1" >/dev/null
}

cmd_recreate_binding() { # file name: creates again one RoleBinding of the remediation scenario, with a new UID
  require_cluster
  "$(python_cmd)" -c 'import json,sys
print(json.dumps(next(i for i in json.load(open(sys.argv[1], encoding="utf-8"))["items"]
                      if i["kind"] == "RoleBinding" and i["metadata"]["name"] == sys.argv[2] and sys.argv[2].startswith("idv-rem-"))))' \
    "$(native_path "$1")" "$2" > "$WORK/binding.json" || fail "no RoleBinding $2 in $1"
  kadmin create -f "$(native_path "$WORK/binding.json")" >/dev/null
}

cmd_delete_binding() { # namespace name
  require_cluster
  [[ "${1:-}" == idv-* && "${2:-}" == idv-* ]] || fail "usage: $0 delete-binding NAMESPACE NAME (fixture objects only)"
  kadmin delete rolebinding "$2" -n "$1" >/dev/null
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
  discovery-rbac) [[ $# == 2 ]] || fail "usage: $0 discovery-rbac NAMESPACES"; discovery_rbac "$2" ;;
  workloads-rbac) [[ $# == 2 ]] || fail "usage: $0 workloads-rbac NAMESPACES"; workloads_rbac "$2" ;;
  token) cmd_token ;;
  denials) cmd_denials ;;
  executor-identity) cmd_executor_identity ;;
  executor-token) cmd_executor_token ;;
  executor-denials) cmd_executor_denials ;;
  verifier-identity) cmd_verifier_identity ;;
  verifier-token) cmd_verifier_token ;;
  verifier-denials) cmd_verifier_denials ;;
  recreate) shift; cmd_recreate "$@" ;;
  apply-bindings) shift; cmd_apply_bindings "$@" ;;
  apply-remediation) shift; cmd_apply_remediation "$@" ;;
  recreate-binding) shift; cmd_recreate_binding "$@" ;;
  binding-exists) shift; cmd_binding_exists "$@" ;;
  delete-binding) shift; cmd_delete_binding "$@" ;;
  bindings) cmd_bindings ;;
  cluster-bindings) cmd_cluster_bindings ;;
  apply-cluster-binding) shift; cmd_apply_cluster_binding "$@" ;;
  delete-cluster-binding) shift; cmd_delete_cluster_binding "$@" ;;
  facts) cmd_facts ;;
  exposure) require_cluster; cmd_check_exposure ;;
  status) cmd_status ;;
  teardown) cmd_teardown ;;
  *)
    sed -n '2,54p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
