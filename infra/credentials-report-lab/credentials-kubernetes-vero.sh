#!/usr/bin/env bash
# Real-source laboratory for credentials-report on Kubernetes. Assumes a real kube-apiserver is up
# (infra/kubernetes-lab/apiserver-lab.sh). It creates service accounts that reference Secrets (in .secrets and
# .imagePullSecrets), runs the REAL KubernetesConnector as the discovery identity through the real
# store/projection/loader (PublishedSource) and the SAME reader the command uses (CredentialsKubernetes), and compares
# the referenced-secret rows with the service accounts' own .secrets / .imagePullSecrets, in both directions.
#
# Environment: IDV_K8S_LAB_DIR (default /tmp/credreport-k8slab), IDV_K8S_PORT (default 16443), IDV_KUBECTL.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../backend" && pwd)"
DIR="${IDV_K8S_LAB_DIR:-/tmp/credreport-k8slab}"
PORT="${IDV_K8S_PORT:-16443}"
KUBECTL="${IDV_KUBECTL:-kubectl}"
KC="$DIR/admin.conf"
k() { "$KUBECTL" --kubeconfig "$KC" "$@"; }

k apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Namespace
metadata: {name: app}
---
apiVersion: v1
kind: Secret
metadata: {name: sec-a, namespace: app}
type: Opaque
stringData: {k: v}
---
apiVersion: v1
kind: Secret
metadata: {name: sec-b, namespace: app}
type: Opaque
stringData: {k: v}
---
apiVersion: v1
kind: Secret
metadata: {name: pull-a, namespace: app}
type: kubernetes.io/dockerconfigjson
stringData: {".dockerconfigjson": "{}"}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: discovery, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: app1, namespace: app}
secrets: [{name: sec-a}]
imagePullSecrets: [{name: pull-a}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: app2, namespace: app}
secrets: [{name: sec-a}, {name: sec-b}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: app3, namespace: app}
---
# app4 references a Secret that does NOT exist: the report must still list the reference (cited != present)
apiVersion: v1
kind: ServiceAccount
metadata: {name: app4, namespace: app}
secrets: [{name: sec-does-not-exist}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-discovery}
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles","clusterrolebindings","roles","rolebindings"]
    verbs: ["get","list","watch"]
  - apiGroups: [""]
    resources: ["serviceaccounts","namespaces"]
    verbs: ["get","list","watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-discovery}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-discovery}
subjects: [{kind: ServiceAccount, name: discovery, namespace: app}]
YAML
echo "service accounts and secrets applied."

TOKEN_FILE="$DIR/discovery.token"
k -n app create token discovery --duration=30m > "$TOKEN_FILE"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS || true
CP="$(bash "$HERE/lab-classpath.sh")"
cd "$BACKEND/apps/core-app"
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.kubernetes.CredentialsKubernetesReal \
  "https://127.0.0.1:$PORT" "$DIR/pki/ca.crt" "$TOKEN_FILE" "app" > "$DIR/report.tsv" 2> "$DIR/report.err"

RESULT="$HERE/kubernetes-real.txt"
# ground truth: each SA's own .secrets / .imagePullSecrets
k get serviceaccounts -n app -o json | python3 -I -c '
import json,sys
d=json.load(sys.stdin)
for o in d.get("items",[]):
    ns=o["metadata"]["namespace"]; name=o["metadata"]["name"]
    for s in (o.get("secrets") or []): print("%s\t%s\t%s\tsecrets"%(ns,name,s.get("name")))
    for s in (o.get("imagePullSecrets") or []): print("%s\t%s\t%s\timagePullSecrets"%(ns,name,s.get("name")))
' | sort -u > "$DIR/truth.tsv"
# which referenced Secret names actually exist as Secret objects (to show cited != present)
k get secrets -n app -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort -u > "$DIR/secrets.txt"

python3 -I - "$DIR/report.tsv" "$DIR/truth.tsv" "$RESULT" "$DIR/secrets.txt" <<'PY'
import sys
report_path, truth_path, out_path, secrets_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
rep = set()
for ln in open(report_path):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 4: rep.add((p[0], p[1], p[2], p[3]))   # ns, sa, secret, field
truth = set(tuple(l.rstrip("\n").split("\t")) for l in open(truth_path) if l.strip())
exists = set(l.strip() for l in open(secrets_path) if l.strip())
def ann(r): return "   <- cited but no Secret object exists" if r[2] not in exists else ""
only_rep = sorted(rep - truth)
only_srv = sorted(truth - rep)
dangling = sorted(r for r in rep if r[2] not in exists)
with open(out_path, "w") as o:
    o.write("# credentials-report vs the service accounts' own secret references (Kubernetes), both directions\n")
    o.write("# real KubernetesConnector -> real projection/loader -> CredentialsKubernetes reader\n")
    o.write("# The laboratory drives the connector and the reader directly; it does NOT run the credentials-report CLI command.\n\n")
    o.write("report referenced-secret rows (ns  sa  secret  field):\n")
    for r in sorted(rep): o.write("  " + "  ".join(r) + ann(r) + "\n")
    o.write("\nservice-account references from the cluster:\n")
    for r in sorted(truth): o.write("  " + "  ".join(r) + ann(r) + "\n")
    o.write("\n")
    if dangling: o.write("cited-but-absent Secret(s) still listed by the report: %s\n" % [r[2] for r in dangling])
    if only_rep: o.write("only in report: %s\n" % only_rep)
    if only_srv: o.write("only in cluster: %s\n" % only_srv)
    ok = (not only_rep) and (not only_srv) and len(rep) > 0 and len(dangling) >= 1
    o.write("RESULT: " + ("every (service account, secret) row matches the cluster, both directions, including a Secret that is cited but does not exist.\n"
                          if ok else "DISAGREEMENT (see above).\n"))
print(open(out_path).read())
sys.exit(0 if ok else 1)
PY
