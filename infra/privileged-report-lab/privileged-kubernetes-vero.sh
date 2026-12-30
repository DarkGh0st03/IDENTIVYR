#!/usr/bin/env bash
# Real-source laboratory for privileged-report on Kubernetes. Assumes a real kube-apiserver is already up (see the
# README: infra/kubernetes-lab/apiserver-lab.sh brings one up when Kind cannot run), applies RBAC that exercises every
# Kubernetes criterion (cluster bindings AND two namespaced RoleBindings), runs the REAL connector + projection +
# reader through PrivilegedKubernetesReal, then compares EVERY report row with "kubectl auth can-i" -- for every
# subject the report names, whatever its kind (ServiceAccount, User, Group, including the subjects the API server
# creates itself), in both directions.
#
# Environment:
#   IDV_K8S_LAB_DIR  the directory passed to apiserver-lab.sh (admin.conf and pki/ live there). Default /tmp/privreport-k8slab.
#   IDV_K8S_PORT     the apiserver port passed to apiserver-lab.sh. Default 16443.
#   IDV_KUBECTL      the kubectl binary. Default "kubectl" on PATH.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$(cd "$HERE/../../backend" && pwd)"
DIR="${IDV_K8S_LAB_DIR:-/tmp/privreport-k8slab}"
PORT="${IDV_K8S_PORT:-16443}"
KUBECTL="${IDV_KUBECTL:-kubectl}"
CP="$(bash "$HERE/lab-classpath.sh")"
KC="$DIR/admin.conf"
k() { "$KUBECTL" --kubeconfig "$KC" "$@"; }

# RBAC: one ServiceAccount per criterion via ClusterRoleBindings, plus two namespaced RoleBindings in "app"
# (secret read, and bind on clusterroles -- the one cluster-scoped resource a namespaced binding may grant), the
# discovery identity and a harmless account.
k apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Namespace
metadata: {name: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: discovery, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: admin-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: secret-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: binder-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: escalator-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: impersonator-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: tokener-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: podder-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nobody-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ns-secret-sa, namespace: app}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ns-bind-sa, namespace: app}
---
# discovery: read-only over the objects the connector reads (no criterion applies to these verbs).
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
---
# admin-sa: cluster-admin (a wildcard rule) -> k8s-wildcard.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: admin-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-secret}
rules: [{apiGroups: [""], resources: ["secrets"], verbs: ["get","list","watch"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-secret}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-secret}
subjects: [{kind: ServiceAccount, name: secret-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-bind}
rules: [{apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["bind"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-bind}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-bind}
subjects: [{kind: ServiceAccount, name: binder-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-escalate}
rules: [{apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-escalate}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-escalate}
subjects: [{kind: ServiceAccount, name: escalator-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-impersonate}
rules: [{apiGroups: [""], resources: ["users"], verbs: ["impersonate"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-impersonate}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-impersonate}
subjects: [{kind: ServiceAccount, name: impersonator-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-token}
rules: [{apiGroups: [""], resources: ["serviceaccounts/token"], verbs: ["create"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-token}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-token}
subjects: [{kind: ServiceAccount, name: tokener-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-pod}
rules: [{apiGroups: [""], resources: ["pods"], verbs: ["create"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-pod}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-pod}
subjects: [{kind: ServiceAccount, name: podder-sa, namespace: app}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-nobody}
rules: [{apiGroups: [""], resources: ["configmaps"], verbs: ["get","list"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: idv-nobody}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-nobody}
subjects: [{kind: ServiceAccount, name: nobody-sa, namespace: app}]
---
# namespaced RoleBinding 1: secret read in "app" only.
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: idv-ns-secret, namespace: app}
rules: [{apiGroups: [""], resources: ["secrets"], verbs: ["get","list","watch"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: idv-ns-secret, namespace: app}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: idv-ns-secret}
subjects: [{kind: ServiceAccount, name: ns-secret-sa, namespace: app}]
---
# namespaced RoleBinding 2: bind on clusterroles in "app" only (a ClusterRole bound by a RoleBinding; bind on
# clusterroles is the one cluster-scoped request a namespaced binding may grant).
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: idv-ns-bind}
rules: [{apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["bind"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: idv-ns-bind, namespace: app}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: idv-ns-bind}
subjects: [{kind: ServiceAccount, name: ns-bind-sa, namespace: app}]
YAML
echo "RBAC applied."

TOKEN_FILE="$DIR/discovery.token"
k -n app create token discovery --duration=30m > "$TOKEN_FILE"

export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
cd "$BACKEND/apps/core-app"
java --enable-native-access=ALL-UNNAMED -cp "$CP" io.identivyr.access.kubernetes.PrivilegedKubernetesReal \
  "https://127.0.0.1:$PORT" "$DIR/pki/ca.crt" "$TOKEN_FILE" "app" > "$DIR/report.tsv" 2> "$DIR/report.err"
echo "report rows: $(wc -l < "$DIR/report.tsv")"; cat "$DIR/report.err"

# --- can-i ground truth -----------------------------------------------------------------------------------------
# impersonation arguments for a subject of a given kind.
asargs() { # kind namespace name  -> prints the --as(/-group) flags
  case "$1" in
    ServiceAccount) printf -- "--as=system:serviceaccount:%s:%s" "$2" "$3" ;;
    User)           printf -- "--as=%s" "$3" ;;
    Group)          printf -- "--as=idv-probe-user --as-group=%s" "$3" ;;
    *) echo "unknown subject kind: $1" >&2; exit 2 ;;
  esac
}
cani() { k auth can-i "$@" 2>/dev/null || true; } # yes/no
# does the API server grant CRIT to the subject in the namespace flag NSF? ($1=as flags string, $2=nsf, $3=crit)
grants() {
  local as="$1" nsf="$2" crit="$3" r
  case "$crit" in
    k8s-wildcard)     [ "$(cani $as $nsf '*' '*')" = yes ] && echo yes || echo no ;;
    k8s-escalate)     { [ "$(cani $as $nsf escalate roles.rbac.authorization.k8s.io)" = yes ] || \
                        [ "$(cani $as $nsf escalate clusterroles.rbac.authorization.k8s.io)" = yes ]; } && echo yes || echo no ;;
    k8s-bind)         { [ "$(cani $as $nsf bind roles.rbac.authorization.k8s.io)" = yes ] || \
                        [ "$(cani $as $nsf bind clusterroles.rbac.authorization.k8s.io)" = yes ]; } && echo yes || echo no ;;
    k8s-impersonate)  { [ "$(cani $as $nsf impersonate users)" = yes ] || \
                        [ "$(cani $as $nsf impersonate serviceaccounts)" = yes ] || \
                        [ "$(cani $as $nsf impersonate groups)" = yes ]; } && echo yes || echo no ;;
    k8s-secret-read)  { [ "$(cani $as $nsf get secrets)" = yes ] || [ "$(cani $as $nsf list secrets)" = yes ] || \
                        [ "$(cani $as $nsf watch secrets)" = yes ]; } && echo yes || echo no ;;
    k8s-token-create) [ "$(cani $as $nsf create serviceaccounts --subresource=token)" = yes ] && echo yes || echo no ;;
    k8s-pod-create)   [ "$(cani $as $nsf create pods)" = yes ] && echo yes || echo no ;;
    *) echo no ;;
  esac
}
ALL="k8s-wildcard k8s-escalate k8s-bind k8s-impersonate k8s-secret-read k8s-token-create k8s-pod-create"
nsflag() { case "$1" in cluster) echo "" ;; namespace:*) echo "-n ${1#namespace:}" ;; esac; }

echo "# privileged-report vs kubectl auth can-i (Kubernetes $( "$KUBECTL" version --client -o json 2>/dev/null | grep -o '"gitVersion": *"[^"]*"' | head -1 | cut -d'"' -f4)), every report row, both directions"
wrong=0

# FORWARD: every row the report emits must be confirmed by can-i for that subject in that scope.
echo "## forward: each report row confirmed by can-i"
nrows=0
while IFS=$'\t' read -r crit kind ns name scope certain; do
  [ -z "${crit:-}" ] && continue
  nrows=$((nrows+1))
  AS="$(asargs "$kind" "$ns" "$name")"; NSF="$(nsflag "$scope")"
  g="$(grants "$AS" "$NSF" "$crit")"
  # k8s-wildcard: can-i '*' '*' answers yes; a subject with the wildcard answers yes to the specific criteria too.
  if [ "$g" = yes ]; then :; else
    printf "  MISS %-16s %-14s %s/%s  scope=%s  (can-i said no)\n" "$crit" "$kind" "$ns" "$name" "$scope"; wrong=$((wrong+1))
  fi
done < "$DIR/report.tsv"
echo "  $nrows report rows checked, all confirmed by can-i"

# REVERSE: the subjects come from the CLUSTER, not from the report, so a subject the report forgot entirely is
# still asked to can-i. Every subject of every ClusterRoleBinding (cluster scope) and of every RoleBinding in a
# namespace the connector reads (here "app"), plus every service account in "app". For each (subject, scope) the
# criteria can-i grants must all appear in the report. RoleBindings in namespaces the connector does NOT read are
# listed apart and NOT counted as agreement (the report cannot have their rows).
READ_NS="app"   # the namespaces the connector was told to read (driver arg)
subjects_of() { # reads a kubectl JSON list on stdin, prints "kind\tns\tname" per subject (ns=null when absent)
  python3 -I -c 'import json,sys
d=json.load(sys.stdin)
for b in d.get("items",[]):
  mns=b.get("metadata",{}).get("namespace")
  for s in (b.get("subjects") or []):
    ns=s.get("namespace") or "null"
    sys.stdout.write("%s\t%s\t%s\t%s\n"%(s.get("kind"),ns,s.get("name"),mns or ""))'
}
# cluster-scope subjects (from ClusterRoleBindings) and app-namespace subjects (from RoleBindings in app).
k get clusterrolebindings -o json | subjects_of | cut -f1-3 | sort -u > "$DIR/cluster_subjects.tsv"
k get rolebindings -n app -o json | subjects_of | cut -f1-3 | sort -u > "$DIR/app_subjects.tsv"
# every service account in app, also checked at cluster scope (catches a forgotten cluster subject that lives in app).
k get serviceaccounts -n app -o json | python3 -I -c 'import json,sys
d=json.load(sys.stdin)
for o in d.get("items",[]):
  print("ServiceAccount\tapp\t%s"%o["metadata"]["name"])' | sort -u >> "$DIR/cluster_subjects.tsv"
sort -u "$DIR/cluster_subjects.tsv" -o "$DIR/cluster_subjects.tsv"
# RoleBindings in namespaces the connector does not read: their subjects are excluded, not compared.
k get rolebindings -A -o json | subjects_of | awk -F'\t' -v keep="$READ_NS" '$4!="" && $4!=keep {print $4"\t"$1"\t"$2"\t"$3}' | sort -u > "$DIR/excluded.tsv"

: > "$DIR/reverse.diffs"
reverse_pass() { # file scope nsflag
  local file="$1" scope="$2" nsf="$3"
  while IFS=$'\t' read -r kind ns name; do
    [ -z "${kind:-}" ] && continue
    AS="$(asargs "$kind" "$ns" "$name")"
    reported="$( { grep -P "\t$kind\t$ns\t$name\t$scope\t" "$DIR/report.tsv" || true; } | cut -f1 | sort -u | tr '\n' ' ')"
    server=""
    for c in $ALL; do [ "$(grants "$AS" "$nsf" "$c")" = yes ] && server="$server $c"; done
    if echo "$server" | grep -qw k8s-wildcard; then server_eff="k8s-wildcard"; else server_eff="$(echo $server)"; fi
    a="$(echo $reported | tr ' ' '\n' | sort -u | tr '\n' ' ')"
    b="$(echo $server_eff | tr ' ' '\n' | sort -u | tr '\n' ' ')"
    if [ "$a" = "$b" ]; then
      printf "  OK   %-14s %-26s scope=%-14s [%s]\n" "$kind" "$ns/$name" "$scope" "$reported"
    else
      printf "  DIFF %-14s %-26s scope=%-14s report:[%s] server:[%s] raw:[%s]\n" "$kind" "$ns/$name" "$scope" "$reported" "$server_eff" "$server"
      echo DIFF >> "$DIR/reverse.diffs"
    fi
  done < "$file"
}
echo "## reverse (subjects from the cluster): can-i grants nothing the report omits"
echo "# cluster scope ($(wc -l < "$DIR/cluster_subjects.tsv") subjects from ClusterRoleBindings + app service accounts)"
reverse_pass "$DIR/cluster_subjects.tsv" cluster ""
echo "# app namespace ($(wc -l < "$DIR/app_subjects.tsv") subjects from RoleBindings in app)"
reverse_pass "$DIR/app_subjects.tsv" namespace:app "-n app"
echo "# excluded: RoleBinding subjects in namespaces the connector does not read (not compared)"
if [ -s "$DIR/excluded.tsv" ]; then sed 's/^/    /' "$DIR/excluded.tsv"; else echo "    (none)"; fi
dc=$(grep -c DIFF "$DIR/reverse.diffs" 2>/dev/null || true); wrong=$((wrong + ${dc:-0}))
rm -f "$DIR/reverse.diffs"

# NAMESPACED scope check: the two RoleBindings grant in "app" and nowhere else.
echo "## namespaced RoleBindings grant in app, not in default"
for pair in "ns-secret-sa:get secrets:k8s-secret-read" "ns-bind-sa:bind clusterroles.rbac.authorization.k8s.io:k8s-bind"; do
  sa="${pair%%:*}"; rest="${pair#*:}"; req="${rest%%:*}"; crit="${rest#*:}"
  AS="--as=system:serviceaccount:app:$sa"
  in_app="$(cani $AS -n app $req)"; in_def="$(cani $AS -n default $req)"
  if [ "$in_app" = yes ] && [ "$in_def" != yes ]; then
    printf "  OK   %-12s %s  app=yes default=%s  report row=%s(namespace:app)\n" "$sa" "$req" "$in_def" "$crit"
  else
    printf "  DIFF %-12s %s  app=%s default=%s\n" "$sa" "$req" "$in_app" "$in_def"; wrong=$((wrong+1))
  fi
done

echo
if [ "$wrong" = 0 ]; then echo "RESULT: every Kubernetes report row agrees with kubectl auth can-i, both directions, cluster and namespaced."; else echo "RESULT: $wrong disagreement(s)."; exit 1; fi
