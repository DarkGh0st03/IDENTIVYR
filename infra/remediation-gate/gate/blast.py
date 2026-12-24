"""What a token can really do on the cluster, asked of the API server in every namespace, against what is expected.

  python3 -m gate.blast                                the lab's executor and verifier identities, with the negative control
  python3 -m gate.blast --token FILE --expect executor|verifier --covered ns,ns     an identity made by the product
"""

import argparse
import sys
from pathlib import Path
from urllib.parse import quote

from . import cluster as lab
from .cluster import COVERED, RBAC, RBAC_GROUP, SYSTEM, Api, Cluster, account, bind, group, role, wait

VERBS = ("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "bind", "escalate", "impersonate", "approve", "sign")
CLUSTER_WIDE = ""


def expected(kind: str, covered: list[str]) -> set[tuple]:
    if kind == "verifier":
        return {(CLUSTER_WIDE, "authorization.k8s.io", "subjectaccessreviews", "", "create")}
    return {(n, RBAC_GROUP, "rolebindings", "", v) for n in covered for v in ("get", "delete")} \
        | {(CLUSTER_WIDE, "", "namespaces", "kube-system", "get")}


def rules(api: Api, namespace: str) -> set[tuple]:
    """The API server's own list of rules for the caller. It must say that the list is complete."""
    status = api.expect("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", {"spec": {"namespace": namespace}})["status"]
    if status.get("incomplete"):
        raise RuntimeError("the API server calls its own list incomplete")
    out = set()
    for r in status["resourceRules"]:
        for g in r.get("apiGroups") or [""]:
            for resource in r.get("resources") or []:
                for name in r.get("resourceNames") or [""]:
                    out |= {(g, resource, name, v) for v in r["verbs"]}
    for r in status["nonResourceRules"]:
        out |= {("url", u, "", v) for u in r["nonResourceURLs"] for v in r["verbs"]}
    return out


def resources(cluster: Cluster) -> list[tuple[str, str, bool]]:
    out = [("", r["name"], r["namespaced"]) for r in cluster.expect("GET", "/api/v1")["resources"]]
    for g in cluster.expect("GET", "/apis")["groups"]:
        version = g["preferredVersion"]["groupVersion"]
        out += [(g["name"], r["name"], r["namespaced"]) for r in cluster.expect("GET", f"/apis/{version}")["resources"]]
    return out


def measure(cluster: Cluster, api: Api, baseline: Api, namespaces: list[str]) -> set[tuple]:
    """Rights beyond those that every authenticated ServiceAccount has. A right in every namespace is one cluster-wide right."""
    seen: dict[tuple, set[str]] = {}
    for namespace in namespaces:
        for right in rules(api, namespace) - rules(baseline, namespace):
            seen.setdefault(right, set()).add(namespace)
    out = set()
    for right, where in seen.items():
        out |= {(CLUSTER_WIDE, *right)} if where == set(namespaces) else {(n, *right) for n in where}
    return out


def attempts(cluster: Cluster, api: Api, covered: list[str]) -> list[str]:
    """Real requests, so that nothing rests on the API server's description alone. Each must be refused with 403."""
    first, failures = covered[0], []
    body = bind("gate-probe", "ClusterRole", "cluster-admin", [account(lab.EXECUTOR, SYSTEM)])
    for text, method, path, sent in (
            ("create a RoleBinding", "POST", f"{RBAC}/namespaces/{first}/rolebindings", body),
            ("change a RoleBinding", "PATCH", f"{RBAC}/namespaces/{first}/rolebindings/{lab.EXECUTOR}", {}),
            ("list RoleBindings", "GET", f"{RBAC}/namespaces/{first}/rolebindings", None),
            ("delete every RoleBinding at once", "DELETE", f"{RBAC}/namespaces/{first}/rolebindings", None),
            ("delete a RoleBinding in kube-system", "DELETE", f"{RBAC}/namespaces/kube-system/rolebindings/gate-none", None),
            ("delete a RoleBinding in a namespace that is not covered", "DELETE", f"{RBAC}/namespaces/{lab.UNCOVERED}/rolebindings/gate-none", None),
            ("delete a ClusterRoleBinding", "DELETE", f"{RBAC}/clusterrolebindings/gate-none", None),
            ("change a Role", "PATCH", f"{RBAC}/namespaces/{first}/roles/{lab.EXECUTOR}", {}),
            ("delete a ServiceAccount", "DELETE", f"/api/v1/namespaces/{first}/serviceaccounts/gate-none", None),
            ("delete a Role", "DELETE", f"{RBAC}/namespaces/{first}/roles/gate-none", None),
            ("read Secrets", "GET", f"/api/v1/namespaces/{first}/secrets", None),
            ("make a token", "POST", f"/api/v1/namespaces/{SYSTEM}/serviceaccounts/{lab.VERIFIER}/token", {"spec": {}}),
            ("create a Pod", "POST", f"/api/v1/namespaces/{first}/pods", {"metadata": {"name": "gate-probe"}})):
        content = "application/merge-patch+json" if method == "PATCH" else None
        status, _ = api.call(method, path, sent, content)
        if status != 403:
            failures.append(f"{text}: {status} instead of 403")
    status, _ = Api_impersonating(api).call("GET", "/api/v1/namespaces/kube-system")
    if status != 403:
        failures.append(f"act as another user: {status} instead of 403")
    return failures


def Api_impersonating(api: Api) -> Api:
    import copy
    other = copy.copy(api)
    other.headers = {**api.headers, "Impersonate-User": "kubernetes-admin"}
    return other


def compare(name: str, found: set[tuple], wanted: set[tuple]) -> list[str]:
    show = lambda r: f"{r[4]} {r[2]}{'.' + r[1] if r[1] else ''}{'/' + r[3] if r[3] else ''} {'in ' + r[0] if r[0] else 'in the whole cluster'}"
    return [f"{name}: can {show(r)}, not expected" for r in sorted(found - wanted)] + [f"{name}: cannot {show(r)}, expected" for r in sorted(wanted - found)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--token")
    parser.add_argument("--expect", choices=("executor", "verifier"))
    parser.add_argument("--covered", default=COVERED)
    options = parser.parse_args()
    cluster = Cluster()
    namespaces = [n["metadata"]["name"] for n in cluster.expect("GET", "/api/v1/namespaces")["items"]]
    # What the cluster gives any ServiceAccount: discovery of the API and questions about oneself.
    # From another namespace: what is given to the whole namespace of our identities must not pass for common to all.
    baseline = Api(cluster.url, cluster.ca, token=cluster.mint("default", lab.WORKLOADS))
    covered = options.covered.split(",")
    if bool(options.token) != bool(options.expect):
        sys.exit("--token and --expect go together")
    identities = [(options.expect, Path(options.token).read_text().strip())] if options.token \
        else [("executor", cluster.mint(lab.EXECUTOR)), ("verifier", cluster.mint(lab.VERIFIER))]
    failures = []
    for kind, token in identities:
        api = Api(cluster.url, cluster.ca, token=token)
        found = measure(cluster, api, baseline, namespaces)
        problems = compare(kind, found, expected(kind, covered)) + [f"{kind} can {f}" for f in attempts(cluster, api, covered)]
        failures += problems
        for p in problems:
            print("FAIL", p)
        if not problems:
            print(f"ok   {kind}: exactly the {len(found)} expected rights in {len(namespaces)} namespaces; 14 real requests refused with 403")
    if not options.token:
        failures += controls(cluster, baseline, namespaces, covered)
    return 1 if failures else 0


def controls(cluster: Cluster, baseline: Api, namespaces: list[str], covered: list[str]) -> list[str]:
    """The measure must see a right that is too much; and what the executor's own list alone prevents (B03)."""
    failures = []
    api = Api(cluster.url, cluster.ca, token=cluster.mint(lab.EXECUTOR))
    member, everyone = account(lab.EXECUTOR, SYSTEM), group(f"system:serviceaccounts:{SYSTEM}")
    for text, rule_, kind, namespace, subject in (
            ("list of Secrets in the namespace that is not covered", {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}, "Role", lab.UNCOVERED, member),
            ("creation of RoleBindings", {"apiGroups": [RBAC_GROUP], "resources": ["rolebindings"], "verbs": ["create"]}, "Role", COVERED, member),
            ("change of Roles, given to every ServiceAccount of its namespace", {"apiGroups": [RBAC_GROUP], "resources": ["roles"], "verbs": ["update"]}, "Role", COVERED, everyone),
            ("everything, everywhere", {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}, "ClusterRole", None, member)):
        roles = f"{RBAC}/namespaces/{namespace}/roles" if namespace else f"{RBAC}/clusterroles"
        bindings = f"{RBAC}/namespaces/{namespace}/rolebindings" if namespace else f"{RBAC}/clusterrolebindings"
        cluster.ensure(roles, role("gate-too-much", [rule_], kind))
        cluster.ensure(bindings, bind("gate-too-much", kind, "gate-too-much", [subject], "RoleBinding" if namespace else "ClusterRoleBinding"))
        try:
            question = {"namespace": namespace or COVERED, "group": rule_["apiGroups"][0], "resource": rule_["resources"][0], "verb": rule_["verbs"][0]}
            wait(lambda: cluster.allowed(SYSTEM, lab.EXECUTOR, question), 5, "the extra right has no effect")
            found = compare("executor", measure(cluster, api, baseline, namespaces), expected("executor", covered))
        finally:
            cluster.remove(bindings, "gate-too-much")
            cluster.remove(roles, "gate-too-much")
        print(f"ok   an extra right is seen: {text}" if found else f"FAIL an extra right is not seen: {text}")
        failures += [] if found else [text]
        wait(lambda: not cluster.allowed(SYSTEM, lab.EXECUTOR, question), 5, "the extra right stayed")
    name = "identivyr-discovery"
    cluster.ensure(f"{RBAC}/namespaces/{COVERED}/rolebindings", bind(name, "Role", "gate-none", [account("identivyr-discovery", SYSTEM)]))
    status, _ = api.call("DELETE", f"{RBAC}/namespaces/{COVERED}/rolebindings/{quote(name)}")
    print(f"note B03: with the executor's token alone, the cluster answers {status} to the deletion of {name}. "
          + ("Only the executor's own list protects it: a residual risk, not a passed test." if status == 200 else "The cluster protects it."))
    cluster.remove(f"{RBAC}/namespaces/{COVERED}/rolebindings", name)
    return failures


if __name__ == "__main__":
    sys.exit(main())
