#!/usr/bin/env python3
"""The relationships of a cluster as kubectl shows them: kubernetes_edges.py KUBECTL KUBECONFIG NAMESPACE...

Rules and subjects have no identifier in Kubernetes. Theirs is computed here again from its description in
docs/08-engineering/m2-4-kubernetes-rbac.md: the uid of the holder and the SHA-256 of the content.
"""
import hashlib
import json
import subprocess
import sys

kubectl, config, *namespaces = sys.argv[1:]


def get(kind, *where):
    return json.loads(subprocess.run([kubectl, "--kubeconfig", config, "get", kind, "-o", "json", *where], check=True,
                                     capture_output=True).stdout)["items"]


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def edge(*parts):
    print("\t".join(parts))


def uid(item):
    return item["metadata"]["uid"]


def rules(kind, item):
    parts = ("apiGroups", "resources", "verbs", "resourceNames", "nonResourceURLs")
    for d in {digest([sorted(set(r.get(p) or [])) for p in parts]) for r in item.get("rules") or []}:
        edge(kind, uid(item), "k8s.has-rule", "k8s.policy-rule", f"{uid(item)}:{d}")


def binding(kind, item, namespace):
    ref = item["roleRef"]
    target = roles.get((namespace if ref["kind"] == "Role" else None, ref["name"]))
    if target:
        edge(kind, uid(item), "k8s.binds-role", "k8s.role" if ref["kind"] == "Role" else "k8s.cluster-role", target)
    subjects = {(s["kind"], s.get("apiGroup", ""), s.get("namespace") or (namespace if s["kind"] == "ServiceAccount" else "") or "", s["name"])
                for s in item.get("subjects") or []}
    for s in subjects:
        subject = f"{uid(item)}:{digest(list(s))}"
        edge(kind, uid(item), "k8s.has-subject", "k8s.binding-subject", subject)
        if s[0] == "ServiceAccount" and (s[2], s[3]) in accounts:
            edge("k8s.binding-subject", subject, "k8s.subject-service-account", "k8s.service-account", accounts[s[2], s[3]])


spaces = {n["metadata"]["name"]: uid(n) for n in get("namespaces")}
read = {n: {kind: get(kind, "-n", n) for kind in ("serviceaccounts", "roles", "rolebindings")} for n in namespaces}
cluster_roles = get("clusterroles")
accounts = {(n, a["metadata"]["name"]): uid(a) for n in namespaces for a in read[n]["serviceaccounts"]}
roles = {(None, r["metadata"]["name"]): uid(r) for r in cluster_roles} | {(n, r["metadata"]["name"]): uid(r) for n in namespaces for r in read[n]["roles"]}
for n in namespaces:
    for plural, kind in (("serviceaccounts", "k8s.service-account"), ("roles", "k8s.role"), ("rolebindings", "k8s.role-binding")):
        for item in read[n][plural]:
            edge(kind, uid(item), "k8s.in-namespace", "k8s.namespace", spaces[n])
    for r in read[n]["roles"]:
        rules("k8s.role", r)
    for b in read[n]["rolebindings"]:
        binding("k8s.role-binding", b, n)
for r in cluster_roles:
    rules("k8s.cluster-role", r)
for b in get("clusterrolebindings"):
    binding("k8s.cluster-role-binding", b, None)
