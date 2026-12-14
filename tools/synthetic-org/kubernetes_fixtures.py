"""Kubernetes RBAC fixtures of the synthetic organization (M1.2; ADR-039).

``export_kubernetes`` turns a validated dataset into two files in two different directories:

  * ``fixtures.json``: a Kubernetes ``List`` of synthetic objects for the lab cluster (namespaces,
    service accounts, roles, cluster roles, bindings and one canary Secret). The lab's provisioning
    identity applies it; the connector never reads it.
  * ``evaluation.json``: what discovery is expected to find, for comparison after a run. It is
    evaluation ground truth: it is never given to the connector or the read plane.

Derived from ``organization.json`` only (never ``ground-truth.json``): the Kubernetes namespaces of the
dataset (resources of the ``kubernetes`` system), its Kubernetes service-account NHIs, and the grants on
those namespaces (read, write, use) as RoleBindings. A bounded, deterministic subset is exported, so the
lab cluster stays small. Every name starts with ``idv-`` or is a dataset name placed in an ``idv-``
namespace, so the lab can scope every destructive step to these objects.

The canary Secret holds a synthetic marker, not a credential: discovery must never read it, and the lab
checks that its value appears nowhere in the platform database or the logs.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import synthetic_org as so

FIXTURES_FILE = "fixtures.json"
EVALUATION_FILE = "evaluation.json"
EVALUATION_SCHEMA = "identivyr.kubernetes-evaluation/v1"
DEFAULT_NAMESPACES = 4
MAX_NAMESPACES = 12
OUTSIDE_NAMESPACE = "idv-outside"
LAB_LABEL = {"app.kubernetes.io/part-of": "identivyr-lab"}
AGGREGATE_LABEL = "rbac.authorization.k8s.io/aggregate-to-idv-view"
RBAC_GROUP = "rbac.authorization.k8s.io"
DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


def _rule(groups=None, resources=None, verbs=(), names=None, urls=None) -> dict:
    rule = {}
    if groups is not None:
        rule["apiGroups"] = list(groups)
    if resources is not None:
        rule["resources"] = list(resources)
    if names is not None:
        rule["resourceNames"] = list(names)
    if urls is not None:
        rule["nonResourceURLs"] = list(urls)
    rule["verbs"] = list(verbs)
    return rule


def canonical_rule(rule: dict) -> dict:
    """A rule as the connector records it: five sorted, de-duplicated lists (absent lists empty)."""
    return {"api_groups": sorted(set(rule.get("apiGroups", []))), "resources": sorted(set(rule.get("resources", []))),
            "verbs": sorted(set(rule.get("verbs", []))), "resource_names": sorted(set(rule.get("resourceNames", []))),
            "non_resource_urls": sorted(set(rule.get("nonResourceURLs", [])))}


def _meta(name: str, namespace: str | None = None, labels: dict | None = None) -> dict:
    meta = {"name": name, "labels": dict(LAB_LABEL, **(labels or {}))}
    if namespace is not None:
        meta["namespace"] = namespace
    return meta


def _subject(kind: str, name: str, namespace: str | None = None) -> dict:
    if kind == "ServiceAccount":
        return {"kind": kind, "name": name, "namespace": namespace}
    return {"kind": kind, "apiGroup": RBAC_GROUP, "name": name}


def _ordinal(name: str) -> int:
    digits = re.findall(r"\d+", name)
    return int(digits[-1]) if digits else 0


def kubernetes_objects(organization: dict, namespaces: int = DEFAULT_NAMESPACES) -> tuple[list[dict], dict]:
    """The fixture objects (in apply order) and the evaluation manifest."""
    if not 1 <= namespaces <= MAX_NAMESPACES:
        raise so.ConfigurationError(f"namespaces must be between 1 and {MAX_NAMESPACES}")
    system = next(s["id"] for s in organization["source_systems"] if s["key"] == "kubernetes")
    ns_resources = sorted((r for r in organization["resources"]
                           if r["source_system_id"] == system and r["resource_type"] == "namespace"),
                          key=lambda r: (_ordinal(r["name"]), r["name"]))[:namespaces]
    if len(ns_resources) < namespaces:
        raise so.ConfigurationError(f"the dataset has only {len(ns_resources)} Kubernetes namespaces")
    covered = ["idv-" + r["name"] for r in ns_resources]
    for name in covered:
        if not DNS_LABEL.match(name):
            raise so.ConfigurationError(f"namespace name {name!r} is not a DNS label")
    namespace_of_resource = {r["id"]: "idv-" + r["name"] for r in ns_resources}

    # Service accounts: the dataset's Kubernetes service-account NHIs, spread over the namespaces.
    nhis = sorted((n for n in organization["non_human_identities"] if n["nhi_type"] == "kubernetes-service-account"),
                  key=lambda n: (_ordinal(n["name"]), n["name"]))
    accounts = {a["id"]: a for a in organization["accounts"]}
    service_accounts, sa_namespace = [], {}
    for i, nhi in enumerate(nhis):
        ns = covered[i % len(covered)]
        name = nhi["name"]
        if not DNS_LABEL.match(name):
            raise so.ConfigurationError(f"service account name {name!r} is not a DNS label")
        sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(name, ns)}
        referenced, pulls, automount = [], [], None
        if i % 3 == 0:
            referenced = [f"{name}-registry-auth"]
            sa["secrets"] = [{"name": referenced[0]}]
        if i % 4 == 0:
            pulls = ["idv-registry-pull"]
            sa["imagePullSecrets"] = [{"name": pulls[0]}]
        if i % 2 == 0:
            automount = "false"
            sa["automountServiceAccountToken"] = False
        service_accounts.append(sa)
        sa_namespace[accounts[nhi["account_id"]]["login"]] = (ns, name)

    # Roles: the same three per namespace (rules with sub-resources, resource names and a Secret
    # reference by name), and a wildcard admin role in the first namespace.
    def roles_for(ns: str) -> list[dict]:
        roles = {
            "idv-read": [_rule([""], ["configmaps", "pods", "pods/log"], ["get", "list", "watch"])],
            "idv-write": [_rule([""], ["configmaps"], ["create", "delete", "get", "list", "patch", "update"]),
                          _rule(["apps"], ["deployments", "deployments/scale"], ["get", "patch"])],
            "idv-use": [_rule([""], ["configmaps"], ["get"], names=[f"{ns}-settings"]),
                        _rule([""], ["secrets"], ["get"], names=[f"{ns}-app-credentials"])],
        }
        if ns == covered[0]:
            roles["idv-admin"] = [_rule(["*"], ["*"], ["*"])]
        return [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": _meta(name, ns), "rules": rules}
                for name, rules in sorted(roles.items())]

    # RoleBindings: the grants on each namespace, one binding per permission with every subject.
    groups = {g["id"]: g for g in organization["groups"]}
    by_binding: dict[tuple[str, str], list[dict]] = {}
    for grant in sorted(organization["grants"], key=lambda g: g["id"]):
        ns = namespace_of_resource.get(grant["resource_id"])
        if ns is None:
            continue
        if grant["subject_type"] == "group":
            subject = _subject("Group", groups[grant["subject_id"]]["name"])
        else:
            login = accounts[grant["subject_id"]]["login"]
            if login in sa_namespace:
                sa_ns, sa_name = sa_namespace[login]
                subject = _subject("ServiceAccount", sa_name, sa_ns)
            else:
                subject = _subject("User", login)
        subjects = by_binding.setdefault((ns, grant["permission"]), [])
        if subject not in subjects:
            subjects.append(subject)
    role_for_permission = {"read": "idv-read", "write": "idv-write", "use": "idv-use"}
    bindings = []
    for (ns, permission), subjects in sorted(by_binding.items()):
        bindings.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                         "metadata": _meta(f"idv-{permission}-binding", ns),
                         "roleRef": {"apiGroup": RBAC_GROUP, "kind": "Role", "name": role_for_permission[permission]},
                         "subjects": sorted(subjects, key=lambda s: (s["kind"], s.get("namespace", ""), s["name"]))})
    first_sa = next(sa for sa in service_accounts if sa["metadata"]["namespace"] == covered[0])
    other_sa = next((sa for sa in service_accounts if sa["metadata"]["namespace"] != covered[0]), first_sa)
    # A binding whose role does not exist (a dangling reference) and one to a cluster role, binding a
    # service account of another namespace.
    bindings.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                     "metadata": _meta("idv-dangling", covered[0]),
                     "roleRef": {"apiGroup": RBAC_GROUP, "kind": "Role", "name": "idv-missing"},
                     "subjects": [_subject("Group", "idv-nobody")]})
    bindings.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                     "metadata": _meta("idv-auditor-local", covered[0]),
                     "roleRef": {"apiGroup": RBAC_GROUP, "kind": "ClusterRole", "name": "idv-auditor"},
                     "subjects": [_subject("ServiceAccount", other_sa["metadata"]["name"], other_sa["metadata"]["namespace"])]})

    cluster_roles = [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": _meta("idv-auditor"),
         "rules": [_rule([""], ["namespaces"], ["get", "list"]), _rule(verbs=["get"], urls=["/healthz", "/version"])]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
         "metadata": _meta("idv-view-extra", labels={AGGREGATE_LABEL: "true"}),
         "rules": [_rule([""], ["endpoints", "services"], ["get", "list"])]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": _meta("idv-aggregate-view"),
         "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {AGGREGATE_LABEL: "true"}}]}, "rules": []},
    ]
    first_group = sorted(g["name"] for g in organization["groups"])[0]
    users = sorted(s["name"] for subjects in by_binding.values() for s in subjects if s["kind"] == "User")
    viewer = users[0] if users else "idv-viewer@" + so.DOMAIN
    cluster_bindings = [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": _meta("idv-auditors"),
         "roleRef": {"apiGroup": RBAC_GROUP, "kind": "ClusterRole", "name": "idv-auditor"},
         "subjects": [_subject("Group", first_group),
                      _subject("ServiceAccount", first_sa["metadata"]["name"], covered[0]),
                      _subject("ServiceAccount", "outside-robot", OUTSIDE_NAMESPACE)]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": _meta("idv-aggregate-viewers"),
         "roleRef": {"apiGroup": RBAC_GROUP, "kind": "ClusterRole", "name": "idv-aggregate-view"},
         "subjects": [_subject("User", viewer)]},
    ]

    # Outside the boundary: a namespace discovery must never read, with an over-privileged role.
    outside = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": _meta(OUTSIDE_NAMESPACE)},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta("outside-robot", OUTSIDE_NAMESPACE)},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": _meta("idv-outside-admin", OUTSIDE_NAMESPACE),
         "rules": [_rule(["*"], ["*"], ["*"])]},
    ]
    dataset_marker = hashlib.sha256(json.dumps(organization["metadata"], sort_keys=True).encode()).hexdigest()[:16]
    canary_value = f"idv-synthetic-canary-{dataset_marker}"
    canary = {"apiVersion": "v1", "kind": "Secret", "metadata": _meta("idv-canary", covered[0]), "type": "Opaque",
              "stringData": {"note": canary_value}}

    namespace_objects = [{"apiVersion": "v1", "kind": "Namespace", "metadata": _meta(ns)} for ns in covered]
    roles = [r for ns in covered for r in roles_for(ns)]
    objects = namespace_objects + outside + service_accounts + [canary] + roles + cluster_roles + bindings + cluster_bindings

    def binding_eval(b: dict) -> dict:
        return {"namespace": b["metadata"].get("namespace"), "name": b["metadata"]["name"],
                "role_ref": {"kind": b["roleRef"]["kind"], "name": b["roleRef"]["name"]},
                "subjects": [{"kind": s["kind"], "name": s["name"], "namespace": s.get("namespace", ""),
                              "api_group": s.get("apiGroup", "")} for s in b["subjects"]]}

    evaluation = {
        "schema": EVALUATION_SCHEMA,
        "namespaces": covered,
        "outside_namespaces": [OUTSIDE_NAMESPACE],
        "service_accounts": [{"namespace": sa["metadata"]["namespace"], "name": sa["metadata"]["name"],
                              "referenced_objects": [s["name"] for s in sa.get("secrets", [])],
                              "image_pull_refs": [s["name"] for s in sa.get("imagePullSecrets", [])],
                              "automount": None if "automountServiceAccountToken" not in sa
                              else str(sa["automountServiceAccountToken"]).lower()}
                             for sa in service_accounts],
        "roles": [{"namespace": r["metadata"]["namespace"], "name": r["metadata"]["name"],
                   "rules": [canonical_rule(x) for x in r["rules"]]} for r in roles],
        "cluster_roles": [{"name": r["metadata"]["name"], "rules": [canonical_rule(x) for x in r["rules"]],
                           "aggregated": "aggregationRule" in r,
                           "aggregates_from": ["idv-view-extra"] if "aggregationRule" in r else [],
                           "aggregate_to": sorted(k[len("rbac.authorization.k8s.io/aggregate-to-"):] + "=" + v
                                                  for k, v in r["metadata"]["labels"].items()
                                                  if k.startswith("rbac.authorization.k8s.io/aggregate-to-"))}
                          for r in cluster_roles],
        "role_bindings": [binding_eval(b) for b in bindings],
        "cluster_role_bindings": [binding_eval(b) for b in cluster_bindings],
        "never_observed": {"namespaces": [OUTSIDE_NAMESPACE], "values": [canary_value]},
    }
    return objects, evaluation


def export_kubernetes(dataset: Path, output: Path, evaluation_dir: Path, namespaces: int = DEFAULT_NAMESPACES,
                      force: bool = False) -> dict[str, str]:
    """Writes fixtures.json to ``output`` and evaluation.json to ``evaluation_dir``; returns their SHA-256."""
    dataset, output, evaluation_dir = Path(dataset), Path(output), Path(evaluation_dir)
    if output.resolve() == evaluation_dir.resolve():
        raise so.ConfigurationError("the fixtures and the evaluation manifest must be in different directories")
    problems = so.validate_directory(dataset)
    if problems:
        raise so.ConfigurationError(f"{dataset} is not a valid dataset ({len(problems)} problem(s))")
    for directory, name in ((output, FIXTURES_FILE), (evaluation_dir, EVALUATION_FILE)):
        if directory.exists() and any(directory.iterdir()):
            present = {p.name for p in directory.iterdir()}
            if present != {name}:
                raise so.ConfigurationError(f"{directory} holds other files; refusing to write there")
            if not force:
                raise so.ConfigurationError(f"{directory} already holds {name}; pass --force to replace it")
    organization = json.loads((dataset / "organization.json").read_bytes())
    objects, evaluation = kubernetes_objects(organization, namespaces)
    files = {output / FIXTURES_FILE: so.canonical_bytes({"apiVersion": "v1", "kind": "List", "items": objects}),
             evaluation_dir / EVALUATION_FILE: so.canonical_bytes(evaluation)}
    digests = {}
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(path)] = hashlib.sha256(data).hexdigest()
    return digests
