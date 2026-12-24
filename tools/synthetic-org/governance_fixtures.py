"""Governance scenario of the synthetic organization (M3-A; ADR-051).

``export_governance`` turns a validated dataset into three files in two different directories:

  * ``observations.json``: what the HR, Active Directory and Kubernetes connectors would observe of the other
    exports of this dataset, reduced to the attributes the governance rules use, plus a few seeded objects.
  * ``declarations.json``: an example of the desired state (``identivyr.governance-declarations/v1``).
  * ``evaluation.json``, apart from the other two: the violations that are really there, and the objects about
    which the observations cannot give an answer. It is evaluation ground truth, never an input of the rules.

The violations are written down while they are seeded, or read from the dataset's ownership ground truth; no rule is
evaluated here. The observations are not the output of a connector: the end-to-end check is made by the lab (M3-B), for
which ``export_governance_lab`` writes the same scenario about the real lab targets: the declarations, the changes to
make to the cluster after it was approved, and the evaluation manifest, all by name, because the targets choose the
native identifiers.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import ad_fixtures as af
import kubernetes_fixtures as kf
import synthetic_org as so

OBSERVATIONS_FILE = "observations.json"
DECLARATIONS_FILE = "declarations.json"
EVALUATION_FILE = "evaluation.json"
OBSERVATIONS_SCHEMA = "identivyr.governance-observations/v1"
EVALUATION_SCHEMA = "identivyr.governance-evaluation/v1"
DECLARATIONS_SCHEMA = "identivyr.governance-declarations/v1"
HR, AD, K8S = "hr", "ad", "k8s"
NESTED_GROUP = "grp-local-printers"
UNDECLARED_BINDING = "idv-hotfix"
DRIFT_FILE = "drift.json"
CORRECTION_FILE = "correction.json"
LAB_EVALUATION_SCHEMA = "identivyr.governance-lab-evaluation/v1"
# What the lab itself adds to every covered namespace (infra/kubernetes-lab), and Kubernetes's own service account.
DISCOVERY_BINDING = {"name": "identivyr-discovery", "roleRef": {"kind": "ClusterRole", "name": "identivyr-discovery-namespace"},
                     "subjects": [{"kind": "ServiceAccount", "namespace": "identivyr-system", "name": "identivyr-discovery"}]}
DEFAULT_SERVICE_ACCOUNT = "default"


def _members(group: str, direct: dict[str, list[str]]) -> set[str]:
    """Every user and computer in the group, through nested groups."""
    found, seen, todo = set(), {group}, [group]
    while todo:
        for member in direct[todo.pop()]:
            if member not in direct:
                found.add(member)
            elif member not in seen:
                seen.add(member)
                todo.append(member)
    return found


def governance_scenario(organization: dict, ground_truth: dict) -> tuple[dict, dict, dict]:
    """The observations, the declarations and the evaluation manifest."""
    seed = organization["metadata"]["seed"]
    _, directory = af.active_directory_fixtures(organization)
    _, cluster = kf.kubernetes_objects(organization)
    status = {p["employee_number"]: p["employment_status"] for p in organization["hr_records"]}
    number = {p["id"]: p["employee_number"] for p in organization["hr_records"]}
    employed = sorted(e for e, s in status.items() if s != "terminated")
    left = sorted(e for e, s in status.items() if s == "terminated")
    if not left or not employed:
        raise so.ConfigurationError("the scenario needs employed and terminated people")
    violations: list[dict] = []
    undecidable: list[dict] = []

    def native(kind: str, *name: str) -> str:
        return so.stable_id(seed, "governance-" + kind, "/".join(name))

    def seeded(target: list[dict], rule: str, object_id: str, case: str, group: str | None = None) -> None:
        target.append({"rule": rule, "object": object_id, "group": group, "case": case})

    # --- Accounts (G01). Who holds an account comes from the ground truth, not from the directory. ----------
    users = {sam: o for sam, o in directory["objects"].items() if o["type"] == "ad.user"}
    computers = sorted(sam for sam, o in directory["objects"].items() if o["type"] == "ad.computer")
    login = {a["id"]: a["login"] for a in organization["accounts"]}
    holder = {login[o["account_id"]]: number[o["owner"]["hr_record_id"]] for o in ground_truth["account_owners"]
              if o["owner"] and o["owner"]["kind"] == "human" and login[o["account_id"]] in users}
    holder.update({c["sam"]: c["true_owner_employee_number"] for c in directory["identity_cases"]})
    claims = Counter(n for o in users.values() for n in {o["employee_id"], o["employee_number"]} - {None})
    services = sorted(sam for sam, o in users.items() if o["has_spn"] or sam.startswith("svc-"))
    declared_services = {"svc-batch-payments": employed[0]}  # svc-reporting has a service indicator and no declaration
    accounts = []
    for sam, o in sorted(users.items()):
        numbers = sorted({o["employee_id"], o["employee_number"]} - {None})
        accounts.append({"id": native("user", sam), "name": sam, "enabled": not o["disabled"], "employee_numbers": numbers})
        if o["disabled"]:
            continue
        if status.get(holder.get(sam)) == "terminated":
            seeded(violations, "G01", native("user", sam), "terminated-employee-active-account")
        if sam in declared_services:
            continue
        if not numbers:
            seeded(undecidable, "G01", native("user", sam), "no-employee-number")
        elif len(numbers) > 1 or claims[numbers[0]] > 1:
            seeded(undecidable, "G01", native("user", sam), "ambiguous-employee-number")
        elif numbers[0] not in status:
            seeded(undecidable, "G01", native("user", sam), "unknown-employee-number")

    # --- Non-human identities (G02) ----------------------------------------------------------------------------
    owners = []
    non_humans = [{"source": AD, "type": "ad.computer", "id": native("computer", c), "namespace": "", "name": c, "needs_owner": False}
                  for c in computers]

    def non_human(source: str, kind: str, object_id: str, namespace: str, name: str, owner: str | None) -> None:
        non_humans.append({"source": source, "type": kind, "id": object_id, "namespace": namespace, "name": name, "needs_owner": True})
        if owner is None:
            seeded(violations, "G02", object_id, "no-owner-declared")
            return
        owners.append({"source": source, "type": kind, "namespace": namespace, "name": name, "owner": owner})
        if status[owner] == "terminated":
            seeded(violations, "G02", object_id, "owner-terminated")

    for sam in services:
        if users[sam]["has_spn"]:
            non_human(AD, "ad.user", native("user", sam), "", sam, declared_services.get(sam))
    owner_of = {n["name"]: n["owner_employee_number"] for n in organization["non_human_identities"]}
    for i, sa in enumerate(cluster["service_accounts"]):
        # The first two are always the two seeded cases; the others keep the owner of the dataset.
        owner = [None, left[0]][i] if i < 2 else owner_of[sa["name"]]
        non_human(K8S, "k8s.service-account", native("service-account", sa["namespace"], sa["name"]), sa["namespace"], sa["name"], owner)

    # --- RoleBindings (G03): approved as they are, then four of them drift. ----------------------------------------
    observed_bindings, approved_bindings = [], []
    robot = cluster["service_accounts"][0]
    robot_subject = {"kind": "ServiceAccount", "namespace": robot["namespace"], "name": robot["name"]}
    for i, b in enumerate(cluster["role_bindings"]):
        subjects = [{"kind": s["kind"], "namespace": s["namespace"], "name": s["name"]} for s in b["subjects"]]
        binding_id = native("role-binding", b["namespace"], b["name"])
        approved = {"source": K8S, "namespace": b["namespace"], "name": b["name"], "roleRef": dict(b["role_ref"]), "subjects": list(subjects)}
        if i == 0:
            approved["roleRef"]["name"] = "idv-view-only"
            seeded(violations, "G03", binding_id, "role-differs")
        elif i == 1:
            subjects = subjects + [robot_subject]
            seeded(violations, "G03", binding_id, "subject-added")
        elif i == 2:
            approved["subjects"].append({"kind": "User", "namespace": "", "name": "idv-planned-user"})
            seeded(violations, "G03", binding_id, "subject-missing")
        approved_bindings.append(approved)
        observed_bindings.append({"id": binding_id, "namespace": b["namespace"], "name": b["name"], "role_ref": b["role_ref"],
                                  "subjects": subjects})
    binding_id = native("role-binding", robot["namespace"], UNDECLARED_BINDING)
    observed_bindings.append({"id": binding_id, "namespace": robot["namespace"], "name": UNDECLARED_BINDING,
                              "role_ref": {"kind": "Role", "name": "idv-write"}, "subjects": [robot_subject]})
    seeded(violations, "G03", binding_id, "not-approved")

    # --- Privileged groups (G04): one direct, one that reaches its members through another group. ------------------
    direct = directory["members"]
    dataset_groups = sorted(g["name"] for g in organization["groups"] if len(direct.get(g["name"], [])) >= 3)
    groups, privileged = [], []
    for name in [dataset_groups[0], NESTED_GROUP]:
        members = sorted(_members(name, direct))
        intruder = members[0]
        groups.append({"id": native("group", name), "name": name,
                       "members": [native("user" if m in users else "computer", m) for m in members]})
        privileged.append({"source": AD, "name": name, "members": [
            {"type": "ad.user" if m in users else "ad.computer", "name": m} for m in members if m != intruder]})
        seeded(violations, "G04", native("user" if intruder in users else "computer", intruder), "member-not-admitted", native("group", name))

    observations = {"schema": OBSERVATIONS_SCHEMA, "people": [{"id": e, "status": s} for e, s in sorted(status.items())],
                    "accounts": accounts, "non_humans": non_humans, "role_bindings": observed_bindings, "groups": groups}
    declarations = {"schema": DECLARATIONS_SCHEMA, "id": "idv-sample-bank", "version": 1, "people": HR, "directories": [AD],
                    "clusters": [K8S], "nonHumanOwners": owners, "roleBindings": approved_bindings, "privilegedGroups": privileged,
                    "exceptions": []}
    order = lambda v: (v["rule"], v["object"], v["group"] or "")  # noqa: E731
    evaluation = {"schema": EVALUATION_SCHEMA, "violations": sorted(violations, key=order), "not_evaluable": sorted(undecidable, key=order)}
    return observations, declarations, evaluation


def governance_lab(organization: dict, ground_truth: dict, directory: str, cluster: str) -> tuple[dict, list, list, dict]:
    """The same scenario for the lab targets named ``directory`` and ``cluster``: the declarations, the RoleBindings to
    apply on the cluster, those that undo them, and the evaluation manifest."""
    observations, declarations, evaluation = governance_scenario(organization, ground_truth)
    objects, state = kf.kubernetes_objects(organization)
    source = {AD: directory, K8S: cluster}
    declarations.update(directories=[directory], clusters=[cluster])
    for entry in declarations["nonHumanOwners"] + declarations["roleBindings"] + declarations["privilegedGroups"]:
        entry["source"] = source[entry["source"]]

    name_of = {}
    for a in observations["accounts"]:
        name_of[a["id"]] = {"type": "ad.user", "namespace": "", "name": a["name"]}
    for n in observations["non_humans"]:
        name_of[n["id"]] = {"type": n["type"], "namespace": n["namespace"], "name": n["name"]}
    for b in observations["role_bindings"]:
        name_of[b["id"]] = {"type": "k8s.role-binding", "namespace": b["namespace"], "name": b["name"]}

    def named(case: dict) -> dict:
        return {"rule": case["rule"], **name_of[case["object"]], "case": case["case"]}

    violations = [named(v) for v in evaluation["violations"]]
    owner = declarations["nonHumanOwners"][0]["owner"]
    for i, namespace in enumerate(state["namespaces"]):
        declarations["roleBindings"].append({"source": cluster, "namespace": namespace, **DISCOVERY_BINDING})
        if i == 0:
            violations.append({"rule": "G02", "type": "k8s.service-account", "namespace": namespace, "name": DEFAULT_SERVICE_ACCOUNT,
                               "case": "no-owner-declared"})
        else:
            declarations["nonHumanOwners"].append({"source": cluster, "type": "k8s.service-account", "namespace": namespace,
                                                   "name": DEFAULT_SERVICE_ACCOUNT, "owner": owner})

    original = {(o["metadata"]["namespace"], o["metadata"]["name"]): o for o in objects if o["kind"] == "RoleBinding"}
    drift, correction = [], []
    for b in observations["role_bindings"]:
        before = original.get((b["namespace"], b["name"]))
        subjects = [kf._subject(s["kind"], s["name"], s["namespace"]) for s in b["subjects"]]
        if before is None or before["subjects"] != subjects:
            drift.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                          "metadata": kf._meta(b["name"], b["namespace"]),
                          "roleRef": {"apiGroup": kf.RBAC_GROUP, **b["role_ref"]}, "subjects": subjects})
            if before is not None:
                correction.append(before)
    order = lambda v: (v["rule"], v["type"], v["namespace"], v["name"])  # noqa: E731
    manifest = {"schema": LAB_EVALUATION_SCHEMA, "violations": sorted(violations, key=order),
                "not_evaluable": sorted((named(v) for v in evaluation["not_evaluable"]), key=order)}
    return declarations, drift, correction, manifest


def _export(dataset: Path, output: Path, evaluation_dir: Path, names: set[str], force: bool, documents) -> dict[str, str]:
    """Writes the files that ``documents`` makes of the dataset, the evaluation manifest apart from the others."""
    dataset, output, evaluation_dir = Path(dataset), Path(output), Path(evaluation_dir)
    if output.resolve() == evaluation_dir.resolve():
        raise so.ConfigurationError("the inputs and the evaluation manifest must be in different directories")
    problems = so.validate_directory(dataset)
    if problems:
        raise so.ConfigurationError(f"{dataset} is not a valid dataset ({len(problems)} problem(s))")
    for directory, allowed in ((output, names), (evaluation_dir, {EVALUATION_FILE})):
        if directory.exists() and any(directory.iterdir()):
            present = {p.name for p in directory.iterdir()}
            if not present <= allowed:
                raise so.ConfigurationError(f"{directory} holds other files; refusing to write there")
            if not force:
                raise so.ConfigurationError(f"{directory} already holds {', '.join(sorted(present))}; pass --force to replace it")
    written = documents(json.loads((dataset / "organization.json").read_bytes()), json.loads((dataset / "ground-truth.json").read_bytes()))
    digests = {}
    for name, document in written.items():
        path = (evaluation_dir if name == EVALUATION_FILE else output) / name
        data = so.canonical_bytes(document)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digests[str(path)] = hashlib.sha256(data).hexdigest()
    return digests


def export_governance(dataset: Path, output: Path, evaluation_dir: Path, force: bool = False) -> dict[str, str]:
    """Writes observations.json and declarations.json to ``output`` and evaluation.json to ``evaluation_dir``; returns
    their SHA-256."""
    return _export(dataset, output, evaluation_dir, {OBSERVATIONS_FILE, DECLARATIONS_FILE}, force, lambda organization, truth: dict(
        zip((OBSERVATIONS_FILE, DECLARATIONS_FILE, EVALUATION_FILE), governance_scenario(organization, truth))))


def export_governance_lab(dataset: Path, output: Path, evaluation_dir: Path, directory: str, cluster: str,
                          force: bool = False) -> dict[str, str]:
    """Writes declarations.json, drift.json and correction.json to ``output`` and evaluation.json to ``evaluation_dir``;
    returns their SHA-256."""
    def documents(organization: dict, truth: dict) -> dict:
        declarations, drift, correction, manifest = governance_lab(organization, truth, directory, cluster)
        kubernetes = lambda items: {"apiVersion": "v1", "kind": "List", "items": items}  # noqa: E731
        return {DECLARATIONS_FILE: declarations, DRIFT_FILE: kubernetes(drift), CORRECTION_FILE: kubernetes(correction),
                EVALUATION_FILE: manifest}
    return _export(dataset, output, evaluation_dir, {DECLARATIONS_FILE, DRIFT_FILE, CORRECTION_FILE}, force, documents)
