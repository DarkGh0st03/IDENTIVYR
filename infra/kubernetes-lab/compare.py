#!/usr/bin/env python3
"""Compares what the platform recorded for a Kubernetes source with the evaluation manifest (M1.2).

  compare.py EVALUATION_JSON STORE_JSON

EVALUATION_JSON is written by ``generate.py export-kubernetes --evaluation`` and is never given to the
connector. STORE_JSON is the platform database's current state of the source (objects with their current
facts, relationships, presence), as ``admin-plane.sh kubernetes-discover`` extracts it.

Checks, for the objects the fixtures define and for the boundary's limits:
  * namespaces, service accounts, roles and bindings of the covered namespaces: exactly the fixtures plus
    what the lab itself adds (each namespace's "default" service account and the discovery identity's
    RoleBinding);
  * every rule (as five sets), every subject, every roleRef, aggregation of ClusterRoles;
  * resolved links (binding to role, subject to service account) where both ends are in the boundary, none
    for a dangling roleRef or a service account outside the boundary;
  * nothing from a namespace outside the boundary, and no "never observed" value (the canary Secret's
    value) in any fact.
Exit status 0 if everything matches, 1 otherwise. Standard library only.
"""

import json
import sys

LAB_SERVICE_ACCOUNTS = {"default"}
LAB_ROLE_BINDINGS = {"identivyr-discovery"}
RULE_LISTS = ("api_groups", "resources", "verbs", "resource_names", "non_resource_urls")


def values(facts: dict, name: str) -> list:
    """A list fact, joined from name, name_2, ... and parsed; absent is empty."""
    if name not in facts:
        return []
    text, i = facts[name], 2
    while f"{name}_{i}" in facts:
        text += facts[f"{name}_{i}"]
        i += 1
    return json.loads(text)


def rule_key(rule: dict) -> tuple:
    return tuple(tuple(sorted(rule.get(k, []))) for k in RULE_LISTS)


def subject_key(s: dict) -> tuple:
    return (s["kind"], s.get("api_group", ""), s.get("namespace", ""), s["name"])


def main(evaluation_path: str, store_path: str) -> int:
    evaluation = json.load(open(evaluation_path, encoding="utf-8"))
    store = json.load(open(store_path, encoding="utf-8"))
    failures: list[str] = []

    def check(condition: bool, message: str) -> None:
        if condition:
            print(f"ok   {message}")
        else:
            print(f"FAIL {message}")
            failures.append(message)

    objects = [o for o in store["objects"] if o["presence"] == "OBSERVED"]
    relationships = [r for r in store["relationships"] if r["presence"] == "OBSERVED"]
    by_type: dict[str, list] = {}
    for o in objects:
        by_type.setdefault(o["type"], []).append(o)
    by_id = {(o["type"], o["id"]): o for o in objects}
    links: dict[str, set] = {}
    for r in relationships:
        links.setdefault(r["type"], set()).add((r["from"], r["to"]))

    def named(type_: str, namespaced: bool = True) -> dict:
        return {((o["facts"].get("namespace") if namespaced else None), o["facts"]["name"]): o for o in by_type.get(type_, [])}

    def targets(rel: str, from_id: str) -> list:
        return [to for (f, to) in links.get(rel, set()) if f == from_id]

    covered = set(evaluation["namespaces"])
    namespaces = {o["facts"]["name"]: o for o in by_type.get("k8s.namespace", [])}
    check(set(namespaces) == covered, f"namespaces observed are exactly the covered ones: {sorted(covered)}")

    # Service accounts.
    accounts = named("k8s.service-account")
    expected_accounts = {(a["namespace"], a["name"]): a for a in evaluation["service_accounts"]}
    expected_keys = set(expected_accounts) | {(ns, n) for ns in covered for n in LAB_SERVICE_ACCOUNTS}
    check(set(accounts) == expected_keys,
          f"service accounts: {len(expected_accounts)} fixtures plus each namespace's default ({len(expected_keys)})")
    mismatched = [k for k, a in expected_accounts.items() if k in accounts and (
        values(accounts[k]["facts"], "referenced_objects") != sorted(a["referenced_objects"])
        or values(accounts[k]["facts"], "image_pull_refs") != sorted(a["image_pull_refs"])
        or accounts[k]["facts"].get("automount") != a["automount"])]
    check(not mismatched, f"service account references and automount match ({mismatched[:3]})")

    def rules_of(type_: str, uid: str) -> set:
        return {rule_key({k: values(by_id[("k8s.policy-rule", r)]["facts"], k) for k in RULE_LISTS})
                for r in targets("k8s.has-rule", uid) if ("k8s.policy-rule", r) in by_id}

    # Roles.
    roles = named("k8s.role")
    expected_roles = {(r["namespace"], r["name"]): r for r in evaluation["roles"]}
    check(set(roles) == set(expected_roles), f"roles of the covered namespaces are exactly the {len(expected_roles)} fixtures")
    wrong = [k for k, r in expected_roles.items() if k in roles
             and rules_of("k8s.role", roles[k]["id"]) != {rule_key(x) for x in r["rules"]}]
    check(not wrong, f"every role's rules match as sets, wildcards, sub-resources and resource names included ({wrong[:3]})")

    # Cluster roles.
    cluster_roles = named("k8s.cluster-role", namespaced=False)
    expected_cluster_roles = {(None, r["name"]): r for r in evaluation["cluster_roles"]}
    idv = {k for k in cluster_roles if k[1].startswith("idv-")}
    check(idv == set(expected_cluster_roles), f"lab cluster roles are exactly the {len(expected_cluster_roles)} fixtures")
    check((None, "cluster-admin") in cluster_roles and len(cluster_roles) > 20,
          f"the cluster's own cluster roles are observed too ({len(cluster_roles)} in all)")
    for key, r in expected_cluster_roles.items():
        if key not in cluster_roles:
            continue
        observed = cluster_roles[key]
        rules = rules_of("k8s.cluster-role", observed["id"])
        if r["aggregated"]:
            union = {rule_key(x) for src in r["aggregates_from"] for x in expected_cluster_roles[(None, src)]["rules"]}
            check(observed["facts"].get("aggregated") == "true" and union <= rules
                  and len(values(observed["facts"], "aggregation_selectors")) == 1,
                  f"{key[1]}: aggregation selector kept and the API server's aggregated rules observed")
        else:
            check(rules == {rule_key(x) for x in r["rules"]}, f"{key[1]}: rules match")
        check(values(observed["facts"], "aggregate_to") == r["aggregate_to"], f"{key[1]}: aggregate-to labels match")

    # Bindings and subjects.
    def subjects_of(uid: str) -> set:
        out = set()
        for s in targets("k8s.has-subject", uid):
            f = by_id[("k8s.binding-subject", s)]["facts"]
            out.add((f["kind"], f.get("api_group", ""), f.get("namespace", ""), f["name"]))
        return out

    def check_bindings(type_: str, expected: list, namespaced: bool, lab_names: set) -> None:
        observed = named(type_, namespaced)
        want = {(b["namespace"] if namespaced else None, b["name"]): b for b in expected}
        if namespaced:
            keys = set(observed)
            extra = {(ns, n) for ns in covered for n in lab_names}
            # With IDV_LAB_WORKLOADS=1 the discovery identity has a second binding, in every covered namespace or in none.
            if any(n == "identivyr-discovery-workloads" for _, n in keys):
                extra |= {(ns, "identivyr-discovery-workloads") for ns in covered}
            # The executor's own bindings (M4-B) are there only once `executor-identity` has run.
            keys -= {(ns, "identivyr-executor") for ns in covered}
            check(keys == set(want) | extra, f"{type_}: exactly the {len(want)} fixtures plus the discovery identity's bindings")
        else:
            keys = {k for k in observed if k[1].startswith("idv-")}
            check(keys == set(want), f"{type_}: lab bindings are exactly the {len(want)} fixtures")
        for key, b in want.items():
            if key not in observed:
                continue
            o = observed[key]
            f = o["facts"]
            check(f["role_ref_kind"] == b["role_ref"]["kind"] and f["role_ref_name"] == b["role_ref"]["name"],
                  f"{key}: roleRef matches")
            check(subjects_of(o["id"]) == {subject_key(s) for s in b["subjects"]}, f"{key}: subjects match")
            # The bound role, resolved by UID when it exists; none for a dangling reference.
            if b["role_ref"]["kind"] == "Role":
                target = roles.get((key[0], b["role_ref"]["name"]))
            else:
                target = cluster_roles.get((None, b["role_ref"]["name"]))
            bound = targets("k8s.binds-role", o["id"])
            check(bound == ([target["id"]] if target else []),
                  f"{key}: binds-role {'resolved to ' + b['role_ref']['name'] if target else 'absent (dangling roleRef)'}")
            # Service-account subjects resolve only inside the boundary.
            subject_ids = {}
            for sid in targets("k8s.has-subject", o["id"]):
                sf = by_id[("k8s.binding-subject", sid)]["facts"]
                subject_ids[(sf["kind"], sf.get("namespace", ""), sf["name"])] = sid
            for s in b["subjects"]:
                if s["kind"] != "ServiceAccount":
                    continue
                account = accounts.get((s["namespace"], s["name"]))
                linked = targets("k8s.subject-service-account", subject_ids.get((s["kind"], s["namespace"], s["name"]), ""))
                if account:
                    check(linked == [account["id"]], f"{key}: subject {s['namespace']}/{s['name']} linked to its service account")
                else:
                    check(s["namespace"] not in covered and not linked,
                          f"{key}: subject {s['namespace']}/{s['name']} outside the boundary stays a reference")

    check_bindings("k8s.role-binding", evaluation["role_bindings"], True, LAB_ROLE_BINDINGS)
    check_bindings("k8s.cluster-role-binding", evaluation["cluster_role_bindings"], False, set())

    # Nothing from outside the boundary; no never-observed value anywhere.
    outside = set(evaluation["never_observed"]["namespaces"])
    leaked = [o for o in objects if o["type"] != "k8s.binding-subject" and o["facts"].get("namespace") in outside]
    check(not leaked, f"no object of {sorted(outside)} was observed")
    forbidden_values = evaluation["never_observed"]["values"]
    found = [o["id"] for o in store["objects"] for v in o["facts"].values() for f in forbidden_values if f in v]
    check(not found, "the canary Secret's value appears in no fact")
    user_types = {o["type"] for o in objects} & {"k8s.user", "k8s.group"}
    check(not user_types, "no User or Group inventory object was invented from subject references")

    print(f"compare: {'PASSED' if not failures else 'FAILED'} ({len(failures)} failure(s))")
    return 0 if not failures else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
