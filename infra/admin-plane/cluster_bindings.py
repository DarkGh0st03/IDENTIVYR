#!/usr/bin/env python3
"""Rule G03 on every binding of the Kubernetes lab target, compared with the cluster itself (ADR-051 §16).

  cluster_bindings.py declare OUTPUT SOURCE CLUSTER LISTED NAMESPACES --owner NAMESPACE/NAME=EMPLOYEE [--without BINDING]...
  cluster_bindings.py check CLUSTER DECLARATIONS STATE LABEL --run RUN [--change OBJECT=CHANGE]...
  cluster_bindings.py manifest CLUSTER BINDING OUTPUT

CLUSTER is what ``kubernetes-lab.sh bindings`` read from the API server: a list of RoleBindings and ClusterRoleBindings.
LISTED is the part of the declarations that the documented command writes from the cluster. STATE is the lab's dump of the
platform. BINDING is ``NAME`` or ``NAMESPACE/NAME``. The expected findings are computed here from the cluster and the
declarations, not by the product. ``--change`` names what must have become of a finding, by the object it is about: the uid of a
binding, or the approved one that is not there. Exit status 0 only if there is no difference.
"""

import argparse
import json
import sys
from pathlib import Path


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, document):
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def label(namespace, name):
    return f"{namespace}/{name}" if namespace else name


def named(item):
    return label(item["metadata"].get("namespace", ""), item["metadata"]["name"])


def content(binding):
    """What a binding grants, and to whom: a namespace only for a service account."""
    subjects = {(s["kind"], (s.get("namespace") or "") if s["kind"] == "ServiceAccount" else "", s["name"]) for s in binding.get("subjects") or []}
    return binding["roleRef"]["kind"], binding["roleRef"]["name"], frozenset(subjects)


def declare(args):
    namespaces = args.namespaces.split(",")
    listed = load(args.listed)
    listed["clusterRoleBindings"] = [b for b in listed["clusterRoleBindings"] if b["name"] not in args.without]
    bindings = []
    for item in load(args.cluster)["items"]:
        if item["kind"] == "RoleBinding" and item["metadata"]["namespace"] in namespaces and named(item) not in args.without:
            kind, role, subjects = content(item)
            bindings.append({"source": args.source, "namespace": item["metadata"]["namespace"], "name": item["metadata"]["name"],
                             "roleRef": {"kind": kind, "name": role},
                             "subjects": [{"kind": k, "namespace": n, "name": s} for k, n, s in sorted(subjects)]})
    account, employee = args.owner.rsplit("=", 1)
    namespace, name = account.split("/")
    write(args.output, {
        "schema": "identivyr.governance-declarations/v1", "id": "cluster-bindings-lab", "version": 1, "people": "hr", "directories": [],
        "clusters": [args.source], "desiredClusters": [listed],
        "nonHumanOwners": [{"source": args.source, "type": "k8s.service-account", "namespace": namespace, "name": name, "owner": employee}],
        "roleBindings": bindings, "privilegedGroups": [], "exceptions": []})
    return []


def expected_findings(cluster, declared, namespaces):
    approved = {b["name"]: content(b) for d in declared["desiredClusters"] for b in d["clusterRoleBindings"]}
    approved.update({label(b["namespace"], b["name"]): content(b) for b in declared["roleBindings"]})
    there = {named(i): i for i in cluster["items"] if i["kind"] == "ClusterRoleBinding" or i["metadata"]["namespace"] in namespaces}
    out = {}
    for name, item in there.items():
        kind, role, subjects = content(item)
        if name not in approved:
            problem = "NOT_APPROVED"
        elif approved[name][:2] != (kind, role):
            problem = "ROLE_DIFFERS"
        elif subjects - approved[name][2]:
            problem = "SUBJECT_ADDED"
        elif subjects != approved[name][2]:
            problem = "SUBJECT_MISSING"
        else:
            continue
        out[item["metadata"]["uid"]] = (problem, "LOW" if problem == "SUBJECT_MISSING" else "HIGH")
    out.update({name: ("MISSING", "LOW") for name in approved if name not in there})
    return out, len(there), len(approved)


def check(args):
    cluster, declared, state = load(args.cluster), load(args.declarations), load(args.state)
    namespaces = {c["partition"].removeprefix("namespace:") for c in state["partitions"]}
    expected, there, approved = expected_findings(cluster, declared, namespaces)
    last, problems = state["sequence"], []
    findings = {f["object"]: f for f in state["findings"]}
    shown = {o: (f["problem"], f["severity"]) for o, f in findings.items() if f["open"]}
    problems += [f"false positive: {o} {shown[o]}" for o in sorted(set(shown) - set(expected))]
    problems += [f"missed: {o} {expected[o]}" for o in sorted(set(expected) - set(shown))]
    problems += [f"{o}: {shown[o]}, not {expected[o]}" for o in sorted(set(shown) & set(expected)) if shown[o] != expected[o]]
    problems += [f"{o}: not in the last evaluation" for o in sorted(shown) if findings[o]["sequence"] != last]
    for change in args.change:
        o, _, wanted = change.rpartition("=")
        f = findings.get(o, {"change": "never found", "sequence": last})
        if (f["change"], f["sequence"]) != (wanted, last):
            problems.append(f"{o}: {f['change']} in evaluation {f['sequence']}, not {wanted} in {last}")
    for o, f in sorted(findings.items()):
        if f["sequence"] == last and f["reason"] != "approval-withdrawn" and f["run"] != args.run:
            problems.append(f"{o}: rests on run {f['run']}, not {args.run}")
    if state["controls"] != [{"rule": "G03", "source": state["source"], "evaluable": True}]:
        problems.append(f"control of the cluster: {state['controls']}")
    differing = sum(1 for problem, _ in expected.values() if problem != "MISSING")
    counted = {a["outcome"]: a["count"] for a in state["assessments"]}
    missing = len(expected) - differing
    declared_wrong = sum(1 for problem, _ in expected.values() if problem not in ("MISSING", "NOT_APPROVED"))
    wanted = {"VIOLATION": len(expected), "NOT_APPLICABLE": declared_wrong, "COMPLIANT": there - differing + approved - missing - declared_wrong}
    for outcome, count in wanted.items():
        if counted.get(outcome, 0) != count:
            problems.append(f"{counted.get(outcome, 0)} {outcome}, not {count}")
    if counted.get("NOT_EVALUABLE", 0):
        problems.append(f"{counted['NOT_EVALUABLE']} NOT_EVALUABLE")
    print(f"{args.label}: evaluation {last}, {there} bindings in the cluster, {approved} approved, {len(shown)} open finding(s) ({len(expected)} expected)")
    return problems


def manifest(args):
    item = next(i for i in load(args.cluster)["items"] if named(i) == args.binding)
    meta = {k: item["metadata"][k] for k in ("name", "namespace") if k in item["metadata"]}
    write(args.output, {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": item["apiVersion"], "kind": item["kind"], "metadata": meta, "roleRef": item["roleRef"], "subjects": item.get("subjects") or []}]})
    print(item["metadata"]["uid"])
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    d = commands.add_parser("declare")
    d.add_argument("output", type=Path)
    d.add_argument("source")
    d.add_argument("cluster", type=Path)
    d.add_argument("listed", type=Path)
    d.add_argument("namespaces")
    d.add_argument("--owner", required=True)
    d.add_argument("--without", action="append", default=[])
    d.set_defaults(run_command=declare)
    c = commands.add_parser("check")
    c.add_argument("cluster", type=Path)
    c.add_argument("declarations", type=Path)
    c.add_argument("state", type=Path)
    c.add_argument("label")
    c.add_argument("--run", required=True)
    c.add_argument("--change", action="append", default=[])
    c.set_defaults(run_command=check)
    m = commands.add_parser("manifest")
    m.add_argument("cluster", type=Path)
    m.add_argument("binding")
    m.add_argument("output", type=Path)
    m.set_defaults(run_command=manifest)
    args = parser.parse_args()
    problems = args.run_command(args)
    for problem in problems:
        print(f"  DIFFERENCE {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
