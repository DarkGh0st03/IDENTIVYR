#!/usr/bin/env python3
"""Compares owners-report (FR-028) with the last recorded evaluation and with the declarations, on one database.

  owners_check.py REPORT PERSON_REPORT STATE DECLARATIONS

REPORT is the whole register and PERSON_REPORT the part of one person, both in JSON. STATE is the lab's dump of the platform:
``evaluation`` (the document of the last one), ``findings`` (the open ones of G02 that it shows) and ``names`` (the display
names of HR, none of which may be in a report). The owner of every identity is computed here from the declarations, not by the
product. Exit status 0 only if there is no difference.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def key(source, kind, namespace, name):
    # A directory compares names without case; Kubernetes and PostgreSQL compare them exactly.
    return source, kind, namespace, name.lower() if kind.startswith("ad.") else name


def code(outcome):
    return outcome.lower().replace("_", "-")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("report", "person_report", "state", "declarations"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    report, one, state, declared = load(args.report), load(args.person_report), load(args.state), load(args.declarations)
    rows, problems = report["identities"], []

    def compare(what, got, expected):
        if got != expected:
            problems.append(f"{what}: {got} is not {expected}"[:600])

    recorded = [a for a in state["evaluation"]["assessments"] if a["rule"] == "G02"]
    compare("answers by source and outcome", dict(Counter(f"{r['source']} {r['outcome']}" for r in rows)),
            {f"{a['source']} {code(a['outcome'])}": a["count"] for a in recorded})
    compare("not evaluable", sorted((r["source"], r["type"], r["id"], tuple(r["reasons"])) for r in rows if r["outcome"] == "not-evaluable"),
            sorted((n["object"]["source"], n["object"]["type"], n["object"]["nativeId"], tuple(f"{r['code']} {r['detail']}".strip() for r in n["reasons"]))
                   for n in state["evaluation"]["notEvaluable"] if n["rule"] == "G02"))
    compare("violations", sorted((r["source"], r["type"], r["id"], r["problem"], r["declared_owner"] or "", r["declared_person"] or "") for r in rows if r["outcome"] == "violation"),
            sorted((f["source"], f["type"], f["object"], f["problem"], f["owner"] or "", f["person"] or "") for f in state["findings"]))
    compare("sources that can be evaluated", {s["source"]: s["reading"] == "complete" and not s["not_evaluable"] for s in report["sources"]},
            {c["source"]: c["evaluable"] for c in state["evaluation"]["controls"] if c["rule"] == "G02"})

    owners = {key(o["source"], o["type"], o["namespace"], o["name"]): o["owner"] for o in declared["nonHumanOwners"]}
    seen = {key(r["source"], r["type"], r["namespace"], r["name"]) for r in rows}
    for r in rows:
        compare(f"owner of {r['type']} {r['id']}", r["declared_owner"], owners.get(key(r["source"], r["type"], r["namespace"], r["name"])))
    persons = {(s["source"], "pg.role", "", p["name"]): p["person"] for s in declared.get("databaseServers", [])
               for p in s["personalRoles"] if isinstance(p, dict)}
    for r in rows:
        compare(f"person of {r['type']} {r['id']}", r["declared_person"], persons.get((r["source"], r["type"], r["namespace"], r["name"])))
    without = {key(d["source"], d["type"], d["namespace"], d["name"]): d["declared_owner"] for d in report["declarations_without_identity"]
               if d["declared_as"] == "owned"}
    compare("declarations without an identity", without, {k: v for k, v in owners.items() if k not in seen})

    person = one["person"]
    compare(f"what {person} answers for", one["identities"], [r for r in rows if person in (r["declared_owner"], r["declared_person"])])
    compare(f"what {person} is declared to answer for, and is not there", one["declarations_without_identity"],
            [d for d in report["declarations_without_identity"] if person in (d["declared_owner"], d["declared_person"])])
    compare("counts of the part", one["counts"], report["counts"])
    text = json.dumps([report, one], ensure_ascii=False)
    leaked = sum(1 for name in state["names"] if name and name in text)
    if leaked or not state["names"]:
        problems.append(f"{leaked} of {len(state['names'])} display names of HR are in the report")

    for problem in problems:
        print(f"DIFFERENCE {problem}")
    print(f"{len(rows)} identities, {dict(Counter(r['outcome'] for r in rows))}, {len(owners)} declared owners, {len(persons)} roles with a person; {person} answers for {len(one['identities'])}")
    return 1 if problems or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
