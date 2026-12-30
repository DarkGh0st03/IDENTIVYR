#!/usr/bin/env python3
"""G06 and G07 in the governance lab (ADR-051 points 17 and 18), against what the fixtures say about each account.

  people_check.py prepare DIRECTORY EMPLOYEES DECLARATIONS OUTPUT   writes OUTPUT/declarations.json, the declarations with the
                      two parts, and OUTPUT/plan.json: what must be found, and what to change on the target
  people_check.py check PLAN STATE LABEL [--corrected] [--not-verifiable] [--renumbered]

DIRECTORY is evaluation.json of ``export-active-directory`` (every account and member as written to the directory), EMPLOYEES
the exported HR file. The expected answers are computed here from those two files, with none of the core's code. STATE is the
dump that governance_check.py reads. ``--corrected``: the account was given a number and the member was taken out, so their two
findings must be closed as compliant, each with the run that proves it. ``--renumbered``: the member has a number of nobody and is
still in both groups, so nobody knows whose it is, and nobody can be cleared. ``--not-verifiable``: a member list was not readable,
so the whole discovery is partial and no finding of either rule may be confirmed or closed.
Exit status 0 only if there is no difference.
"""

import argparse
import csv
import itertools
import json
import sys
from collections import Counter
from pathlib import Path


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def prepare(args) -> int:
    directory, declarations = read(args.directory), read(args.declarations)
    with args.employees.open(encoding="utf-8", newline="") as file:
        people = {row["employee_number"] for row in csv.DictReader(file)}
    unseen = set(directory["never_observed"])
    users = {n: o for n, o in directory["objects"].items() if o["type"] == "ad.user" and n not in unseen}
    # The scenario deletes a leaver's account before this check: what it was in changes no answer about anybody else.
    gone = {args.deleted}
    source = declarations["directories"][0]
    declared = {o["name"] for o in declarations["nonHumanOwners"] if o["source"] == source}

    numbers = {n: {o.get(k) for k in ("employee_id", "employee_number")} - {None, ""} for n, o in users.items() if n not in gone}
    claims = Counter(p for own in numbers.values() for p in own)
    # The only account of the only person that its numbers name.
    person_of = {n: next(iter(own)) for n, own in numbers.items() if len(own) == 1 and own <= people and claims[next(iter(own))] == 1}

    orphans, undecided = {}, set()
    for name, own in numbers.items():
        if users[name]["disabled"] or name in declared:
            continue
        if not own:
            orphans[name] = "NO_IDENTIFIER"
        elif len(own) > 1:
            undecided.add(name)
        elif not own <= people:
            orphans[name] = "UNKNOWN_PERSON"
    if len(orphans) < 3:
        sys.exit("the fixtures have no orphan for this check")
    # One is allowed, and one is given the number of somebody who has no account.
    allowed, corrected = sorted(n for n, problem in orphans.items() if problem == "NO_IDENTIFIER" and not users[n]["has_spn"])[:2]
    del orphans[allowed]
    free = min(people - set(claims))

    members = {g: set(m) for g, m in directory["members"].items()}

    def all_members(group, seen):
        for m in members.get(group, set()) - seen:
            seen.add(m)
            if directory["objects"].get(m, {}).get("type") == "ad.group":
                all_members(m, seen)
        return seen

    enabled = {n for n in numbers if not users[n]["disabled"]}
    inside = {g: all_members(g, set()) & enabled for g in members if not directory["outside_members"].get(g)}
    nested = {g for g in inside if any(directory["objects"].get(m, {}).get("type") == "ad.group" for m in members[g])}
    settled = {g: {person_of[n] for n in who if n in person_of} for g, who in inside.items()}
    # An enabled account that leads to nobody, and that no declaration explains, may be anybody's.
    def may_be(who, unexplained, own):
        return people if any(n in unexplained for n in who) else {p for n in who for p in own[n] & people}

    maybe = {g: may_be(who, orphans, numbers) for g, who in inside.items()}
    protected = {g["name"] for g in declarations["privilegedGroups"]}
    # One person in both, through a group inside the first and directly in the second, where the correction takes them out; and
    # somebody who may be in both, about whom nobody can say.
    pairs = [(a, b) for a, b in itertools.product(sorted(nested), sorted(set(inside) - nested - protected))
             if not ({b} | protected) & all_members(a, set()) and len(settled[a] & settled[b]) == 1]
    pairs.sort(key=lambda p: (not (maybe[p[0]] & maybe[p[1]]) - settled[p[0]] - settled[p[1]], p))
    if not pairs:
        sys.exit("the fixtures have no pair of groups for this check")
    first, second = pairs[0]
    person = next(iter(settled[first] & settled[second]))
    member = next(n for n, p in person_of.items() if p == person)
    if member not in members[second] or member in members[first]:
        sys.exit(f"{member} is not where the correction expects it")
    doubtful = (maybe[first] & maybe[second]) - {person}

    if corrected in inside[first] & inside[second]:
        sys.exit(f"{corrected} would be in both groups once it has a number")
    # The same once the account has its number and the member is out of the second group.
    after = [set(orphans) - {corrected}, numbers | {corrected: {free}}]
    still_doubtful = may_be(inside[first], *after) & may_be(inside[second] - {member}, *after)
    if person in still_doubtful:
        sys.exit(f"{person} could not be cleared by the correction")

    # Of each group that such accounts leave open, how many there are: it is said once, about the group.
    def left_open(who_first, who_second, unexplained):
        return sorted(n for n in (len(who & set(unexplained)) for who in (who_first, who_second)) if n)
    open_groups = left_open(inside[first], inside[second], orphans) if doubtful else []
    still_open = left_open(inside[first], inside[second] - {member}, after[0]) if still_doubtful else []
    reason = {"reason": "People of the governance lab", "approvedBy": "Security of the lab"}
    declarations["version"] += 1
    declarations["accountsWithoutPerson"] = [{"source": source, "allowed": [{"name": allowed, **reason}]}]
    declarations["incompatibleGroups"] = [{"id": "lab-pair", "groups": [{"source": source, "name": first}, {"source": source, "name": second}], **reason}]
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "declarations.json").write_text(json.dumps(declarations, separators=(",", ":")), encoding="utf-8")
    plan = {"source": source, "orphans": orphans, "undecided": len(undecided), "conflicts": [person], "doubtful": sorted(doubtful),
            "still_doubtful": sorted(still_doubtful), "open_groups": open_groups, "still_open_groups": still_open,
            "accounts": len(numbers), "people": len(people),
            "correct": {"account": corrected, "number": free, "group": second, "member": member, "person": person,
                        "member_number": person, "unknown_number": "E999999"}}
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(f"expected: {len(orphans)} accounts without a person, {allowed} allowed, {len(undecided)} undecided; "
          f"{person} in {first} and {second}, {len(doubtful)} who may be")
    return 0


def check(args) -> int:
    plan, state = read(args.plan), read(args.state)
    problems = []

    def same(what, found, expected):
        if found != expected:
            problems.append(f"{what}: {found}, not {expected}")

    last, correct = state["evaluation"]["sequence"], plan["correct"]
    findings = {(f["rule"], f["name"] if f["rule"] == "G06" else f["object"]): f for f in state["findings"] if f["rule"] in ("G06", "G07")}
    closed = {("G06", correct["account"]), ("G07", correct["person"])} if args.corrected else set()
    orphans = plan["orphans"] | ({correct["member"]: "UNKNOWN_PERSON"} if args.renumbered else {})
    expected = {("G06", n) for n in orphans} | {("G07", p) for p in plan["conflicts"]}
    same("open", sorted(k for k, f in findings.items() if f["open"]), sorted(expected - closed))
    for k in sorted(expected - closed):
        f = findings.get(k)
        if f:
            blind = args.not_verifiable or args.renumbered and k[0] == "G07"
            if f["sequence"] != last or (f["change"] == "NOT_VERIFIABLE") != blind:
                problems.append(f"{k}: {f['change']} in evaluation {f['sequence']}")
            if k[0] == "G06" and not args.not_verifiable:
                same(k, f["problem"], orphans[k[1]])
    for k in sorted(closed):
        f = findings.get(k)
        if not f or f["change"] != "CLOSED_COMPLIANT" or not f["proof_run"]:
            problems.append(f"{k}: not closed with the run that proves it, but {f and f['change']}")

    document = state["evaluation"]["document"]
    counts = Counter()
    for a in document["assessments"]:
        counts[a["rule"], a["outcome"]] += a["count"]
    controls = {(f["name"], f["source"]) for f in state["findings"] if f["rule"] == "G05" and f["open"]}
    if args.not_verifiable:
        for rule in ("G06", "G07"):
            same(f"{rule} confirmed", counts[rule, "VIOLATION"], 0)
            if (rule, plan["source"]) not in controls:
                problems.append(f"the control of {rule} does not say that it is blind")
    else:
        same("G06 not evaluable", counts["G06", "NOT_EVALUABLE"], plan["undecided"])
        blind = [n for n in document["notEvaluable"] if n["rule"] == "G07"]
        groups = [n for n in blind if n["object"]["type"] == "governance.incompatible-group"]
        doubtful = sorted({n["object"]["nativeId"] for n in blind if n not in groups})
        same("G07 not evaluable", len(doubtful) if args.renumbered else doubtful, plan["people"] if args.renumbered
             else plan["still_doubtful" if args.corrected else "doubtful"])
        same("G07 people", sum(counts["G07", o] for o in ("VIOLATION", "COMPLIANT", "NOT_EVALUABLE")) - len(groups), plan["people"])
        if not args.renumbered:
            same("G07 accounts that leave a group open", sorted(int(r["detail"].removeprefix("accounts: ")) for n in groups for r in n["reasons"]),
                 plan["still_open_groups" if args.corrected else "open_groups"])
        elif not groups:
            problems.append("no group is said to be left open by the account with a number of nobody")
        same("G06 accounts", sum(counts["G06", o] for o in ("VIOLATION", "COMPLIANT", "NOT_EVALUABLE")), plan["accounts"])
    print(f"{args.label}: evaluation {last}, G06 {[(o, c) for (r, o), c in sorted(counts.items()) if r == 'G06']}, "
          f"G07 {[(o, c) for (r, o), c in sorted(counts.items()) if r == 'G07']}, {len(closed)} closed")
    for p in problems:
        print(f"DIFFERENCE {p}")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    p = commands.add_parser("prepare")
    for name in ("directory", "employees", "declarations", "output"):
        p.add_argument(name, type=Path)
    p.add_argument("--deleted", required=True, help="the account that the scenario deleted")
    p.set_defaults(run=prepare)
    c = commands.add_parser("check")
    c.add_argument("plan", type=Path)
    c.add_argument("state", type=Path)
    c.add_argument("label")
    c.add_argument("--corrected", action="store_true")
    c.add_argument("--not-verifiable", action="store_true")
    c.add_argument("--renumbered", action="store_true")
    c.set_defaults(run=check)
    args = parser.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
