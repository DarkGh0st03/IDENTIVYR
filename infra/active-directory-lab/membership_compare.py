#!/usr/bin/env python3
"""Compares the answers of the membership evaluator with the domain controller (M2-8).

  membership_compare.py DUMP_JSON REPORT_JSON [--decided] [--no-denial] [--hidden NAME] [--open NAME] [--out FILE --state NAME]

DUMP_JSON is what ad-lab.sh membership dump printed: the stored memberships and tokenGroups. REPORT_JSON is the
directory-membership-report of the core for the same directory. Three things are compared for the principals and groups of
the report:

  1. the closure of the stored memberships over security groups alone, computed here, with tokenGroups;
  2. every CONFIRMED and DENIED with the closure over all groups;
  3. every CONFIRMED and DENIED of an account about a security group with tokenGroups. They may differ only where the
     way leads through a distribution group, which no token shows; those are counted.

--decided: nothing may be UNKNOWN. --no-denial: nothing may be DENIED. --hidden NAME: the members of that group could not be
read by the discovery identity; every true member of it must be UNKNOWN, and there must be one. --open NAME: somebody whom
this directory does not know is in that group; nobody may be DENIED about it, and somebody must be DENIED about another.
--out FILE: the counts for the report of M2-13, whatever the result; --state NAME says which directory it was. The digests are over names:
the ids of a directory are new each time it is made.
Exit status 0 when all agree. The server is Samba: this says nothing about a Windows domain controller.
"""
import argparse
import hashlib
import json
import sys


def closure(groups: dict, accounts: dict, security_only: bool) -> dict[str, set[str]]:
    direct: dict[str, set[str]] = {}
    for g, v in groups.items():
        if v["security"] or not security_only:
            for m in v["members"]:
                direct.setdefault(m, set()).add(g)
    for a, v in accounts.items():
        if groups[v["primary"]]["security"] or not security_only:
            direct.setdefault(a, set()).add(v["primary"])
    out = {}
    for p in [*groups, *accounts]:
        found: set[str] = set()
        todo = [p]
        while todo:
            new = direct.get(todo.pop(), set()) - found
            found |= new
            todo += new
        out[p] = found
    return out


def write(args, report: dict, counts: dict, wrong: dict, said: list, diffs: int, against_token: int) -> None:
    unknown: dict[str, dict[str, int]] = {}
    for reason, n in report["unknown_answers_by_reason"].items():
        code, _, where = reason.partition(" ")
        unknown.setdefault(code, {})[where or "directory"] = n
    outcomes = {o: sum(n for k, n in counts.items() if k.removesuffix("_UNCERTAIN") == o) for o in ("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN")}
    decided = outcomes["CONFIRMED"] + outcomes["DENIED"]
    digest = lambda lines: hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"server": "Samba 4 (not Windows)", "state": args.state, "answers": outcomes, "unknown": unknown,
                   "compared": {"agree": decided - sum(wrong.values()), "false_confirmed": wrong["CONFIRMED"], "false_denied": wrong["DENIED"],
                                "other": diffs - sum(wrong.values())},
                   "digests": {"questions": digest(q for q, _ in said), "answers": digest(f"{q}: {o}" for q, o in said)},
                   "also": {"equal to tokenGroups": against_token, "uncertain": sum(n for k, n in counts.items() if k.endswith("_UNCERTAIN"))}}, f, indent=1)
        f.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("dump")
    parser.add_argument("report")
    parser.add_argument("--decided", action="store_true")
    parser.add_argument("--no-denial", action="store_true")
    parser.add_argument("--hidden")
    parser.add_argument("--open")
    parser.add_argument("--out")
    parser.add_argument("--state", default="directory")
    args = parser.parse_args()
    dump = json.load(open(args.dump, encoding="utf-8"))
    report = json.load(open(args.report, encoding="utf-8"))
    if "refused" in report:
        print(f"DIFF no answers: {report['refused']}")
        return 1
    groups, accounts = dump["groups"], dump["accounts"]
    name = {k: v["name"] for k, v in [*groups.items(), *accounts.items()]}
    every, security = closure(groups, accounts, False), closure(groups, accounts, True)
    diffs = [f"oracle: {name[a]}: closure over security groups and tokenGroups differ in {sorted(name[g] for g in security[a] ^ set(v['token']))}"
             for a, v in accounts.items() if security[a] != set(v["token"])]
    against_token = through_lists = 0
    hidden_unknown = []
    counts: dict[str, int] = {}
    wrong = {"CONFIRMED": 0, "DENIED": 0}
    said = []
    for answer in report["answers"]:
        p = answer["id"]
        for outcome, about in answer["groups"].items():
            counts[outcome] = counts.get(outcome, 0) + len(about)
            for g in about:
                said.append((f"{name[p]} in {name[g]}", outcome))
                if outcome == "UNKNOWN":
                    if args.decided:
                        diffs.append(f"{name[p]} in {name[g]}: not decided")
                    if name[g] == args.hidden and g in every[p]:
                        hidden_unknown.append(name[p])
                    continue
                member = outcome.startswith("CONFIRMED")
                if not member and name[g] == args.open:
                    diffs.append(f"{name[p]} in {name[g]}: denied, but its members are not all known")
                if not member and args.no_denial:
                    diffs.append(f"{name[p]} in {name[g]}: denied")
                if member != (g in every[p]):
                    wrong["CONFIRMED" if member else "DENIED"] += 1
                    diffs.append(f"{name[p]} in {name[g]}: {outcome}, the directory says {g in every[p]}")
                    continue
                if p in accounts and groups[g]["security"]:
                    if member == (g in accounts[p]["token"]):
                        against_token += 1
                    elif member and g not in security[p]:
                        through_lists += 1
                    else:
                        diffs.append(f"{name[p]} in {name[g]}: {outcome}, tokenGroups says otherwise")
                if name[g] == args.hidden and member:
                    diffs.append(f"{name[p]} in {name[g]}: {outcome}, but its members were not readable")
    if args.hidden and not hidden_unknown:
        diffs.append(f"no true member of {args.hidden} among the answers")
    if args.open and (args.open not in name.values() or not counts.get("DENIED")):
        diffs.append(f"nobody was denied anything, or there is no group {args.open}")
    if args.out:
        write(args, report, counts, wrong, said, len(diffs), against_token)
    for d in diffs[:40]:
        print(f"DIFF {d}")
    if diffs:
        print(f"{len(diffs)} difference(s)")
        return 1
    if not against_token:
        print("DIFF nothing was compared with tokenGroups")
        return 1
    print(f"answers {json.dumps(counts, sort_keys=True)}: every decided one agrees with the stored memberships"
          + (f"; UNKNOWN for {', '.join(hidden_unknown)}, in {args.hidden} whose member list was not readable" if args.hidden else ""))
    print(f"{against_token} decided answers about security groups equal tokenGroups; {through_lists} membership(s) through a distribution "
          f"group are in no token; {sum(1 for a in accounts.values() if a['token'])} tokenGroups equal the closure computed from member")
    if report["unknown_answers_by_reason"]:
        print("UNKNOWN by reason: " + json.dumps(report["unknown_answers_by_reason"], sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
