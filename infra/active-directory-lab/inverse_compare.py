"""Compares "who is a member of this group" (inverse-access-report, M2-9) with the domain controller. Laboratory only: Samba, not Windows.

  python3 inverse_compare.py id DUMP_JSON GROUP                    prints the GUID of a group
  python3 inverse_compare.py compare DUMP_JSON GROUP REPORT_JSON [--all]   exit code 1 if they disagree

DUMP_JSON is what ad-lab.sh membership dump printed. The true members are the closure of the stored memberships and primary
groups, computed by membership_compare.py. Whoever is CONFIRMED must be a member. A member must be in a list; one that is in
none must be covered by the notice that the set of subjects is not complete, which this script counts and prints. With --all no
member may be in no list: every one of them is in the subtree that was read.
"""
import json
import sys

from membership_compare import closure


def main(step: str, dump_path: str, group: str, report_path: str = "", every: str = "") -> int:
    dump = json.load(open(dump_path, encoding="utf-8"))
    groups, accounts = dump["groups"], dump["accounts"]
    target = next(k for k, v in groups.items() if v["name"] == group)
    if step == "id":
        print(target)
        return 0
    report = json.load(open(report_path, encoding="utf-8"))
    if "refused" in report:
        print(f"DIFF no list: {report['refused']}")
        return 1
    name = {k: v["name"] for k, v in [*groups.items(), *accounts.items()]}
    members = {p for p, held in closure(groups, accounts, False).items() if target in held}
    confirmed, unknown = ({line["id"] for line in report[k]} for k in ("confirmed", "unknown"))
    counts = report["counts"]
    diffs = [f"{name.get(p, p)} is CONFIRMED in {group} and is no member" for p in confirmed - members]
    unnamed = members - confirmed - unknown
    if unnamed and report["subject_set"]["enumerable"]:
        diffs.append(f"{sorted(name[p] for p in unnamed)} are in no list, and the list says it is complete")
    if unnamed and every == "--all":
        diffs.append(f"{sorted(name[p] for p in unnamed)} are members and in no list")
    # An observed member may not be among the denied: the numbers have to leave room for nobody but the others.
    if counts["DENIED"] > len(set(name) - members - unknown):
        diffs.append(f"{counts['DENIED']} denied, but only {len(set(name) - members - unknown)} are no members")
    if counts["CONFIRMED"] != len(confirmed) or counts["UNKNOWN"] != len(unknown):
        diffs.append("the counts are not those of the lists")
    for d in diffs:
        print(f"DIFF {d}")
    if not diffs:
        print(f"who is in {group}: {json.dumps(counts)}; {len(members)} member(s) in the directory, {len(members & confirmed)} CONFIRMED, "
              f"{len(members & unknown)} UNKNOWN, {len(unnamed)} in no list; complete set: {report['subject_set']['enumerable']}")
    return 1 if diffs else 0


sys.exit(main(*sys.argv[1:]))
