#!/usr/bin/env python3
"""Compares what the product says that each account, computer and group reaches with the domain controller (FR-049).

  directory_reach.py DUMP_JSON LISTS_TSV STATE [--drop-a-line]

DUMP_JSON is what `ad-lab.sh membership dump` printed: the stored memberships, and tokenGroups, which the controller computes. LISTS_TSV is
from DirectoryReachReal. For every principal: each group that is confirmed has to hold it, every group on the way has to be one stored
membership from the next, and each group that is not on the list must not hold it, unless the list names it among those of which it cannot
be told. For an account the same is compared with tokenGroups, about security groups; they may differ only where the way leads through a
distribution group, which no token shows. A group that discovery was not told to read is counted apart: the list says that there may be such.

--drop-a-line takes the last line of every list away before the comparison, which then has to fail: the control of this script.
Exit code 1 if anything differs. The server is Samba: this says nothing about a Windows domain controller.
"""
import collections
import importlib.util
import json
import pathlib
import sys

spec = importlib.util.spec_from_file_location("compare", pathlib.Path(__file__).resolve().parent.parent / "active-directory-lab" / "membership_compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


def main():
    dump, state = json.load(open(sys.argv[1], encoding="utf-8")), sys.argv[3]
    groups, accounts = dump["groups"], dump["accounts"]
    name = {k: v["name"] for k, v in [*groups.items(), *accounts.items()]}
    every, security = compare.closure(groups, accounts, False), compare.closure(groups, accounts, True)
    direct = {(m, g) for g, v in groups.items() for m in v["members"]}
    counts, wrong = collections.Counter(), []
    rows = [line.rstrip("\n").split("\t") for line in open(sys.argv[2], encoding="utf-8")]
    # The primary group of an account that was read is known by the account, also if it is outside what discovery reads.
    known = {r[0] for r in rows if r[0] in groups} | {accounts[r[0]]["primary"] for r in rows if r[0] in accounts}
    for who, total, undecided, open_, causes, *rest in rows:
        lines = [rest[i:i + 4] for i in range(0, len(rest), 4)]
        if "--drop-a-line" in sys.argv:
            lines = lines[:-1]
        open_ = set(filter(None, open_.split(",")))
        counts["lists"] += 1
        for code in filter(None, causes.split(",")):
            counts[f"lists with a doubt: {code}"] += 1
        if int(total) != len(known) or int(undecided) != len(open_):
            wrong.append(f"{name[who]}: {total} groups and {undecided} open ones, where {len(known)} were read and {len(open_)} are named")
        confirmed = {g for g, _, sure, _ in lines if sure == "true"}
        for g, how, sure, through in lines:
            if sure != "true":
                counts["memberships on a line, not certain"] += 1
                if g not in open_:
                    wrong.append(f"{name[who]} in {name[g]}: not certain, and not among the open ones")
                continue
            way = [who, *filter(None, through.split(",")), g]
            first = "PRIMARY_GROUP" if who in accounts and accounts[who]["primary"] == way[1] and (how == "PRIMARY_GROUP" or (who, way[1]) not in direct) else None
            stored = all((a, b) in direct or (i == 0 and first) for i, (a, b) in enumerate(zip(way, way[1:])))
            if not stored or (how == "NESTED") != (len(way) > 2) or how == "PRIMARY_GROUP" and not first or how == "DIRECT" and (who, g) not in direct:
                wrong.append(f"{name[who]} in {name[g]}: {how} by {[name[x] for x in way]} is not how it is stored")
            counts[f"memberships on a line: {how}"] += 1
        for g in groups:
            member = g in every[who]
            if g not in known:
                counts["memberships in a group that discovery was not told to read"] += member
                if g in confirmed:
                    wrong.append(f"{name[who]} in {name[g]}: on the list, but nobody read it")
            elif g in open_ and g not in confirmed:
                counts["not told" + (", and it is a member" if member else "")] += 1
            else:
                counts["compared with the stored memberships"] += 1
                if (g in confirmed) != member:
                    wrong.append(f"{name[who]} in {name[g]}: the list says {g in confirmed}, the directory {member}")
                if who in accounts and groups[g]["security"]:
                    if (g in confirmed) == (g in accounts[who]["token"]):
                        counts["compared with tokenGroups"] += 1
                    elif g in confirmed and g not in security[who]:
                        counts["memberships through a distribution group, in no token"] += 1
                    else:
                        wrong.append(f"{name[who]} in {name[g]}: the list says {g in confirmed}, tokenGroups otherwise")
    if not counts["compared with tokenGroups"]:
        wrong.append("nothing was compared with tokenGroups")
    print(f"state\t{state}")
    for k in sorted(counts):
        print(f"{k}\t{counts[k]}")
    print(f"differences\t{len(wrong)}")
    for w in wrong[:20]:
        print(f"WRONG\t{w}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
