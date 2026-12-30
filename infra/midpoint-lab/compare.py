#!/usr/bin/env python3
"""Compares what IDENTIVYR published and concluded with midPoint's database and with Samba's, both ways.

  compare.py midpoint STORE DUMP     every object, fact and relationship of the midPoint source
  compare.py directory STORE DIRECTORY                      the accounts, the groups and the memberships of the two subtrees
  compare.py findings STATE DUMP DIRECTORY GROUP=ROLE...    the open findings of G09, against what follows from the two databases

STORE is the platform's state of a source (admin-plane.sh, store_dump), STATE what the last evaluation says of G09 (mp_state), DUMP
and DIRECTORY what midpoint_lab.py reads. Exit status: 0 equal, 1 different, 2 misuse. Written from the guide and from ADR-051,
not from the code that it checks.
"""
import datetime
import json
import sys


def read(file: str) -> dict:
    with open(file, encoding="utf-8") as f:
        return json.load(f)


def report(differences: list, what: str) -> int:
    for d in differences[:25]:
        print("DIFF", d)
    print(f"{what}; {len(differences)} differences")
    return 1 if differences else 0


def sets(name: str, found: set, expected: set) -> list:
    return [f"{name} here and not there: {x}" for x in sorted(found - expected, key=str)] + \
           [f"{name} there and not here: {x}" for x in sorted(expected - found, key=str)]


def instant(text: str) -> float:
    return round(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp(), 3)


def midpoint(store: dict, dump: dict) -> int:
    def facts(f: dict) -> str:
        return json.dumps({n: instant(v) if n in ("created_at", "modified_at") and isinstance(v, str) else v for n, v in f.items()}, sort_keys=True)

    found = {(o["type"].removeprefix("midpoint."), o["id"], facts(o["facts"])) for o in store["objects"] if o["presence"] == "OBSERVED"}
    links = {(r["type"].removeprefix("midpoint."), r["from"], r["to"]) for r in store["relationships"] if r["presence"] == "OBSERVED"}
    expected, expected_links = {(k, i, facts(f)) for k, i, f in dump["objects"]}, {tuple(r) for r in dump["relationships"]}
    if not found or not links or {k for k, _, _ in expected} != {"person", "role", "assignment", "account", "directory-group"} \
            or {k for k, _, _ in expected_links} != {"has-assignment", "gives", "has-role", "has-account", "projects-to"}:
        return report(["a kind is missing: the comparison would prove nothing"], "midPoint")
    return report(sets("object", found, expected) + sets("relationship", links, expected_links),
                  f"midPoint: {len(found)} objects with their facts and {len(links)} relationships")


def directory(store: dict, held: dict) -> int:
    seen = [o for o in store["objects"] if o["presence"] == "OBSERVED"]
    users = {(o["id"], o["facts"]["sam_account_name"], o["facts"]["account_disabled"] == "false") for o in seen if o["type"] == "ad.user"}
    groups = {(o["id"], o["facts"]["sam_account_name"]) for o in seen if o["type"] == "ad.group"}
    members = {(r["from"], r["to"]) for r in store["relationships"] if r["type"] == "ad.member-of" and r["presence"] == "OBSERVED"}
    differences = sets("account", users, {tuple(u) for u in held["users"]}) + sets("group", groups, {tuple(g) for g in held["groups"]}) \
        + sets("membership", members, {tuple(m) for m in held["members"]})
    return report(differences if users and groups and members else ["nothing was published"],
                  f"directory: {len(users)} accounts, {len(groups)} groups, {len(members)} memberships")


def expected(dump: dict, held: dict, entrusted: dict) -> set:
    """(problem, about whom, in which group): what somebody would write with the two databases open side by side."""
    facts = {(k, i): f for k, i, f in dump["objects"]}
    group_id = {name: guid for guid, name in held["groups"]}
    role_id = {f["name"]: i for (k, i), f in facts.items() if k == "role"}
    enabled = {guid: on for guid, _, on in held["users"]}
    members = {tuple(m) for m in held["members"]}
    links = {}
    for kind, a, b in dump["relationships"]:
        links.setdefault((kind, a), set()).add(b)
    account = {}  # objectGUID to (person, the account as midPoint keeps it)
    for (kind, person) in facts:
        for a in links.get(("has-account", person), ()) if kind == "person" else ():
            # midPoint keeps an account for a while after it is gone, without its identifier.
            if facts["account", a].get("dead") != "true":
                account[facts["account", a]["directory_object_guid"]] = person, facts["account", a]
    out = set()

    def active(person: str) -> bool:
        return facts["person", person]["effective_status"] == "enabled"

    concerned = set()
    for group, role in entrusted.items():
        g, r = group_id[group], role_id[role]
        for guid in enabled:
            person = account.get(guid, (None, None))[0]
            has, member = r in links.get(("has-role", person), ()), (guid, g) in members
            if person and (has or member):
                concerned.add(guid)
            if has and not member and active(person):
                out.add(("given-but-missing", guid, g))
            elif has and member:
                origins = {facts["assignment", a]["origin"] for a in links.get(("has-assignment", person), ())
                           if r in links.get(("gives", a), ())}
                if origins == {"from-directory"}:
                    out.add(("copied-from-directory", guid, g))
            elif member and not has and enabled[guid]:
                out.add(("not-given-by-midpoint", guid, g))
        for (kind, person) in facts:
            if kind == "person" and r in links.get(("has-role", person), ()) and active(person) \
                    and not any(p == person and guid in enabled for guid, (p, _) in account.items()):
                out.add(("given-but-missing", person, g))
    for guid in concerned:
        decided = account[guid][1]["administrative_status"] == "enabled"
        if enabled[guid] != decided:
            out.add(("disabled-against-midpoint" if decided else "enabled-against-midpoint", guid, None))
    return out


def findings(state: dict, dump: dict, held: dict, entrusted: dict) -> int:
    held_names = {guid: name for guid, name, *_ in held["users"] + held["groups"]}
    found = {(f["problem"].lower().replace("_", "-"), f["object"], f["group"]) for f in state["findings"]}
    want = expected(dump, held, entrusted)
    for problem, who, group in sorted(want, key=str):
        print(f"expected: {problem} {held_names.get(who, 'a person without an account')} {held_names.get(group, '')}")
    return report(sets("finding", found, want) + [f"not evaluable: {n}" for n in state["not_evaluable"]], f"G09: {len(found)} open findings, {len(want)} expected")


def main(arguments: list) -> int:
    if arguments[:1] == ["midpoint"] and len(arguments) == 3:
        return midpoint(*map(read, arguments[1:]))
    if arguments[:1] == ["directory"] and len(arguments) == 3:
        return directory(*map(read, arguments[1:]))
    if arguments[:1] == ["findings"] and len(arguments) > 4:
        return findings(*map(read, arguments[1:4]), dict(a.split("=") for a in arguments[4:]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
