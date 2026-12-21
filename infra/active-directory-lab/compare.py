#!/usr/bin/env python3
"""Compares what the platform holds for the Active Directory source with the lab's evaluation manifest.

  compare.py EVALUATION_JSON STORE_JSON [--absent SAM ...]

EVALUATION_JSON is written by the fixture export, apart from anything discovery reads. STORE_JSON is the
platform's current state of the source (objects with their current facts and presence, relationships
with their presence). Only what is currently OBSERVED counts as present. Accounts named with --absent were
deleted from the directory after the export: they must not be present, nor any of their memberships.

Endpoints outside the covered subtree (the out-of-boundary member, the built-in primary groups) are not
observed objects: a relationship to them is compared as "<outside>". Exit status 0 when equal, 1 with
one DIFF line per difference otherwise. No value is read from the directory itself.
"""
import argparse
import json
import sys

OUTSIDE = "<outside>"
BUILT_IN = {"Domain Users": "513", "Domain Computers": "515"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evaluation")
    parser.add_argument("store")
    parser.add_argument("--absent", nargs="*", default=[])
    args = parser.parse_args()
    evaluation = json.load(open(args.evaluation, encoding="utf-8"))
    store = json.load(open(args.store, encoding="utf-8"))
    absent = set(args.absent)
    diffs: list[str] = []

    present = [o for o in store["objects"] if o["presence"] == "OBSERVED"]
    by_id = {o["id"]: o for o in present}
    name = {}
    for o in present:
        f = o["facts"]
        name[o["id"]] = f.get("sam_account_name") or f["distinguished_name"]

    # Objects
    observed = {f["sam_account_name"]: o for o in present for f in [o["facts"]] if "sam_account_name" in f}
    expected = {k: v for k, v in evaluation["objects"].items() if k not in absent}
    for sam, e in sorted(expected.items()):
        o = observed.get(sam)
        if o is None:
            diffs.append(f"{e['type']} {sam}: not observed")
            continue
        f = o["facts"]
        checks = {"type": (o["type"], e["type"]), "dn": (f.get("distinguished_name"), e["dn"])}
        if e["type"] in ("ad.user", "ad.computer"):
            checks["disabled"] = (f.get("account_disabled"), str(e["disabled"]).lower())
            primary = e["primary_group"]
            if primary in BUILT_IN:
                checks["primary_group_id"] = (f.get("primary_group_id"), BUILT_IN[primary])
        if e["type"] == "ad.user":
            checks["employee_id"] = (f.get("employee_id"), e["employee_id"])
            checks["employee_number"] = (f.get("employee_number"), e.get("employee_number", e["employee_id"]))
            checks["upn"] = (f.get("user_principal_name"), e["upn"])
            checks["has_spn"] = (f.get("has_service_principal_name"), str(e["has_spn"]).lower())
        if e["type"] == "ad.computer":
            checks["dns_host_name"] = (f.get("dns_host_name"), e["dns_host_name"])
        if e["type"] == "ad.group":
            checks["group_scope"] = (f.get("group_scope"), e["group_scope"])
            checks["security_enabled"] = (f.get("security_enabled"), str(e["security_enabled"]).lower())
        for field, (got, want) in checks.items():
            if got != want:
                diffs.append(f"{e['type']} {sam}: {field} is {got!r}, expected {want!r}")
        if not f.get("object_sid", "").startswith("S-1-5-21-"):
            diffs.append(f"{e['type']} {sam}: no domain SID")
    for sam in sorted(set(observed) - set(expected)):
        diffs.append(f"{observed[sam]['type']} {sam}: observed, not expected")
    for sam in evaluation["never_observed"]:
        if sam in observed:
            diffs.append(f"{sam}: outside the covered subtree, but observed")
    ous = sorted(o["facts"]["distinguished_name"] for o in present if o["type"] == "ad.organizational-unit")
    if ous != sorted(evaluation["organizational_units"]):
        diffs.append(f"organizational units {ous}, expected {sorted(evaluation['organizational_units'])}")

    # Direct memberships and primary groups, as currently observed
    outside = set(evaluation["never_observed"])
    members: dict[str, set[str]] = {}
    primary: dict[str, str] = {}
    for r in store["relationships"]:
        if r["presence"] != "OBSERVED":
            continue
        source = name.get(r["from"], OUTSIDE)
        target = name.get(r["to"], OUTSIDE)
        if r["type"] == "ad.member-of":
            members.setdefault(target, set()).add(source)
        elif r["type"] == "ad.primary-group":
            if source in primary:
                diffs.append(f"{source}: more than one primary group")
            primary[source] = target
    for group, want in sorted(evaluation["members"].items()):
        want_set = {OUTSIDE if m in outside else m for m in want if m not in absent}
        got = members.pop(group, set())
        for m in sorted(want_set - got):
            diffs.append(f"membership missing: {m} in {group}")
        for m in sorted(got - want_set):
            diffs.append(f"membership not expected: {m} in {group}")
    for group, got in sorted(members.items()):
        diffs.append(f"memberships of an unexpected group {group}: {sorted(got)}")
    for sam, e in sorted(expected.items()):
        if e["type"] in ("ad.user", "ad.computer"):
            want = OUTSIDE if e["primary_group"] in BUILT_IN else e["primary_group"]
            if primary.get(sam) != want:
                diffs.append(f"{sam}: primary group {primary.get(sam)!r}, expected {want!r}")

    for d in diffs[:60]:
        print(f"DIFF {d}")
    if diffs:
        print(f"{len(diffs)} difference(s)")
        return 1
    counts = {t: sum(1 for o in present if o["type"] == t) for t in ("ad.user", "ad.computer", "ad.group", "ad.organizational-unit")}
    memberships = sum(len(v) for v in evaluation["members"].values()) - sum(
        1 for v in evaluation["members"].values() for m in v if m in absent)
    print(f"equal: {counts['ad.user']} users, {counts['ad.computer']} computers, {counts['ad.group']} groups, "
          f"{counts['ad.organizational-unit']} organizational units, {memberships} direct memberships "
          f"(one to an account outside the subtree), {len(primary)} primary groups (one non-default); "
          f"nothing from outside the subtree observed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
