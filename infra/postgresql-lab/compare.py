#!/usr/bin/env python3
"""Compare the platform's current PostgreSQL observations with the lab's evaluation manifest (M1.3).

  compare.py EVALUATION_JSON STORE_JSON

EVALUATION_JSON is written by tools/synthetic-org (export-postgresql) from the dataset alone; STORE_JSON is
the platform database's current state of the source (objects with their current facts, relationships),
dumped by admin-plane.sh. Only objects whose presence is OBSERVED are compared. Checks, for the fixture
objects: roles and their attributes; memberships with their options and grantor; databases, schemas and
relations with owner and ACL state; the complete set of ACL entries of each of them (grantee or PUBLIC,
grantor, privileges, grant options, column); row-level security policies (metadata and roles only);
default privileges; and that nothing outside the boundary and no canary value was observed.
Exit status: 0 equal, 1 differences (listed), 2 usage.
"""

from __future__ import annotations

import json
import sys


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    evaluation = json.load(open(argv[1], encoding="utf-8"))
    store = json.load(open(argv[2], encoding="utf-8"))
    problems: list[str] = []
    objects = {(o["type"], o["id"]): o for o in store["objects"] if o["presence"] == "OBSERVED"}
    relationships = [r for r in store["relationships"] if r["presence"] == "OBSERVED"]

    def of_type(t):
        return [o for (ot, _), o in objects.items() if ot == t]

    def targets(rel_type, from_id):
        return [r["to"] for r in relationships if r["type"] == rel_type and r["from"] == from_id]

    def sources(rel_type, to_id):
        return [r["from"] for r in relationships if r["type"] == rel_type and r["to"] == to_id]

    role_name = {o["id"]: o["facts"]["name"] for o in of_type("pg.role")}
    role_by_name = {o["facts"]["name"]: o for o in of_type("pg.role")}

    def one_role(rel_type, from_id):
        found = targets(rel_type, from_id)
        return role_name.get(found[0], "?" + found[0]) if len(found) == 1 else ("<none>" if not found else "<several>")

    def acl_of(object_id):
        entries = set()
        for entry_id in sources("pg.acl-on", object_id):
            entry = objects.get(("pg.acl-entry", entry_id))
            if entry is None:
                continue
            f = entry["facts"]
            grantee = targets("pg.acl-grantee", entry_id)
            entries.add((f.get("column"), role_name.get(grantee[0], "?") if grantee else "PUBLIC", one_role("pg.acl-grantor", entry_id),
                         f.get("privileges", ""), f.get("grantable", "")))
        return entries

    def expected_entries(acl, column=None):
        return {(e.get("column", column), e["grantee"], e["grantor"], ",".join(e["privileges"]), ",".join(e["grantable"])) for e in acl}

    def compare_acl(what, object_id, expected):
        observed = acl_of(object_id)
        for e in sorted(expected - observed, key=str):
            problems.append(f"{what}: ACL entry missing {e}")
        for e in sorted(observed - expected, key=str):
            problems.append(f"{what}: unexpected ACL entry {e}")

    # Roles and their attributes.
    flags = {"can_login": "can_login", "superuser": "superuser", "bypass_rls": "bypass_rls", "inherit": "inherit",
             "create_role": "create_role"}
    for r in evaluation["roles"]:
        o = role_by_name.get(r["name"])
        if o is None:
            problems.append(f"role {r['name']} not observed")
            continue
        for key, fact in flags.items():
            if o["facts"].get(fact) != str(r[key]).lower():
                problems.append(f"role {r['name']}: {fact} is {o['facts'].get(fact)}, expected {str(r[key]).lower()}")
        if o["facts"].get("valid_until") != r["valid_until"]:
            problems.append(f"role {r['name']}: valid_until is {o['facts'].get('valid_until')}, expected {r['valid_until']}")
    if evaluation["discovery_role"] not in role_by_name:
        problems.append("the discovery role was not observed")

    # Memberships among the fixture roles: exactly the expected ones, with options and grantor.
    fixture_roles = {r["name"] for r in evaluation["roles"]} | {evaluation["discovery_role"]}
    expected = {(m["member"], m["role"], m["grantor"], str(m["admin_option"]).lower(), str(m["inherit_option"]).lower(),
                 str(m["set_option"]).lower()) for m in evaluation["memberships"]}
    observed = set()
    for m in of_type("pg.membership"):
        member, granted = one_role("pg.member", m["id"]), one_role("pg.granted-role", m["id"])
        if member in fixture_roles or granted in fixture_roles:
            observed.add((member, granted, one_role("pg.granted-by", m["id"]), m["facts"].get("admin_option"),
                          m["facts"].get("inherit_option"), m["facts"].get("set_option")))
    for e in sorted(expected - observed):
        problems.append(f"membership missing {e}")
    for e in sorted(observed - expected):
        problems.append(f"unexpected membership {e}")

    # Databases: owner and complete ACL.
    databases = {o["facts"]["name"]: o for o in of_type("pg.database")}
    for d in evaluation["database_objects"]:
        o = databases.get(d["name"])
        if o is None:
            problems.append(f"database {d['name']} not observed")
            continue
        if one_role("pg.owned-by", o["id"]) != d["owner"]:
            problems.append(f"database {d['name']}: owner {one_role('pg.owned-by', o['id'])}, expected {d['owner']}")
        compare_acl(f"database {d['name']}", o["id"], expected_entries(d["acl"]))

    # Schemas, relations, their owners, ACL states and complete ACLs.
    schemas = {(o["facts"]["database"], o["facts"]["name"]): o for o in of_type("pg.schema")}
    relations = {(o["facts"]["database"], o["facts"]["schema"], o["facts"]["name"]): o for o in of_type("pg.relation")}
    acl = evaluation["acl"]
    for s in evaluation["schema_objects"]:
        o = schemas.get((s["database"], s["name"]))
        if o is None:
            problems.append(f"schema {s['database']}.{s['name']} not observed")
            continue
        if one_role("pg.owned-by", o["id"]) != s["owner"]:
            problems.append(f"schema {s['database']}.{s['name']}: owner {one_role('pg.owned-by', o['id'])}, expected {s['owner']}")
        if f"{s['database']}.{s['name']}" in evaluation["schemas"]:
            compare_acl(f"schema {s['database']}.{s['name']}", o["id"], expected_entries(
                [e for e in acl if e["object_kind"] == "schema" and e["database"] == s["database"] and e["name"] == s["name"]]))
    for r in evaluation["relations"]:
        key = (r["database"], r["schema"], r["name"])
        o = relations.get(key)
        what = "relation " + ".".join(key)
        if o is None:
            problems.append(f"{what} not observed")
            continue
        for fact in ("kind", "acl_state"):
            if o["facts"].get(fact) != r[fact]:
                problems.append(f"{what}: {fact} is {o['facts'].get(fact)}, expected {r[fact]}")
        if one_role("pg.owned-by", o["id"]) != r["owner"]:
            problems.append(f"{what}: owner {one_role('pg.owned-by', o['id'])}, expected {r['owner']}")
        compare_acl(what, o["id"], expected_entries(
            [e for e in acl if e["object_kind"] in ("relation", "column") and (e["database"], e["schema"], e["name"]) == key]))

    # Row-level security policies: metadata and roles only.
    policies = {(o["facts"]["database"], o["facts"]["schema"], o["facts"]["relation"], o["facts"]["name"]): o
                for o in of_type("pg.policy")}
    for p in evaluation["policies"]:
        key = (p["database"], p["schema"], p["relation"], p["name"])
        o = policies.get(key)
        if o is None:
            problems.append(f"policy {key} not observed")
            continue
        want = {"command": p["command"], "permissive": str(p["permissive"]).lower(), "has_using": str(p["has_using"]).lower(),
                "has_with_check": str(p["has_with_check"]).lower(), "role_count": str(len(p["roles"])),
                "applies_to_public": str(not p["roles"]).lower()}
        for fact, value in want.items():
            if o["facts"].get(fact) != value:
                problems.append(f"policy {key}: {fact} is {o['facts'].get(fact)}, expected {value}")
        roles = sorted(role_name.get(t, "?") for t in targets("pg.policy-role", o["id"]))
        if roles != sorted(p["roles"]):
            problems.append(f"policy {key}: roles {roles}, expected {sorted(p['roles'])}")
        if len(targets("pg.policy-on", o["id"])) != 1:
            problems.append(f"policy {key}: not linked to exactly one relation")

    # Default privileges.
    defaults = {}
    for o in of_type("pg.default-acl"):
        defaults[(o["facts"]["database"], one_role("pg.default-for-role", o["id"]), o["facts"].get("schema"), o["facts"]["object_type"])] = o
    for d in evaluation["default_acls"]:
        key = (d["database"], d["role"], d["schema"], d["object_type"])
        o = defaults.get(key)
        if o is None:
            problems.append(f"default privileges {key} not observed")
            continue
        compare_acl(f"default privileges {key}", o["id"], expected_entries(d["acl"]))

    # Outside the boundary, and canaries.
    never = evaluation["never_observed"]
    for o in objects.values():
        f = o["facts"]
        if f.get("database") in never["databases"]:
            problems.append(f"an object of the uncovered database {f.get('database')} was observed: {o['type']} {o['id']}")
        if o["type"] in ("pg.relation", "pg.policy") and f.get("schema") in never["schemas"]:
            problems.append(f"an object of the uncovered schema {f.get('schema')} was observed: {o['type']} {o['id']}")
        if o["type"] == "pg.relation" and f.get("name") in never["relations"]:
            problems.append(f"the uncovered relation {f.get('name')} was observed")
    text = json.dumps(store)
    for value in never["values"]:
        if value in text:
            problems.append("a canary value was observed")

    if problems:
        for p in problems[:80]:
            print("DIFF " + p)
        print(f"{len(problems)} difference(s)")
        return 1
    n_acl = sum(1 for _ in of_type("pg.acl-entry"))
    print(f"equal: {len(evaluation['roles'])} fixture roles, {len(evaluation['memberships'])} memberships, "
          f"{len(evaluation['database_objects'])} databases, {len(evaluation['schema_objects'])} schemas, "
          f"{len(evaluation['relations'])} relations with complete ACLs, {len(evaluation['policies'])} policies, "
          f"{len(evaluation['default_acls'])} default privileges ({n_acl} ACL entries observed in all); "
          "nothing outside the boundary, no canary value")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
