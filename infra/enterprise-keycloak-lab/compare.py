#!/usr/bin/env python3
"""Compares what IDENTIVYR published of the lab's realm with Keycloak itself, both ways.

  compare.py STORE REFERENCE [--read WHAT] [--disabled ID]
        STORE is the platform's current state of the source (admin-plane.sh, store_dump); REFERENCE is the realm as its
        administrator reads it (keycloak-lab.sh dump) or as its database holds it (keycloak-lab.sh database). Everything
        observed must be in the reference and the reverse. --read says what was asked for: 'realm', 'trusts',
        'accounts' (with trusts) or 'all' (the default); nothing else may be there. --disabled: an account that its directory
        no longer has, which Keycloak answers as disabled while its database still holds it as enabled.
  compare.py --requests FILE
        every request in FILE (keycloak-lab.sh requests) must be one that the connector may send.

Exit status: 0 equal, 1 different, 2 misuse.
"""
import collections
import json
import re
import sys

NAME = {"realm": "name", "client": "client_id", "client-role": "name", "realm-role": "name", "identity-provider": "alias",
        "user-federation": "name", "group": "name"}
REALM = {"realm", "group", "realm-role", "subgroup-of", "includes-realm-role"}
TRUSTS = REALM | {"identity-provider", "user-federation", "trusts-identity-provider", "trusts-directory"}
ACCOUNTS = TRUSTS | {"user", "linked-to-identity-provider", "from-directory", "member-of", "has-realm-role"}
READ = {"realm": REALM, "trusts": TRUSTS, "accounts": ACCOUNTS,
        "all": ACCOUNTS | {"client", "client-role", "has-client-role", "includes-client-role", "role-of-client"}}
ADMIN = r"/admin/realms/corp"
ID = r"[0-9a-f-]{36}"
PAGE = r"&first=\d+&max=\d+"
STORED = r"briefRepresentation=true&createdAfter="
# Written from the approved list of addresses, not from the connector's code.
ALLOWED = [re.compile(r"GET " + p) for p in (
    ADMIN + r"/users\?" + STORED + r"0(&idpAlias=[\w.%-]+)?" + PAGE,
    ADMIN + r"/users\?" + STORED + r"(0|4102444800000)&exact=true&username=service-account-identivyr-reader" + PAGE,
    ADMIN + r"/users/count\?createdAfter=0",
    ADMIN + rf"/users/{ID}/groups\?briefRepresentation=true" + PAGE,
    ADMIN + rf"/users/{ID}/role-mappings",
    ADMIN + r"/groups\?briefRepresentation=true" + PAGE,
    ADMIN + rf"/groups/{ID}/(children|members)\?briefRepresentation=true" + PAGE,
    ADMIN + rf"/groups/{ID}/role-mappings",
    ADMIN + r"/roles\?briefRepresentation=true" + PAGE,
    ADMIN + r"/roles/[^/?]+/users\?briefRepresentation=true" + PAGE,
    ADMIN + rf"/roles-by-id/{ID}/composites",
    ADMIN + r"/clients\?clientId=(identivyr-reader|realm-management|admin-permissions)",
    ADMIN + r"/clients\?first=\d+&max=\d+",
    ADMIN + rf"/clients/{ID}/roles\?briefRepresentation=true" + PAGE,
    ADMIN + rf"/clients/{ID}/roles/[^/?]+/users\?briefRepresentation=true" + PAGE,
    ADMIN + r"/identity-provider/instances\?briefRepresentation=true" + PAGE,
    ADMIN + r"/identity-provider/instances/[\w.%-]+",
    ADMIN + r"/components\?type=org\.keycloak\.storage\.UserStorageProvider",
    ADMIN + rf"/components\?type=org\.keycloak\.storage\.ldap\.mappers\.LDAPStorageMapper&parent=({ID}|[\w-]{{22}})",
    r"/realms/corp/clients-registrations/default/identivyr-reader",
    ADMIN + rf"/clients/{ID}/installation/providers/keycloak-oidc-keycloak-json")]
TOKEN = "POST /realms/corp/protocol/openid-connect/token"


def requests(file: str) -> int:
    seen, wrong = collections.Counter(), []
    with open(file, encoding="utf-8") as f:
        for line in f:
            request, status = line.rstrip("\n").rsplit(" ", 1)
            matches = [i for i, p in enumerate(ALLOWED) if p.fullmatch(request)]
            if request != TOKEN and not matches:
                wrong.append(f"{request} {status}")
            seen[TOKEN if request == TOKEN else ALLOWED[matches[0]].pattern if matches else "other"] += 1
    for w in wrong[:10]:
        print("not in the list:", w)
    print(f"{sum(seen.values())} requests, {len(seen)} kinds of address, {len(wrong)} not in the list")
    return 1 if wrong or not seen else 0


def store(file: str) -> tuple:
    with open(file, encoding="utf-8") as f:
        read = json.load(f)
    objects, edges = set(), set()
    for o in read["objects"]:
        if o["presence"] == "OBSERVED":
            kind, facts = o["type"].removeprefix("keycloak."), o["facts"]
            if kind == "user":
                name = "(withheld)" if facts.get("username_withheld") == "true" else facts.get("username")
                more = " ".join(v for v in (facts.get("enabled"), facts.get("directory_object_guid")) if v)
            else:
                name, more = facts.get(NAME[kind]), facts.get("enabled", "") if kind in ("client", "identity-provider") else ""
            objects.add((kind, o["id"], name, more))
    for r in read["relationships"]:
        if r["presence"] == "OBSERVED":
            edges.add((r["type"].removeprefix("keycloak."), r["from"], r["to"]))
    return objects, edges


def main(arguments: list) -> int:
    if len(arguments) == 2 and arguments[0] == "--requests":
        return requests(arguments[1])
    if len(arguments) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    options = dict(zip(arguments[2::2], arguments[3::2]))
    kinds_read, disabled = READ[options.get("--read", "all")], options.get("--disabled")
    objects, edges = store(arguments[0])
    with open(arguments[1], encoding="utf-8") as f:
        read = json.load(f)
    # An email address used as a name is not collected: the store says only that it withholds one.
    expected = {(k, i, "(withheld)" if k == "user" and "@" in n else n, m.lower() if k == "user" else m) for k, i, n, m in read["objects"]}
    links = {tuple(r) for r in read["relationships"]}
    expected = {(k, i, n, m.replace("true", "false", 1) if i == disabled else m) for k, i, n, m in expected if k in kinds_read}
    links = {r for r in links if r[0] in kinds_read}
    differences = []
    for what, found, reference in (("object", objects, expected), ("relationship", edges, links)):
        differences += [f"{what} published but not in Keycloak: {x}" for x in sorted(found - reference, key=str)]
        differences += [f"{what} in Keycloak but not published: {x}" for x in sorted(reference - found, key=str)]
    for d in differences[:20]:
        print(d)
    kinds = collections.Counter(x[0] for x in objects | edges)
    print(f"{len(objects)} objects and {len(edges)} relationships of {len(kinds)} kinds; {len(differences)} differences")
    return 1 if differences or not objects or not edges else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
