"""Runs on the lab's domain controller, as the provisioning identity (ad-lab.sh membership STEP; M2-8).

  fixtures   nested groups in OU=Membership of the covered subtree: a chain through all scopes, a cycle, a distribution
             group on the way, two accounts whose names differ by a space, a universal group that becomes
             domain-local while it is somebody's primary group
  generated SEED ACCOUNTS GROUPS   random groups in OU=Generated of the covered subtree, nested as the scopes allow, with cycles,
             distribution groups, computers and other primary groups; the same seed makes the same directory
  outside    a group of the subtree contains Domain Users, which is not in the subtree
  foreign    a foreign principal (Authenticated Users) becomes a member of a group, and so does a contact whose name is
             another one for the directory, but the name of an account once its case is folded
  no-foreign takes both out again
  hidden     the discovery identity may no longer read the member attribute of one group
  shown      it may again
  closed     it may not list the children of one organizational unit, nor read the primary group of one account
  hide GROUP, show GROUP   the same as hidden and shown, for any group of the domain
  remove GROUP SAM         takes a direct member out of a group
  number SAM NUMBER        writes the number of an employee into an account
  dump       prints, for the whole domain, the stored memberships and what the server puts into tokenGroups

Prints JSON for dump, one line otherwise. Nothing here is read by discovery or by the evaluator.
"""
import json
import random
import subprocess
import sys

import ldb
from samba.auth import system_session
from samba.dcerpc import misc, security
from samba.ndr import ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

DOMAIN = "DC=lab,DC=identivyr,DC=test"
OU = "OU=Membership,OU=IDV-Sample-Bank," + DOMAIN
CLOSED_OU = "OU=Closed," + OU
GENERATED_OU = "OU=Generated,OU=IDV-Sample-Bank," + DOMAIN
SECURITY, GLOBAL, LOCAL, UNIVERSAL = -2147483648, 2, 4, 8
# U+212A, the Kelvin sign, is a k in lower case.
LOOK_ALIKE = f"CN=m28-\u212aarl,{OU}"
AUTHENTICATED_USERS = "CN=S-1-5-11,CN=ForeignSecurityPrincipals," + DOMAIN
MEMBER_ATTRIBUTE = "bf9679c0-0de6-11d0-a285-00aa003049e2"
PRIMARY_GROUP_ATTRIBUTE = "bf967a00-0de6-11d0-a285-00aa003049e2"

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)


def dn(name):
    return f"CN={name},{OU}"


def sid(entry):
    return str(ndr_unpack(security.dom_sid, entry["objectSid"][0]))


def guid(entry):
    return str(ndr_unpack(misc.GUID, entry["objectGUID"][0]))


def modify(target, operation, attribute, value):
    db.modify_ldif(f"dn: {target}\nchangetype: modify\n{operation}: {attribute}\n{attribute}: {value}\n")


def group(name, kind, *members):
    db.add_ldif(f"dn: {dn(name)}\nobjectClass: group\nsAMAccountName: {name}\ngroupType: {kind}\n\n")
    for m in members:
        modify(dn(name), "add", "member", dn(m))


def account(name, kind="user", control=514):
    sam = name + ("$" if kind == "computer" else "")
    db.add_ldif(f"dn: {dn(name)}\nobjectClass: {kind}\nsAMAccountName: {sam}\nuserAccountControl: {control}\n\n")


def primary(name, group_name):
    rid = sid(db.search(base=dn(group_name), scope=ldb.SCOPE_BASE, attrs=["objectSid"])[0]).split("-")[-1]
    modify(dn(name), "replace", "primaryGroupID", rid)


def deny(operation, target, right, attribute=None):
    """Sets or deletes an access control entry that denies the discovery identity a right on an object."""
    reader = sid(db.search(base=f"OU=Platform,{DOMAIN}", scope=ldb.SCOPE_ONELEVEL, expression="(sAMAccountName=svc-idv-discovery)",
                           attrs=["objectSid"])[0])
    entry = f"(OD;;{right};{attribute};;{reader})" if attribute else f"(D;;{right};;;{reader})"
    subprocess.run(["samba-tool", "dsacl", operation, "-H", "/var/lib/samba/private/sam.ldb", "--objectdn", target, "--sddl", entry],
                   check=True, stdout=subprocess.DEVNULL)


def fixtures():
    db.add_ldif(f"dn: {OU}\nobjectClass: organizationalUnit\n\n")
    db.add_ldif(f"dn: {CLOSED_OU}\nobjectClass: organizationalUnit\n\n")
    db.add_ldif(f"dn: CN=m28-inside,{CLOSED_OU}\nobjectClass: user\nsAMAccountName: m28-inside\nuserAccountControl: 514\n\n")
    for name in ("m28-nested", "m28-loop", "m28-mail", "m28-special", "m28-converted", "m28-plain", "m28-secret", "m28-karl"):
        account(name)
    account("m28-pc", "computer", 4098)
    group("m28-a", SECURITY + GLOBAL, "m28-nested", "m28-pc")
    group("m28-b", SECURITY + UNIVERSAL, "m28-a")
    group("m28-c", SECURITY + LOCAL, "m28-b")
    group("m28-cycle1", SECURITY + UNIVERSAL, "m28-loop")
    group("m28-cycle2", SECURITY + UNIVERSAL, "m28-cycle1")
    modify(dn("m28-cycle1"), "add", "member", dn("m28-cycle2"))
    group("m28-list", UNIVERSAL, "m28-mail")
    group("m28-after-list", SECURITY + UNIVERSAL, "m28-list")
    group("m28-primary", SECURITY + GLOBAL, "m28-special")
    primary("m28-special", "m28-primary")
    group("m28-over-primary", SECURITY + UNIVERSAL, "m28-primary")
    group("m28-was-universal", SECURITY + UNIVERSAL, "m28-converted")
    primary("m28-converted", "m28-was-universal")
    modify(dn("m28-was-universal"), "replace", "groupType", SECURITY + LOCAL)
    group("m28-over-converted", SECURITY + LOCAL, "m28-was-universal")
    group("m28-everyone", SECURITY + LOCAL)
    group("m28-foreign", SECURITY + LOCAL)
    group("m28-hidden", SECURITY + GLOBAL, "m28-secret")
    # Two accounts whose names differ by one space only, each in a group of its own.
    for sam, cn in (("m28-spaced", "CN=Rossi\\, Mario"), ("m28-unspaced", "CN=Rossi\\,Mario")):
        db.add_ldif(f"dn: {cn},{OU}\nobjectClass: user\nsAMAccountName: {sam}\nuserAccountControl: 514\n\n")
        group(f"m28-of-{sam[4:]}", SECURITY + GLOBAL)
        modify(dn(f"m28-of-{sam[4:]}"), "add", "member", f"{cn},{OU}")
    print("ok: a universal group became domain-local while it was somebody's primary group")


def generated(seed, accounts, groups):
    """Whose member a group may be: a global group only of what is of its own domain, and nothing but another domain-local one holds one."""
    r = random.Random(seed)
    of = lambda name: f"CN={name},{GENERATED_OU}"
    db.add_ldif(f"dn: {GENERATED_OU}\nobjectClass: organizationalUnit\n\n")
    people = [f"m213-u{i}" for i in range(accounts)]
    for name in people:
        kind = "computer" if r.random() < 0.15 else "user"
        sam, control = (name + "$", 4098) if kind == "computer" else (name, 514)
        db.add_ldif(f"dn: {of(name)}\nobjectClass: {kind}\nsAMAccountName: {sam}\nuserAccountControl: {control}\n\n")
    scopes = {f"m213-g{i}": r.choice((GLOBAL, GLOBAL, UNIVERSAL, LOCAL)) for i in range(groups)}
    secure = {name: r.random() < 0.85 for name in scopes}
    allowed = {GLOBAL: (GLOBAL,), UNIVERSAL: (GLOBAL, UNIVERSAL), LOCAL: (GLOBAL, UNIVERSAL, LOCAL)}
    for name, scope in scopes.items():
        db.add_ldif(f"dn: {of(name)}\nobjectClass: group\nsAMAccountName: {name}\ngroupType: {scope + (SECURITY if secure[name] else 0)}\n\n")
    members = {name: set(r.sample(people, min(len(people), r.randint(0, 5)))) for name in scopes}
    for name, scope in scopes.items():
        inside = [g for g, s in scopes.items() if s in allowed[scope] and g != name]  # in both directions, so there are cycles
        members[name] |= set(r.sample(inside, min(len(inside), r.choice((0, 0, 1, 1, 2)))))
    for name, who in members.items():
        for m in sorted(who):
            modify(of(name), "add", "member", of(m))
    for name in people:
        own = [g for g in scopes if name in members[g] and secure[g] and scopes[g] != LOCAL]
        if own and r.random() < 0.2:
            rid = sid(db.search(base=of(r.choice(own)), scope=ldb.SCOPE_BASE, attrs=["objectSid"])[0]).split("-")[-1]
            modify(of(name), "replace", "primaryGroupID", rid)
    print(f"ok: {accounts} accounts and {groups} groups from the seed {seed}")


def dump():
    entries = db.search(base=DOMAIN, scope=ldb.SCOPE_SUBTREE, expression="(|(objectClass=user)(objectClass=group))",
                        attrs=["objectGUID", "objectSid", "objectClass", "sAMAccountName", "groupType", "member", "primaryGroupID"])
    # As the server writes them: folding the case would take the contact for the account.
    ids = {str(e.dn): guid(e) for e in entries}
    by_sid = {sid(e): guid(e) for e in entries}
    domain_sid = sid(db.search(base=DOMAIN, scope=ldb.SCOPE_BASE, attrs=["objectSid"])[0])
    groups, accounts = {}, {}
    for e in entries:
        if "groupType" in e:
            groups[guid(e)] = {"name": str(e["sAMAccountName"]), "security": int(str(e["groupType"])) < 0,
                               "members": sorted(ids[m] for m in (str(x) for x in e.get("member", [])) if m in ids)}
        else:
            token = db.search(base=e.dn, scope=ldb.SCOPE_BASE, attrs=["tokenGroups"])[0].get("tokenGroups", [])
            accounts[guid(e)] = {"name": str(e["sAMAccountName"]), "primary": by_sid[f"{domain_sid}-{e['primaryGroupID']}"],
                                 "token": sorted(by_sid[s] for s in (str(ndr_unpack(security.dom_sid, t)) for t in token) if s in by_sid)}
    json.dump({"groups": groups, "accounts": accounts}, sys.stdout)


def named(sam):
    """The object of the domain with that sAMAccountName."""
    return str(db.search(base=DOMAIN, scope=ldb.SCOPE_SUBTREE, expression=f"(sAMAccountName={sam})", attrs=["objectGUID"])[0].dn)


def main(step, *names):
    if step == "fixtures":
        fixtures()
    elif step == "generated":
        generated(*map(int, sys.argv[2:5]))
    elif step == "outside":
        modify(dn("m28-everyone"), "add", "member", f"CN=Domain Users,CN=Users,{DOMAIN}")
        print("ok: m28-everyone contains Domain Users")
    elif step == "foreign":
        modify(dn("m28-foreign"), "add", "member", AUTHENTICATED_USERS)
        db.add({"dn": LOOK_ALIKE, "objectClass": "contact"})
        modify(dn("m28-foreign"), "add", "member", LOOK_ALIKE)
        print("ok: m28-foreign contains Authenticated Users and a contact that looks like m28-karl")
    elif step == "no-foreign":
        modify(dn("m28-foreign"), "delete", "member", AUTHENTICATED_USERS)
        db.delete(LOOK_ALIKE)
        print("ok: m28-foreign is empty again")
    elif step == "hidden":
        deny("set", dn("m28-hidden"), "RP", MEMBER_ATTRIBUTE)
        print("ok: the discovery identity may not read the members of m28-hidden")
    elif step == "shown":
        deny("delete", dn("m28-hidden"), "RP", MEMBER_ATTRIBUTE)
        print("ok: the discovery identity may read the members of m28-hidden again")
    elif step == "closed":
        deny("set", CLOSED_OU, "LC")
        deny("set", dn("m28-plain"), "RP", PRIMARY_GROUP_ATTRIBUTE)
        print("ok: the discovery identity may not list OU=Closed, nor read the primary group of m28-plain")
    elif step == "hide":
        deny("set", named(names[0]), "RP", MEMBER_ATTRIBUTE)
        print(f"ok: the discovery identity may not read the members of {names[0]}")
    elif step == "show":
        deny("delete", named(names[0]), "RP", MEMBER_ATTRIBUTE)
        print(f"ok: the discovery identity may read the members of {names[0]} again")
    elif step == "remove":
        modify(named(names[0]), "delete", "member", named(names[1]))
        print(f"ok: {names[1]} is no longer a direct member of {names[0]}")
    elif step == "number":
        for attribute in ("employeeID", "employeeNumber"):
            modify(named(names[0]), "replace", attribute, names[1])
        print(f"ok: {names[0]} has the number of an employee")
    elif step == "dump":
        dump()
    else:
        sys.exit("unknown step")


main(*sys.argv[1:])
