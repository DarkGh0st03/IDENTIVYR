"""Runs in the laboratory's domain controller, as its local administrator: makes groups with unusual members, and prints what the
controller itself stores, one "group-guid member-guid" for each member value. Everything is below two units of its own."""

import sys

import ldb
from samba.auth import system_session
from samba.dcerpc import misc
from samba.ndr import ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

DOMAIN = "DC=lab,DC=identivyr,DC=test"
INSIDE, OUTSIDE = "OU=idv-unusual," + DOMAIN, "OU=idv-unusual-outside," + DOMAIN
NAMES = ["plain", "a/b", "a,b", 'a"b', "a\\b", "a+b", "a=b", "a<b>", "a;b", "#hash", " lead", "trail ", "é ü", "a\nb", "日本", "x" * 64, "a'b", "%41",
         "S-1-5-32", "a#b", "(a)*"]

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)


def clear():
    for unit in (INSIDE, OUTSIDE):
        if db.search(base=DOMAIN, scope=ldb.SCOPE_ONELEVEL, expression="(ou=%s)" % unit.split(",")[0][3:]):
            db.delete(unit, ["tree_delete:1"])


def dn(unit, name):
    out = ldb.Dn(db, unit)
    out.add_child("CN=x")
    out.set_component(0, "CN", name)
    return out


def member(group, who):
    change = ldb.Message(group)
    change["member"] = ldb.MessageElement([str(who)], ldb.FLAG_MOD_ADD, "member")
    db.modify(change)


def guid(entry):
    return str(ndr_unpack(misc.GUID, entry["objectGUID"][0]))


clear()
if sys.argv[1:] == ["clear"]:
    sys.exit()
for unit in (INSIDE, OUTSIDE):
    db.add({"dn": unit, "objectClass": "organizationalUnit"})
groups = {n: dn(INSIDE, n) for n in ("itself", "one", "other", "odd/names")}
for name, at in groups.items():
    db.add({"dn": at, "objectClass": "group", "sAMAccountName": "idv-" + name.replace("/", "-")})
member(groups["itself"], groups["itself"])
member(groups["one"], groups["other"])
member(groups["other"], groups["one"])
for i, name in enumerate(NAMES):
    for unit in (INSIDE, OUTSIDE):
        db.add({"dn": dn(unit, name), "objectClass": "user", "sAMAccountName": "idv-odd-%d-%s" % (i, "in" if unit == INSIDE else "out")})
        member(groups["odd/names"], dn(unit, name))
for at in groups.values():
    entry = db.search(base=at, scope=ldb.SCOPE_BASE, attrs=["objectGUID", "member"])[0]
    for value in entry.get("member", []):
        print(guid(entry), guid(db.search(base=str(value), scope=ldb.SCOPE_BASE, attrs=["objectGUID"])[0]))
