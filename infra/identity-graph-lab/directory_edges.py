"""Runs on the laboratory's domain controller, as its local administrator: directory_edges.py BASE_DN

The stored members of every group under BASE_DN and the primary group of every account there, read from the database of
the server. A member can be anywhere in the domain.
"""
import sys

import ldb
from samba.auth import system_session
from samba.dcerpc import misc, security
from samba.ndr import ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = sys.argv[1]
KINDS = (("computer", "ad.computer"), ("group", "ad.group"), ("foreignSecurityPrincipal", "ad.foreign-security-principal"),
         ("user", "ad.user"), ("contact", "ad.contact"))


def name(entry):
    classes = {str(c) for c in entry["objectClass"]}
    return next(kind for c, kind in KINDS if c in classes), str(ndr_unpack(misc.GUID, entry["objectGUID"][0]))


def one(dn):
    return name(db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["objectClass", "objectGUID"])[0])


domain = str(ndr_unpack(security.dom_sid, db.search(base=db.domain_dn(), scope=ldb.SCOPE_BASE, attrs=["objectSid"])[0]["objectSid"][0]))
for e in db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(|(objectClass=user)(objectClass=group))",
                   attrs=["objectClass", "objectGUID", "member", "primaryGroupID"]):
    me = name(e)
    if me[0] == "ad.group":
        for m in e.get("member", []):
            print(*one(str(m)), "ad.member-of", *me, sep="\t")
    else:
        print(*me, "ad.primary-group", *one(f"<SID={domain}-{e['primaryGroupID']}>"), sep="\t")
