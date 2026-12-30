"""Runs in the domain controller's container as local root: prepares the directory of E-08, changes it as "somebody else"
and reads what it really holds. It takes one JSON request on standard input and answers JSON. midPoint never uses it."""
import json
import subprocess
import sys

import ldb
from samba.auth import system_session
from samba.credentials import Credentials
from samba.ndr import ndr_unpack
from samba.dcerpc import misc, security
from samba.param import LoadParm
from samba.samdb import SamDB

SAM = "/var/lib/samba/private/sam.ldb"
BASE = "DC=lab,DC=identivyr,DC=test"
PEOPLE, GROUPS = "OU=E08-People," + BASE, "OU=E08-Groups," + BASE
SERVICE = "svc-midpoint"
USER, GROUP = "bf967aba-0de6-11d0-a285-00aa003049e2", "bf967a9c-0de6-11d0-a285-00aa003049e2"
MEMBER, RESET = "bf9679c0-0de6-11d0-a285-00aa003049e2", "00299570-246d-11d0-a768-00aa006e0529"


def parameters() -> LoadParm:
    lp = LoadParm()
    lp.load_default()
    return lp


def database() -> SamDB:
    return SamDB(url=SAM, session_info=system_session(), lp=parameters())


def setup(request: dict) -> dict:
    db = database()
    for dn in ("OU=Platform," + BASE, PEOPLE, GROUPS):
        try:
            db.add({"dn": dn, "objectClass": "organizationalUnit"})
        except ldb.LdbError as e:
            if e.args[0] != ldb.ERR_ENTRY_ALREADY_EXISTS:
                raise
    for name in request["groups"]:
        db.add({"dn": f"CN={name},{GROUPS}", "objectClass": "group", "sAMAccountName": name})
    db.newuser(SERVICE, request["password"], userou="OU=Platform")
    db.setexpiry(f"(sAMAccountName={SERVICE})", 0, no_expiry_req=True)
    sid = ndr_unpack(security.dom_sid, db.search(BASE, expression=f"(sAMAccountName={SERVICE})", attrs=["objectSid"])[0]["objectSid"][0])
    # Two subtrees only. On people: create, delete, write, reset the password. On groups: the member list, nothing else.
    rights = {PEOPLE: f"(OA;CI;CCDC;{USER};;{sid})(OA;CIIO;RPWP;;{USER};{sid})(OA;CIIO;CR;{RESET};{USER};{sid})",
              GROUPS: f"(OA;CIIO;WP;{MEMBER};{GROUP};{sid})"}
    for dn, sddl in rights.items():
        subprocess.run(["samba-tool", "dsacl", "set", "-H", SAM, "--action=allow", "--objectdn", dn, "--sddl", sddl],
                       check=True, stdout=subprocess.DEVNULL)
    return {}


def state(_: dict) -> dict:
    """Every account and group of the two subtrees. An account is enabled if ACCOUNTDISABLE (2) is not set."""
    db = database()
    people = {str(m["sAMAccountName"]): {"dn": str(m.dn), "enabled": not int(str(m["userAccountControl"])) & 2, "groups": sorted(
        str(ldb.Dn(db, str(g)).get_rdn_value()) for g in m.get("memberOf", []))}
        for m in db.search(PEOPLE, expression="(objectClass=user)", attrs=["sAMAccountName", "userAccountControl", "memberOf"])}
    return {"people": people, "usn": int(str(db.search("", scope=ldb.SCOPE_BASE, attrs=["highestCommittedUSN"])[0]["highestCommittedUSN"]))}


def member(request: dict) -> dict:
    database().add_remove_group_members(request["group"], [request["account"]], add_members_operation=request["add"])
    return {}


def account(request: dict) -> dict:
    """An account made, enabled, disabled or deleted by somebody who is not midPoint."""
    db, name, what = database(), request["name"], request["what"]
    if what == "create":
        db.newuser(name, request["password"], userou="OU=E08-People")
    elif what == "delete":
        db.deleteuser(name)
    elif what in ("enable", "disable"):
        (db.enable_account if what == "enable" else db.disable_account)(f"(sAMAccountName={name})")
    else:
        raise ValueError(what)
    return {}


def dump(_: dict) -> dict:
    """The accounts and the groups of the two subtrees by objectGUID, each group with its direct members of those subtrees."""
    db = database()

    def guid(m) -> str:
        return str(ndr_unpack(misc.GUID, m["objectGUID"][0]))

    users = db.search(PEOPLE, expression="(objectClass=user)", attrs=["sAMAccountName", "userAccountControl", "objectGUID"])
    by_dn = {str(m.dn).lower(): guid(m) for m in users}
    groups = db.search(GROUPS, expression="(objectClass=group)", attrs=["sAMAccountName", "objectGUID", "member"])
    return {"users": [[guid(m), str(m["sAMAccountName"]), not int(str(m["userAccountControl"])) & 2] for m in users],
            "groups": [[guid(m), str(m["sAMAccountName"])] for m in groups],
            "members": [[by_dn[str(d).lower()], guid(m)] for m in groups for d in m.get("member", []) if str(d).lower() in by_dn]}


def connect(name: str, password: str) -> SamDB:
    lp = parameters()
    lp.set("tls verify peer", "ca_and_name")
    lp.set("tls cafile", "/run/idv/ca.pem")
    credentials = Credentials()
    credentials.guess(lp)
    credentials.set_bind_dn(name)
    credentials.set_password(password)
    return SamDB(url="ldaps://dc1.lab.identivyr.test", credentials=credentials, lp=lp)


def bind(request: dict) -> dict:
    """Whether an account can sign in, through verified LDAPS as any client would."""
    try:
        connect(request["name"], request["password"]).search(BASE, scope=ldb.SCOPE_BASE, attrs=["dn"])
        return {"accepted": True}
    except ldb.LdbError as e:
        # 49, or its subcode for a disabled account (data 533). Anything else is not an answer about the account.
        text = str(e.args[1])
        if e.args[0] != ldb.ERR_INVALID_CREDENTIALS and "LOGON_FAILURE" not in text and "ACCOUNT_DISABLED" not in text \
                and "data 5" not in text:
            raise
        return {"accepted": False, "disabled": "533" in text or "ACCOUNT_DISABLED" in text}


def denied(request: dict) -> dict:
    """What midPoint's own account must not be able to do: each attempt by the domain controller's answer."""
    db = connect(f"CN={SERVICE},OU=Platform,{BASE}", request["password"])
    result = {}

    def attempt(name, action):
        try:
            action()
            result[name] = "ALLOWED"
        except ldb.LdbError as e:
            result[name] = {50: "insufficient-access"}.get(e.args[0], f"ldap-{e.args[0]}")

    def change(dn, attribute, value, flag=ldb.FLAG_MOD_REPLACE):
        m = ldb.Message(ldb.Dn(db, dn))
        m["x"] = ldb.MessageElement(value, flag, attribute)
        db.modify(m)

    attempt("create-user-elsewhere", lambda: db.add({"dn": "CN=x,CN=Users," + BASE, "objectClass": "user", "sAMAccountName": "x"}))
    attempt("add-to-domain-admins", lambda: change("CN=Domain Admins,CN=Users," + BASE, "member",
                                                   f"CN={SERVICE},OU=Platform,{BASE}", ldb.FLAG_MOD_ADD))
    attempt("change-administrator", lambda: change("CN=Administrator,CN=Users," + BASE, "description", "x"))
    attempt("create-group", lambda: db.add({"dn": "CN=x," + GROUPS, "objectClass": "group", "sAMAccountName": "x"}))
    attempt("rename-group", lambda: change(f"CN={request['group']},{GROUPS}", "description", "x"))
    return result


if __name__ == "__main__":
    asked = json.load(sys.stdin)
    print(json.dumps({f.__name__: f for f in (setup, state, member, account, dump, bind, denied)}[asked.pop("do")](asked)))
