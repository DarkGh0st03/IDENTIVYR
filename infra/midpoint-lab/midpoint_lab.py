#!/usr/bin/env python3
"""The midPoint that the connector is tried against (ADR-063): that of the study E-08, on the lab's Samba. Lab only.

  midpoint_lab.py up            Samba, midPoint and its database; people from a file of HR data, by a rule, given by somebody,
                                through a role inside another and copied from the directory; the reader; connector.properties
  midpoint_lab.py step NAME...  one change, by midPoint's administrator or, for the directory, by somebody who is not midPoint
  midpoint_lab.py settle        waits until midPoint has changed nobody and no role for as long as rule G09 wants
  midpoint_lab.py dump          what midPoint's database holds, as the connector should have published it
  midpoint_lab.py directory     what the directory holds
  midpoint_lab.py fingerprint   every table of midPoint's database, but for the reader's own sign-in
  midpoint_lab.py signed-in     when the reader last signed in, as midPoint noted it
  midpoint_lab.py answers       everything that midPoint sends to the reader who asks for everything
  midpoint_lab.py secrets       what must be found nowhere else, one a line: every password, in clear and as midPoint keeps it, and
                                the surname, the address and the description of one person
  midpoint_lab.py replace       another midPoint with the same name, and a reader with the same password
  midpoint_lab.py password FILE give the reader the password in this file (midpoint-lab.sh rotate)
  midpoint_lab.py accepts FILE  what midPoint answers to the reader with the password in this file
  midpoint_lab.py rights        the rights of the reader, one name a line, for 'step without NAME'
  midpoint_lab.py down          also 'teardown', as the other labs call it

What is compared with the connector is read from PostgreSQL and from Samba's database, never through midPoint's API. The
passwords are random and stay in .lab-data (mode 600) until 'down'.
"""
import datetime
import hashlib
import json
import os
import sys
import time
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY / "infra/experiments/e08-midpoint"))
os.environ.setdefault("IDV_LAB_PROJECT", "identivyr-admin")
os.environ.setdefault("IDV_LAB_MIDPOINT_PORT", "18090")  # 18080 is the core's
import e08  # noqa: E402

READER, READER_ROLE = "identivyr", "e0800000-0000-0000-0003-0000000000aa"
BUSINESS, NOTHING = "e0800000-0000-0000-0001-0000000000b0", "e0800000-0000-0000-0001-0000000000b1"
FOUNDING_ROLE = "00000000-0000-0000-0000-000000000004"
MARGIN = 5 * 60  # EntrustedGroups.MARGIN
SECRET_NAME = "Idvlastname"  # a surname that must be found nowhere

# The rights that the guide gives the reader: name, actions, type of object, whether the reader's own role only, fields.
RIGHTS = [
    ("rest", ("rest-3#getSelf", "rest-3#searchObjects"), None, False, ()),
    ("people", ("model-3#read",), "UserType", False, (
        "employeeNumber", "activation/administrativeStatus", "activation/effectiveStatus", "assignment/targetRef",
        "assignment/activation/effectiveStatus", "assignment/@metadata/provenance", "assignment/@metadata/storage/createTimestamp",
        "roleMembershipRef", "linkRef", "@metadata/storage/createTimestamp", "@metadata/storage/modifyTimestamp")),
    ("roles", ("model-3#read",), "RoleType", False, (
        "name", "activation/effectiveStatus", "linkRef", "@metadata/storage/createTimestamp", "@metadata/storage/modifyTimestamp")),
    ("own-role", ("model-3#read",), "RoleType", True, ("authorization", "inducement", "assignment")),
    ("accounts", ("model-3#read",), "ShadowType", False, (
        "resourceRef", "kind", "intent", "primaryIdentifierValue", "exists", "dead", "activation/administrativeStatus"))]


def write(rights: list, more: str = "") -> None:
    """Gives the reader's role these rights and nothing else, and ``more`` as it is."""
    import study

    def xml(name, actions, kind, own, items) -> str:
        chosen = f"<filter><q:inOid><q:value>{READER_ROLE}</q:value></q:inOid></filter>" if own else ""
        what = f"<object><type>{kind}</type>{chosen}</object>" if kind else ""
        return study.authorization("identivyr-" + name, ["http://midpoint.evolveum.com/xml/ns/public/security/authorization-" + a for a in actions],
                                   what + "".join(f"<item>{i}</item>" for i in items))

    study.rest.put("authorizations", oid=READER_ROLE, name="IDENTIVYR reader", authorizations="".join(xml(*r) for r in rights) + more)


def without(name: str) -> list:
    """The rights but one: a whole one ('people'), an action or a field ('people:linkRef')."""
    right, _, part = name.partition(":")
    out = []
    for r in RIGHTS:
        if r[0] != right:
            out.append(r)
        elif part:
            actions, items = tuple(a for a in r[1] if a != part), tuple(i for i in r[4] if i != part)
            if (actions, items) == (r[1], r[4]):
                raise SystemExit(f"no such right: {name}")
            out.append((r[0], actions, r[2], r[3], items))
    if len(out) == len(RIGHTS) and not part:
        raise SystemExit(f"no such right: {name}")
    return out


def names() -> list[str]:
    return [r[0] for r in RIGHTS] + [f"{r[0]}:{p}" for r in RIGHTS for p in (r[1] if r[0] == "rest" else r[4])]


# --- the lab ---------------------------------------------------------------------------------------------------------

def up() -> None:
    e08.up()
    import study
    study.prepare()
    if study.joiner()["task"] != "success":  # ada, bruno, carla and dario: a rule gives them E08-Sales
        raise SystemExit("the people of the HR data did not arrive")
    # Somebody gives gina E08-Finance, and ivo a role that holds it. midPoint sends a name with translations as an object.
    study.add_user("gina", "Account", "E08-Finance", password=e08.secret("person"))
    study.rest.ask("PUT", f"roles/{BUSINESS}?options=overwrite", {"role": {
        "oid": BUSINESS, "name": {"orig": "Controller", "lang": {"it": "Controllore"}}, "inducement": [{"targetRef": {"oid": study.ROLES["E08-Finance"], "type": "RoleType"}}]}})
    study.add_user("ivo", BUSINESS, password=e08.secret("person"))
    # hugo was put in the group by somebody else, while midPoint had the rule that copies memberships into assignments.
    study.configure(inbound=True)
    study.add_user("hugo", "Account", password=e08.secret("person"))
    e08.directory("member", account="hugo", group="E08-Finance", add=True)
    study.task()
    study.configure()
    if "E08-Finance" not in study.assignments("hugo"):
        raise SystemExit("midPoint did not copy the membership")
    # What the connector must never collect, on a person whom it reads.
    study.rest.modify("users", study.user("gina")["oid"], ("replace", "familyName", SECRET_NAME),
                      ("replace", "emailAddress", "idvmail@example.test"), ("replace", "description", "idvdescription"))
    write(RIGHTS)
    study.rest.ask("PUT", f"roles/{NOTHING}?options=overwrite", {"role": {"oid": NOTHING, "name": "Nothing"}})
    study.add_user(READER, READER_ROLE, password=e08.secret("reader"))
    (e08.WORK / "connector.properties").write_text("\n".join([
        f"network={e08.NETWORK}", f"server=https://{e08.MIDPOINT}:8443", f"user={READER}", f"directory-resource={study.DIRECTORY}",
        f"ca-file={e08.WORK / 'tls/ca.pem'}", f"password-file={e08.WORK / 'secrets/reader'}", f"instance-identity={identity()}",
        "directory-base=ou=e08-people,dc=lab,dc=identivyr,dc=test;ou=e08-groups,dc=lab,dc=identivyr,dc=test"]) + "\n")


def step(name: str, *arguments: str) -> None:
    import study
    by_others = {  # in the directory, behind midPoint's back
        "join": lambda who, group: e08.directory("member", account=who, group=group, add=True),
        "leave": lambda who, group: e08.directory("member", account=who, group=group, add=False),
        "create": lambda who: e08.directory("account", name=who, what="create", password=e08.secret("person")),
        "enable": lambda who: e08.directory("account", name=who, what="enable"),
        "disable": lambda who: e08.directory("account", name=who, what="disable"),
        "delete": lambda who: e08.directory("account", name=who, what="delete")}
    by_midpoint = {
        "without": lambda right: write(without(right)),
        "rights": lambda: write(RIGHTS),
        "write": lambda: write(RIGHTS, study.authorization("more", [study.MODEL + "modify"], "<object><type>UserType</type></object>")),
        "deny": lambda: write(RIGHTS, "<authorization><decision>deny</decision><action>" + study.MODEL + "read</action><object><type>UserType"
                                      "</type></object><item>employeeNumber</item></authorization>"),
        # A role inside the reader's own works at once, and midPoint doesn't show it among the reader's roles.
        "inside": lambda role: study.rest.modify("roles", READER_ROLE, ("add", "inducement", {"targetRef": {
            "oid": study.ROLES.get(role, FOUNDING_ROLE), "type": "RoleType"}})),
        "second-role": lambda: study.rest.modify("users", study.user(READER)["oid"], ("add", "assignment", {"targetRef": {
            "oid": NOTHING, "type": "RoleType"}})),
        "one-role": lambda: study.rest.modify("users", study.user(READER)["oid"], ("delete", "assignment", {"targetRef": {
            "oid": NOTHING, "type": "RoleType"}})),
        "left": left,
        "take": lambda who, group: study.rest.modify("users", study.user(who)["oid"], ("delete", "assignment", study.assignment(group))),
        "reconcile": lambda: study.task(),
        "stop": lambda: e08.docker("stop", "-t", "0", e08.MIDPOINT),
        "start": start}
    {**by_others, **by_midpoint}[name](*arguments)


def left(*gone: str) -> None:
    """These people are no longer active in the HR data."""
    import study
    study.people_file({p: (d, "left" if p in gone else "active") for p, d in study.PEOPLE.items()})
    if study.task(resource=study.HR)["outcome"] != "success":
        raise SystemExit("the HR data were not read")


def start() -> None:
    e08.docker("start", e08.MIDPOINT)
    e08.wait(lambda: e08.Rest().get("users/00000000-0000-0000-0000-000000000002") is not None, 400)


# --- midPoint's own database -----------------------------------------------------------------------------------------

def sql(query: str) -> list[str]:
    return e08.docker("exec", "-i", e08.DATABASE, "psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "midpoint", "midpoint", given=query).splitlines()


def rows(query: str) -> list[dict]:
    return [json.loads(line) for line in sql(f"select row_to_json(x) from ({query}) x")]


def moment(text: str | None) -> float | None:
    return round(datetime.datetime.fromisoformat(text).timestamp(), 3) if text else None


def listed(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def identity() -> str:
    made = rows(f"select createtimestamp at time zone 'UTC' t from m_role where oid = '{FOUNDING_ROLE}'")[0]["t"]
    # As java.time.Instant writes it: no trailing zeros but in groups of three.
    whole, _, fraction = made.partition(".")
    return hashlib.sha256(f"{FOUNDING_ROLE}|{whole}{'.' + fraction.ljust(3, '0') if fraction else ''}Z".encode()).hexdigest()


def origin(assignment: dict, directory: str) -> str:
    """Where midPoint's own record of an assignment says that it comes from."""
    found = set()
    for metadata in listed(assignment.get("@metadata")):
        for p in listed(metadata.get("provenance")):
            for a in listed(p.get("acquisition")):
                channel = a.get("channel", "").rpartition("#")[2]
                found.add("given" if "actorRef" in a and channel in ("rest", "user") else
                          "initial" if "actorRef" not in a and channel == "init" else "unknown")
            for m in listed(p.get("mappingSpecification")):
                ref = m.get("definitionObjectRef", {})
                kind = ref.get("type", "").rpartition(":")[2]
                found.add("by-rule" if kind == "ObjectTemplateType" or kind == "ResourceType" and ref["oid"] != directory else
                          "from-directory" if kind == "ResourceType" else "unknown")
    return found.pop() if len(found) == 1 else "unknown"


def dump() -> dict:
    import study
    objects, links = [], []
    where = f"resourcereftargetoid = '{study.DIRECTORY}' and (kind, intent) in (('ACCOUNT', 'default'), ('ENTITLEMENT', 'group'))"
    shadows = {}
    for s in rows(f"""select oid, kind, primaryidentifiervalue g, exist, dead,
            convert_from(fullobject, 'UTF8')::jsonb #>> '{{shadow,activation,administrativeStatus}}' status from m_shadow where {where}"""):
        kind = "account" if s["kind"] == "ACCOUNT" else "directory-group"
        shadows[s["oid"]] = kind
        objects.append([kind, s["oid"], {"directory_object_guid": s["g"].lower() if s["g"] else None, "administrative_status": s["status"],
                                        "exists": str(s["exist"] is not False).lower(), "dead": str(s["dead"]).lower() if s["dead"] else None}])
    projections = {}
    for p in rows("select owneroid o, targetoid t from m_ref_projection"):
        projections.setdefault(p["o"], []).append(p["t"])
    times = "createtimestamp c, modifytimestamp m"
    for u in rows(f"select oid, employeenumber n, administrativestatus a, effectivestatus e, {times} from m_user"):
        mine = projections.get(u["oid"], [])
        elsewhere = sum(shadows.get(t) != "account" for t in mine)
        objects.append(["person", u["oid"], {
            "employee_number": u["n"], "administrative_status": (u["a"] or "").lower() or None, "effective_status": (u["e"] or "").lower() or None,
            "other_accounts": str(elsewhere) if elsewhere else None, "created_at": moment(u["c"]), "modified_at": moment(u["m"])}])
        links += [["has-account", u["oid"], t] for t in mine if shadows.get(t) == "account"]
    for r in rows(f"select oid, nameorig n, effectivestatus e, {times} from m_role"):
        objects.append(["role", r["oid"], {"name": r["n"], "effective_status": (r["e"] or "").lower() or None, "created_at": moment(r["c"]),
                                           "modified_at": moment(r["m"])}])
        links += [["projects-to", r["oid"], t] for t in projections.get(r["oid"], []) if shadows.get(t) == "directory-group"]
    for a in rows("""select owneroid o, cid, targetreftargettype t, effectivestatus e, relationid is null or uri like '%#default' d,
            convert_from(fullobject, 'UTF8') f from (select a.*, a.targetrefrelationid relationid, u.uri from m_assignment a
            left join m_uri u on u.id = a.targetrefrelationid where ownertype = 'USER' and containertype = 'ASSIGNMENT') a"""):
        name = f"{a['o']}/{a['cid']}"
        kept = json.loads(a["f"])["assignment"]
        made = [m["storage"]["createTimestamp"] for m in listed(kept.get("@metadata")) if "createTimestamp" in m.get("storage", {})]
        objects.append(["assignment", name, {
            "origin": origin(kept, study.DIRECTORY), "effective_status": (a["e"] or "").lower() or None,
            "to_role": str(a["t"] == "ROLE" and a["d"]).lower(), "created_at": moment(made[0]) if len(made) == 1 else None}])
        links.append(["has-assignment", a["o"], name])
    for m in rows("""select owneroid o, targetoid t, convert_from(fullobject, 'UTF8') f from m_ref_role_membership r join m_uri u on u.id = r.relationid
            where ownertype = 'USER' and targettype = 'ROLE' and uri like '%#default'"""):
        links.append(["has-role", m["o"], m["t"]])
        for metadata in listed(json.loads(m["f"])["roleMembershipRef"].get("@metadata")):
            for p in listed(metadata.get("provenance")):
                for path in listed(p.get("assignmentPath")):
                    first = [s["assignmentId"] for s in listed(path.get("segment")) if s["segmentOrder"] == 1]
                    links += [["gives", f"{m['o']}/{i}", m["t"]] for i in first if path["sourceRef"]["oid"] == m["o"]]
    return {"objects": [[k, i, {n: v for n, v in f.items() if v is not None}] for k, i, f in objects],
            "relationships": [list(x) for x in sorted({tuple(x) for x in links})]}


def fingerprint() -> list[str]:
    """One line for each table; the reader's row without what a sign-in changes. The tables of the scheduler and of the node's
    own sign of life change by themselves; the parents of m_user hold no row of their own."""
    tables = sql("""select tablename from pg_tables where schemaname not in ('pg_catalog', 'information_schema') and tablename not like 'qrtz%'
                    and tablename not in ('m_user', 'm_focus', 'm_projection_holder', 'm_assignment_holder', 'm_object', 'm_node') order by 1""")
    counted = "count(*) || ' ' || md5(coalesce(string_agg(x::text, chr(10) order by x::text), ''))"
    lines = sql(" union all ".join(f"select '{t} ' || {counted} from {t} x" for t in tables))
    lines += sql(f"select 'm_user ' || {counted} from (select * from m_user where nameorig <> '{READER}') x")
    # The first sign-in also notes that the account is not locked: said here for both, so that a lock would still show.
    lines += sql(f"""select 'reader ' || {counted} from (select
        '{{"lockoutstatus": "NORMAL"}}'::jsonb || jsonb_strip_nulls(to_jsonb(u) - 'version' - 'db_modified' - 'cidseq' - 'fullobject') a,
        jsonb_set(b, '{{user,activation}}', '{{"lockoutStatus": "normal"}}'::jsonb || (b #> '{{user,activation}}')) #- '{{user,behavior}}' #- '{{user,version}}' b
        from m_user u, lateral (select convert_from(u.fullobject, 'UTF8')::jsonb b) f where nameorig = '{READER}') x""")
    if len(lines) < 100:
        raise SystemExit("too few tables: the fingerprint would prove nothing")
    return sorted(lines)


def signed_in() -> str:
    return sql(f"""select convert_from(fullobject, 'UTF8')::jsonb #>> '{{user,behavior,authentication,lastSuccessfulLogin,timestamp}}'
                   from m_user where nameorig = '{READER}'""")[0]


def answers() -> list:
    """No field is chosen here, so this is more than the connector ever asks for."""
    me = e08.Rest(READER, e08.secret("reader"))
    out = [me.get("self")]
    for kind in ("users", "roles"):
        out.append(me.search(kind))
    import study
    for kind, intent in (("account", "default"), ("entitlement", "group")):
        out.append(me.search("shadows", f'resourceRef matches (oid = "{study.DIRECTORY}") and kind = "{kind}" and intent = "{intent}"', "?options=noFetch"))
    if not all(out):
        raise SystemExit("an answer is empty: the search would prove nothing")
    return out


def secrets() -> list[str]:
    kept = [r["v"] for r in rows("""select distinct jsonb_path_query(convert_from(fullobject, 'UTF8')::jsonb, 'strict $.**.cipherValue') #>> '{}' v
        from (select fullobject from m_user union all select fullobject from m_shadow union all select fullobject from m_resource) x""")]
    clear = [p.read_text().strip() for p in sorted((e08.WORK / "secrets").iterdir())]
    if len(kept) < 5 or len(clear) < 5:
        raise SystemExit("too few secrets: the search would prove nothing")
    return kept + clear + [SECRET_NAME, "idvmail@example.test", "idvdescription"]


def replace() -> None:
    password = e08.secret("reader")
    e08.down()
    e08.up()
    import study
    study.rest = e08.Rest()  # the administrator has another password
    (e08.WORK / "secrets/reader").write_text(password)
    study.configure()
    write(RIGHTS)
    study.add_user(READER, READER_ROLE, password=password)


def password(file: str) -> None:
    import study
    # Without the wrong passwords counted until now: after three, midPoint would refuse the new one too.
    study.rest.modify("users", study.user(READER)["oid"], ("replace", "credentials/password/value", {"clearValue": Path(file).read_text().strip()}),
                      ("replace", "behavior/authentication", []))


def accepts(file: str) -> str:
    try:
        e08.Rest(READER, Path(file).read_text().strip()).get("self")
        return "accepted"
    except e08.Refused as e:
        return "refused" if e.status == 401 else str(e.status)


def settle() -> None:
    last = rows(f"""select extract(epoch from now() - max(coalesce(modifytimestamp, createtimestamp))) s from (
        select modifytimestamp, createtimestamp from m_user where nameorig <> '{READER}' union all
        select modifytimestamp, createtimestamp from m_role where oid <> '{READER_ROLE}') x""")[0]["s"]
    time.sleep(max(0, MARGIN + 20 - last))


if __name__ == "__main__":
    os.umask(0o077)
    command, *rest = sys.argv[1:] or [""]
    if command == "up":
        up()
    elif command in ("down", "teardown"):
        e08.down()
    elif command == "step":
        step(*rest)
    elif command == "settle":
        settle()
    elif command == "dump":
        print(json.dumps(dump()))
    elif command == "directory":
        print(json.dumps(e08.directory("dump")))
    elif command == "fingerprint":
        print("\n".join(fingerprint()))
    elif command == "signed-in":
        print(signed_in())
    elif command == "answers":
        print(json.dumps(answers()))
    elif command == "secrets":
        print("\n".join(secrets()))
    elif command == "replace":
        replace()
    elif command == "password":
        password(*rest)
    elif command == "accepts":
        print(accepts(*rest))
    elif command == "rights":
        print("\n".join(names()))
    else:
        raise SystemExit(__doc__)
