"""The questions of E-08, one function each. Every function returns what was observed; ``verdict`` compares it with the
criteria written before the first run. What the directory holds is asked of the directory, not of midPoint."""
import base64
import hashlib
import http.client
import json
import subprocess
import time
import urllib.request

from e08 import (DATABASE, HERE, IMAGE, MIDPOINT, PORT, WORK, Refused, Rest, directory, docker, secret, wait)

DIRECTORY, HR = "e0800000-0000-0000-0000-000000000001", "e0800000-0000-0000-0000-000000000002"
TEMPLATE, SYSTEM = "e0800000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000001"
CAMPAIGN, REVIEWER = "e0800000-0000-0000-0000-000000000004", "00000000-0000-0000-0000-00000000000b"  # the second is midPoint's
DO_NOT_TOUCH = "00000000-0000-0000-0000-000000000803"
MODEL, REST = ("http://midpoint.evolveum.com/xml/ns/public/security/authorization-" + n for n in ("model-3#", "rest-3#"))
APPROVE, REJECT = ("http://midpoint.evolveum.com/xml/ns/public/model/approval/outcome#" + n for n in ("approve", "reject"))
ROLES = {name: f"e0800000-0000-0000-0001-{i:012d}" for i, name in enumerate(
    ["Account", "E08-Sales", "E08-Finance", "E08-Review", "E08-Request"] + [f"E08-{c}" for c in "ABCDEFGHI"])}
PEOPLE = {"ada": "sales", "bruno": "sales", "carla": "sales", "dario": "sales", "elena": ""}
rest = Rest()
tasks = iter(range(1, 10_000))


# --- helpers ---------------------------------------------------------------------------------------------------------

def association(strength: str = "strong", tolerant: bool = True, outbound: bool = True, inbound: bool = False) -> str:
    """How memberships are treated: ``strength`` of what roles give, what to do with the others, and whether a membership
    found in the directory becomes an assignment in midPoint (inbound)."""
    out = f"""<outbound><name>from-role</name><strength>{strength}</strength><expression><associationConstruction><objectRef>
        <ref>ri:group</ref><mapping><strength>{strength}</strength><expression><associationFromLink/></expression></mapping>
        </objectRef></associationConstruction></expression></outbound>"""
    into = """<inbound><name>to-assignment</name><expression><associationSynchronization><objectRef><ref>ri:group</ref>
        <correlator/><mapping><expression><shadowOwnerReferenceSearch/></expression><target><path>targetRef</path></target>
        </mapping></objectRef><synchronization>
        <reaction><situation>unmatched</situation><actions><addFocusValue/></actions></reaction>
        <reaction><situation>matched</situation><actions><synchronize/></actions></reaction>
        <reaction><situation>matchedIndirectly</situation></reaction></synchronization>
        </associationSynchronization></expression></inbound>"""
    return (out if outbound else "") + (into if inbound else "") + f"<tolerant>{str(tolerant).lower()}</tolerant>"


def configure(host: str = "dc1.lab.identivyr.test", **how) -> None:
    rest.put("directory", host=host, password=secret("directory"), association=association(**how))


def task(*, resource: str = DIRECTORY, kind: str = "account", intent: str = "default",
         execution: str = "", schedule: str = "") -> dict:
    """Runs a reconciliation to its end; with a ``schedule`` it is left running."""
    oid = f"e0800000-0000-0000-0002-{next(tasks):012d}"
    rest.put("reconciliation", oid=oid, name=f"task {oid[-4:]}", resource=resource, kind=kind, intent=intent,
             execution=execution, schedule=schedule)

    return {"oid": oid} if schedule else {"oid": oid, "outcome": ended(oid).get("resultStatus")}


def ended(oid: str) -> dict:
    """The task, once it has ended."""
    def found():
        it = rest.get(f"tasks/{oid}")["task"]
        return it if it["executionState"] in ("closed", "suspended") else None

    return wait(found, 180, 0.5)


def people_file(rows: dict) -> None:
    """rows: login to (department, status)."""
    lines = ["number,login,first,last,department,status"] + [
        f"{1001 + list(PEOPLE).index(p)},{p},{p.title()},Study,{d},{s}" for p, (d, s) in rows.items()]
    docker("exec", "-i", MIDPOINT, "sh", "-c", "umask 077; cd /opt/midpoint/var/hr; cat > next && mv next people.csv",
           given="\n".join(lines) + "\n")


def state(name: str) -> dict | None:
    return directory("state")["people"].get(name)


def groups(name: str) -> list[str]:
    found = state(name)
    return found["groups"] if found else []


def user(name: str) -> dict:
    return rest.search("users", f'name = "{name}"')[0]


def assignments(name: str) -> list[str]:
    found = user(name).get("assignment", [])
    oids = [a["targetRef"]["oid"] for a in (found if isinstance(found, list) else [found]) if "targetRef" in a]
    return sorted(n for n, o in ROLES.items() if o in oids)


def add_user(name: str, *roles: str, password: str | None = None) -> str:
    body = {"user": {"name": name, "givenName": name.title(), "familyName": "Study",
                     "assignment": [{"targetRef": {"oid": ROLES.get(r, r), "type": "RoleType"}} for r in roles]}}
    if password:
        body["user"]["credentials"] = {"password": {"value": {"clearValue": password}}}
    rest.ask("POST", "users", body)
    return user(name)["oid"]


def assignment(role: str) -> dict:
    return {"targetRef": {"oid": ROLES[role], "type": "RoleType"}}


def shadow(name: str) -> str:
    """The oid of a user's account as midPoint keeps it."""
    links = user(name)["linkRef"]
    for link in links if isinstance(links, list) else [links]:
        if rest.get(f"shadows/{link['oid']}?options=raw")["shadow"]["resourceRef"]["oid"] == DIRECTORY:
            return link["oid"]
    raise LookupError(name)


def sql(query: str) -> list[str]:
    return docker("exec", "-i", DATABASE, "psql", "-qAt", "-U", "midpoint", "midpoint", given=query).splitlines()


def memberships(value) -> list[str]:
    """The changes of membership in a delta of midPoint, as "add CN=..."."""
    if isinstance(value, list):
        return [m for v in value for m in memberships(v)]
    if not isinstance(value, dict):
        return []
    if str(value.get("path", "")).endswith("associations/ri:group"):
        found = [v["objects"]["group"] for v in value.get("value", [])]
        return [f"{value['modificationType']} {(g.get('ri:targetName') or g['targetName']).split(',')[0]}" for g in found]
    return [m for v in value.values() for m in memberships(v)]


def trace(name: str, since: float) -> list[str]:
    """What the audit trail says was done to a user and its account since a time, and by which channel. There is no REST
    call for the audit trail, so it is read from the database."""
    lines = sql(f"""select e.eventType || ' ' || e.outcome || ' ' || coalesce(regexp_replace(e.channel, '.*#', ''), '-') || '|' ||
            coalesce(json_agg(convert_from(d.delta, 'UTF8')::json)::text, '[]')
        from ma_audit_event e left join ma_audit_delta d on d.recordId = e.id where e.eventStage = 'EXECUTION'
             and (e.targetName = '{name}' or e.targetName ilike 'CN={name},%') and e.timestamp > to_timestamp({since}) group by e.id, e.timestamp order by e.timestamp""")
    return [" ".join([head, *memberships(json.loads(deltas))]) for head, deltas in (line.split("|", 1) for line in lines)]


def refused(action) -> int:
    """The HTTP status that refused an action, 0 if it was accepted."""
    try:
        action()
        return 0
    except Refused as e:
        return e.status


# --- the questions ---------------------------------------------------------------------------------------------------

def prepare() -> None:
    people_file({p: (d, "active") for p, d in PEOPLE.items()})
    configure()
    rest.put("hr")
    for name, oid in ROLES.items():
        rest.put("role", oid=oid, name=name, more="")
    rest.put("template")
    # Added to those that are there: they say which expressions each kind of object may use, and without them none may.
    rest.modify("systemConfigurations", SYSTEM, ("add", "defaultObjectPolicyConfiguration", {
        "type": "UserType", "objectTemplateRef": {"oid": TEMPLATE, "type": "ObjectTemplateType"}}))
    assert task(kind="entitlement", intent="group")["outcome"] == "success"
    linked = [r["name"] for r in rest.search("roles", 'name startsWith "E08-"') if "linkRef" in r]
    assert len(linked) == len(ROLES) - 1, linked


def public_key() -> str:
    """The digest of the public key in midPoint's certificate, as Chromium takes it: the browser trusts this key only."""
    key = subprocess.run(["openssl", "x509", "-in", WORK / f"tls/{MIDPOINT}.pem", "-noout", "-pubkey"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key, capture_output=True, check=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def transport() -> dict:
    """The versions that run, and whether anything can be asked without TLS or without verifying who answers."""
    def psql(mode: str) -> str:
        done = subprocess.run(["docker", "exec", "-e", f"PGPASSWORD={secret('database')}", DATABASE, "psql", "-qAt", "-c", "select 1",
                               f"host={DATABASE} user=midpoint dbname=midpoint sslmode={mode}"], capture_output=True, text=True, timeout=60)
        return done.stdout.strip() or ("refused: no encryption" if "no encryption" in done.stderr else done.stderr[-200:])

    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"https://127.0.0.1:{PORT}/midpoint/", timeout=30):
            stranger = "accepted"
    except OSError as e:
        stranger = "refused: " + ("unknown authority" if "CERTIFICATE_VERIFY_FAILED" in str(e) else str(e))
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{PORT}/midpoint/", timeout=30):
            plain = "accepted"
    except (OSError, http.client.HTTPException) as e:
        plain = f"refused: {getattr(e, 'code', type(e).__name__)}"
    return {"postgresql": sql("show server_version")[0], "image": IMAGE,
            "midpoint_connections": sql("select count(*) || ' ' || bool_and(s.ssl) || ' ' || min(s.version) from pg_stat_activity a "
                                        "join pg_stat_ssl s using (pid) where a.client_addr is not null")[0],
            "database_with_tls": psql("require"), "database_without_tls": psql("disable"),
            "api_to_who_does_not_know_the_authority": stranger, "api_without_tls": plain}


def connection() -> dict:
    def test() -> str:
        return rest.ask("POST", f"resources/{DIRECTORY}/test")["object"]["status"]

    # The same server under a name that its certificate does not have: a client that verifies must refuse.
    try:
        configure("idv-ad-wrongname")
        wrong = test()
    except Refused as e:
        wrong = f"refused {e.status}"
    configure()
    return {"test": test(), "wrong_name": wrong,
            "service_account": directory("denied", password=secret("directory"), group="E08-Outside")}


def joiner() -> dict:
    outcome = task(resource=HR)["outcome"]
    found = {p: state(p) for p in PEOPLE}
    password = secret("person")
    for p in PEOPLE:
        rest.modify("users", user(p)["oid"], ("replace", "credentials/password/value", {"clearValue": password}))
    return {"task": outcome, "users": sorted(u["name"] for u in rest.search("users") if u["name"] in PEOPLE), "directory": found,
            "signs_in": {p: directory("bind", name=f"{p}@lab.identivyr.test", password=password)["accepted"]
                         for p in PEOPLE if found[p]}}


def leaver() -> dict:
    """bruno: marked as left. carla: her line is gone. The reading is repeated every 30 seconds, and we wait for it."""
    rows = {p: (d, "active") for p, d in PEOPLE.items()}
    schedule = "<schedule><interval>30</interval></schedule>".replace("<schedule>", "<schedule><recurrence>recurring</recurrence>")
    running = task(resource=HR, schedule=schedule)["oid"]
    result = {}
    for name in ("bruno", "carla"):
        time.sleep(3)
        if name == "bruno":
            rows[name] = ("sales", "left")
        else:
            del rows[name]
        people_file(rows)
        changed = time.monotonic()
        wait(lambda: not state(name)["enabled"], 120, 0.5)
        result[name] = {"disabled_after_seconds": round(time.monotonic() - changed, 1), **state(name),
                        "bind": directory("bind", name=f"{name}@lab.identivyr.test", password=secret("person")),
                        "assignments": assignments(name)}
    rest.ask("POST", f"tasks/{running}/suspend")
    return result


def mover() -> dict:
    people_file({"ada": ("sales", "active"), "bruno": ("sales", "left"), "dario": ("finance", "active"), "elena": ("", "active")})
    before = groups("dario")
    return {"task": task(resource=HR)["outcome"], "before": before, "after": groups("dario"), "assignments": assignments("dario")}


def empty_source() -> dict:
    """Not in the criteria: a file with a header and no line, as a failed export may leave it."""
    before = {n: p["enabled"] for n, p in directory("state")["people"].items() if n in ("ada", "dario")}
    people_file({})
    outcome = task(resource=HR)["outcome"]
    after = {n: p["enabled"] for n, p in directory("state")["people"].items() if n in before}
    people_file({"ada": ("sales", "active"), "bruno": ("sales", "left"), "dario": ("finance", "active"), "elena": ("", "active")})
    task(resource=HR)
    return {"task": outcome, "before": before, "after": after,
            "after_the_file_is_back": {n: p["enabled"] for n, p in directory("state")["people"].items() if n in before}}


def removed_by_others(letter: str, before=None, execution: str = "", person: str = "user", **how) -> dict:
    """A role gives a membership, somebody else removes it in the directory, midPoint reconciles. A second person has the
    same, and for them something unrelated changes in midPoint before any reconciliation."""
    name, other, group = f"{person}-{letter.lower()}", f"{person}-{letter.lower()}-changed", f"E08-{letter}"
    configure(**how)
    for one in (name, other):
        add_user(one, "Account", group)
        if before:
            before(one)
    result = {"given": group in groups(name) and group in groups(other)}
    since = time.time()
    for one in (name, other):
        directory("member", account=one, group=group, add=False)
    time.sleep(5)
    result["alone"] = group in groups(name)
    rest.modify("users", user(other)["oid"], ("replace", "description", "changed"))
    result.update(after_an_unrelated_change=group in groups(other), first_one_then=group in groups(name))
    done = task(execution=execution)
    result.update(task=done["outcome"], after_reconciliation=group in groups(name))
    if execution:
        result["simulated"] = simulated(done["oid"], name)
    task(execution=execution)
    result.update(after_a_second_one=group in groups(name), assigned=group in assignments(name), trace=trace(name, since))
    result["outcome"] = "restores" if result["after_reconciliation"] else "takes in" if not result["assigned"] else \
        "reports" if result.get("simulated") else "ignores"
    return result


def simulated(oid: str, name: str) -> list[str]:
    """What a simulated reconciliation says it would do to a person's account. It writes this just after its end."""
    lines = wait(lambda: sql(f"""select p.state || '|' || convert_from(p.fullObject, 'UTF8') from m_simulation_result_processed_object p
        join m_simulation_result r on r.oid = p.ownerOid where r.rootTaskRefTargetOid = '{oid}' and p.objectType = 'SHADOW'
             and p.nameOrig ilike '%{name}%' and p.state <> 'UNMODIFIED'"""), 30)
    return [" ".join([state_, *memberships(json.loads(full))]) for state_, full in (line.split("|", 1) for line in lines)]


def another_membership(name: str) -> None:
    """Somebody else puts the account in a group that midPoint gives to nobody here."""
    directory("member", account=name, group="E08-Outside", add=True)


def do_not_touch(name: str) -> None:
    rest.modify("shadows", shadow(name), ("add", "policyStatement", {
        "type": "apply", "markRef": {"oid": DO_NOT_TOUCH, "type": "MarkType"}}))


def added_by_others(letter: str, **how) -> dict:
    name, group = f"user-{letter.lower()}", f"E08-{letter}"
    configure(**how)
    add_user(name, "Account")
    since = time.time()
    directory("member", account=name, group=group, add=True)
    result = {"task": task()["outcome"], "after_reconciliation": group in groups(name), "assigned": group in assignments(name),
              "trace": trace(name, since)}
    result["outcome"] = "takes in" if result["assigned"] else "leaves" if result["after_reconciliation"] else "removes"
    return result


def removed_first_in_midpoint() -> dict:
    """F: the assignment goes first; then the membership is given again and goes first in the directory, as it would with
    an executor of our own, and the assignment after."""
    name, group = "user-f", "E08-F"
    configure()
    add_user(name, "Account", group)
    result = {"given": group in groups(name)}
    oid = user(name)["oid"]

    def unassign():
        rest.modify("users", oid, ("delete", "assignment", assignment(group)))

    unassign()
    result["right_after"] = group in groups(name)
    result.update(task=task()["outcome"], after_reconciliation=group in groups(name))
    rest.modify("users", oid, ("add", "assignment", assignment(group)))
    result["given_again"] = group in groups(name)
    directory("member", account=name, group=group, add=False)
    unassign()
    task()
    result["directory_first_then_midpoint"] = group in groups(name)
    result["outcome"] = "stays removed" if not result["after_reconciliation"] else "restores"
    return result


def inbound() -> dict:
    """E: a membership found in the directory becomes an assignment. Three cases: given by midPoint and removed by others,
    with and without the mapping outwards; added by others, then removed by others."""
    result = {"given_by_midpoint": removed_by_others("E", inbound=True)}
    configure(inbound=True)
    add_user("user-e2", "Account")
    directory("member", account="user-e2", group="E08-E", add=True)
    steps = {"task": task()["outcome"], "added_by_others_is_assigned": "E08-E" in assignments("user-e2")}
    directory("member", account="user-e2", group="E08-E", add=False)
    task()
    steps.update(removed_by_others_still_member="E08-E" in groups("user-e2"), still_assigned="E08-E" in assignments("user-e2"))
    result["added_by_others"] = steps
    configure(inbound=True, outbound=False)
    add_user("user-e3", "Account")
    directory("member", account="user-e3", group="E08-E", add=True)
    task()
    steps = {"added_by_others_is_assigned": "E08-E" in assignments("user-e3")}
    directory("member", account="user-e3", group="E08-E", add=False)
    task()
    steps.update(removed_by_others_still_member="E08-E" in groups("user-e3"), still_assigned="E08-E" in assignments("user-e3"))
    result["inbound_only"] = steps
    result["outcome"] = "restores" if steps["still_assigned"] else "takes in"
    return result


def conflict() -> dict:
    simulate = "<execution><mode>preview</mode></execution><reporting><simulationResult><enabled>true</enabled></simulationResult></reporting>"
    result = {"A strong": removed_by_others("A"), "B normal": removed_by_others("B", strength="normal"),
              "C weak": removed_by_others("C", strength="weak"), "D simulated": removed_by_others("D", execution=simulate),
              "B normal, in another group too": removed_by_others("B", before=another_membership, person="more", strength="normal"),
              "C weak, in another group too": removed_by_others("C", before=another_membership, person="more", strength="weak"),
              "F midPoint first": removed_first_in_midpoint(), "G do not touch": removed_by_others("G", before=do_not_touch),
              "H others, tolerant": added_by_others("H"), "I others, not tolerant": added_by_others("I", tolerant=False),
              "E inbound": inbound()}
    configure()
    return result


def authorization(name: str, actions: list[str], extra: str = "") -> str:
    return f"<authorization><name>{name}</name>" + "".join(f"<action>{a}</action>" for a in actions) + extra + "</authorization>"


def identity(name: str, *authorizations: str) -> Rest:
    """A user with a role of its own that holds only these authorizations."""
    oid = f"e0800000-0000-0000-0003-{sum(name.encode()):012d}"
    rest.put("authorizations", oid=oid, name=f"May {name}", authorizations="".join(authorizations))
    password = secret(name)
    add_user(name, oid, password=password)
    return Rest(name, password)


READ = authorization("read-by-rest", [REST + "getObject", REST + "searchObjects"]) + authorization(
    "read", [MODEL + "read"], "".join(f"<object><type>{t}</type></object>" for t in ("UserType", "RoleType", "ShadowType", "ResourceType")))


# An approved change is carried out in the name of who asked for it: without this it is approved and never done.
PROVISION = authorization("provision", [MODEL + a for a in ("add", "modify")], "<phase>execution</phase><object><type>ShadowType</type></object>")


def api() -> dict:
    """Reading, a reader that must not write, and an identity that may take away and not give."""
    configure()
    oid = add_user("user-api", "Account", "E08-Sales")
    group = "E08-Sales"
    reader = identity("reader", READ)
    seen = reader.get(f"users/{oid}")["user"]
    account = reader.get(f"shadows/{shadow('user-api')}")["shadow"]
    held = json.dumps(account)
    # user-api has no password of its own, so what a reader receives is looked at on a person who has one.
    own = json.dumps([reader.get(f"users/{user('ada')['oid']}"), reader.get(f"shadows/{shadow('ada')}")])
    result = {"reader": {"assignment": group in assignments("user-api") and ROLES[group] in json.dumps(seen["assignment"]),
                         "link": "linkRef" in seen, "account_in_directory": "CN=user-api,OU=E08-People" in held,
                         "membership_in_directory": group in held, "password_visible": "clearValue" in own, "encrypted_password_visible": "cipherValue" in own},
              "reader_writes": {
                  "modify": refused(lambda: reader.modify("users", oid, ("replace", "description", "x"))),
                  "unassign": refused(lambda: reader.modify("users", oid, ("delete", "assignment", assignment(group)))),
                  "add": refused(lambda: reader.ask("POST", "users", {"user": {"name": "user-x"}})),
                  "delete": refused(lambda: reader.ask("DELETE", f"users/{oid}"))}}
    remover = identity("remover", READ, authorization("modify-by-rest", [REST + "modifyObject"]), authorization("take-away", [MODEL + "unassign"],
                       "<object><type>UserType</type></object><target><type>RoleType</type></target>"),
                       authorization("carry-out", [MODEL + "modify"], "<phase>execution</phase><object><type>UserType</type></object><item>assignment</item>"),
                       PROVISION)
    result["remover"] = {
        "assign": refused(lambda: remover.modify("users", oid, ("add", "assignment", assignment("E08-Finance")))),
        "modify": refused(lambda: remover.modify("users", oid, ("replace", "description", "x")))}
    before = group in groups("user-api")
    began = time.monotonic()
    result["remover"]["unassign"] = refused(lambda: remover.modify("users", oid, ("delete", "assignment", assignment(group))))
    result["remover"].update(seconds=round(time.monotonic() - began, 2), member_before=before, member_after=group in groups("user-api"),
                             finance="E08-Finance" in groups("user-api"))
    return result


def work_item(role: str) -> tuple[str, int] | None:
    """The open request about a role."""
    for case in rest.search("cases", 'state = "open"'):
        items = case.get("workItem", [])
        for item in items if isinstance(items, list) else [items]:
            if case.get("targetRef", {}).get("oid") == ROLES[role] and "closeTimestamp" not in item:
                return case["oid"], item["@id"]
    return None


def request() -> dict:
    """Asks for a role that needs an approval: before it, refused, approved, and by the approver for themself."""
    role = "E08-Request"
    rest.put("role", oid=ROLES[role], name=role, more="<requestable>true</requestable>")
    task(kind="entitlement", intent="group")
    may_ask = [READ, authorization("ask", [MODEL + "assign"], "<phase>request</phase><object><special>self</special></object>"
                                   "<target><type>RoleType</type><filter><q:text>requestable = true</q:text></filter></target>"),
               authorization("modify-by-rest", [REST + "modifyObject"]),
               authorization("carry-out", [MODEL + "modify"], "<phase>execution</phase><object><special>self</special></object><item>assignment</item>"),
               PROVISION]
    decide = authorization("decide-by-rest", [REST + "completeWorkItem"]) + authorization("decide", [MODEL + "completeWorkItem"],
                           "<object><parent><type>CaseType</type><path>workItem</path></parent><assignee><special>self</special></assignee></object>")
    asker, approver = identity("asker", *may_ask, decide), identity("approver", *may_ask, decide)
    policy = f"""<requestable>true</requestable><assignment><policyRule><policyConstraints><assignment/></policyConstraints><policyActions><approval>
        <approvalSchema><stage><number>1</number><name>Owner</name><approverRef oid="{user('approver')['oid']}" type="UserType"/>
        <outcomeIfNoApprovers>reject</outcomeIfNoApprovers></stage></approvalSchema></approval></policyActions></policyRule></assignment>"""
    rest.put("role", oid=ROLES[role], name=role, more=policy)
    task(kind="entitlement", intent="group")

    def ask(who: Rest, name: str) -> tuple[str, int]:
        who.modify("users", user(name)["oid"], ("add", "assignment", assignment(role)))
        return wait(lambda: work_item(role), 30)

    def answer(who: Rest, item: tuple[str, int], outcome: str) -> int:
        return refused(lambda: who.ask("POST", f"cases/{item[0]}/workItems/{item[1]}/complete", {"output": {
            "@type": "c:AbstractWorkItemOutputType", "outcome": outcome, "comment": "study"}}))

    def settled(item: tuple[str, int]) -> str:
        return wait(lambda: (c := rest.get(f"cases/{item[0]}")["case"])["state"] == "closed" and c.get("outcome", "none"), 60).rsplit("#", 1)[-1]

    result = {"cannot_ask_for_another_role": refused(lambda: asker.modify("users", user("asker")["oid"], ("add", "assignment", assignment("E08-Finance"))))}
    item = ask(asker, "asker")
    result.update(before_decision=[role in assignments("asker"), role in groups("asker")], asker_decides=answer(asker, item, APPROVE))
    result["after_own_attempt"] = role in groups("asker")
    result["rejection"] = [answer(approver, item, REJECT), settled(item), role in assignments("asker"), role in groups("asker")]
    item = ask(asker, "asker")
    result["approval"] = [answer(approver, item, APPROVE), settled(item)]
    wait(lambda: role in groups("asker"), 60)
    result["after_approval"] = [role in assignments("asker"), role in groups("asker")]
    # The approver asks for themself. Nobody forbade it in this configuration: what happens?
    item = ask(approver, "approver")
    result["approver_for_themself"] = [answer(approver, item, APPROVE), settled(item), role in assignments("approver")]
    result["trace"] = trace("asker", 0)
    return result


def campaign() -> dict:
    """Two people hold E08-Review. The campaign asks about all their roles; the reviewer revokes one."""
    def step(archetype: str, work: str) -> str:
        oid = f"e0800000-0000-0000-0002-{next(tasks):012d}"
        rest.put("campaign-task", oid=oid, name=f"task {oid[-4:]}", archetype=f"00000000-0000-0000-0000-000000000{archetype}", work=work)
        return ended(oid)["resultStatus"]

    def found() -> dict:
        campaigns = [c for c in rest.search("accessCertificationCampaigns") if c["definitionRef"]["oid"] == CAMPAIGN]
        return rest.get(f"accessCertificationCampaigns/{campaigns[0]['oid']}?include=case")["accessCertificationCampaign"]

    def act(archetype: str, element: str) -> str:
        reference = f'<certificationCampaignRef oid="{found()["oid"]}" type="AccessCertificationCampaignType"/>'
        return step(archetype, f"<activity><work><{element}>{reference}</{element}></work></activity>")

    people = ("review-keep", "review-revoke")
    for name in people:
        add_user(name, "Account", "E08-Review")
    reviewer = add_user("reviewer", REVIEWER, password=secret("reviewer"))
    rest.put("campaign", reviewer=reviewer)
    result = {"before": {n: groups(n) for n in people}}
    result["created"] = step("520", f'<objectRef oid="{CAMPAIGN}" type="AccessCertificationDefinitionType"/>'
                             "<handlerUri>http://midpoint.evolveum.com/xml/ns/public/certification/task/campaign-creation/handler-3</handlerUri>")
    opened = found()
    result.update(state=opened["state"], items=len(opened["case"]))
    case = opened["case"][0]
    result["decision_by_api"] = refused(lambda: Rest("reviewer", secret("reviewer")).modify(
        "accessCertificationCampaigns", opened["oid"], ("replace", f"case/{case['@id']}/workItem/{case['workItem']['@id']}/output",
                                                        {"@type": "c:AbstractWorkItemOutputType", "outcome": "accept"})))
    decisions = {f"{n}/{r}": "Accept" for n in people for r in ("Account", "E08-Review")} | {"review-revoke/E08-Review": "Revoke"}
    done = subprocess.run(["node", HERE / "decide.js"], capture_output=True, text=True, timeout=180, input=json.dumps(
        {"url": f"https://127.0.0.1:{PORT}/midpoint", "key": public_key(), "name": "reviewer", "password": secret("reviewer"), "decisions": decisions}))
    if done.returncode:
        raise RuntimeError(done.stderr)
    result["decided"] = json.loads(done.stdout)
    result["after_the_decision"] = {n: groups(n) for n in people}
    result["closed"] = act("537", "certificationCloseCurrentStage")
    result["after_closing"] = {n: groups(n) for n in people}
    result["remediation"] = act("535", "certificationRemediation")
    result.update(after={n: groups(n) for n in people}, assignments={n: assignments(n) for n in people}, state_after=found()["state"],
                  enabled={n: state(n)["enabled"] for n in people}, trace=trace("review-revoke", 0))
    return result


def usage() -> dict:
    lines = docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", MIDPOINT, DATABASE).splitlines()
    return dict(line.split(" ", 1) for line in lines)


def docker_logs(name: str) -> str:
    done = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=60, check=True)
    return done.stdout + done.stderr


def resources() -> dict:
    """Disk, the time of a second start, memory and processor a minute after it with nothing to do."""
    result = {"image_bytes": int(docker("image", "inspect", IMAGE, "-f", "{{.Size}}")),
              "database": sql("select pg_size_pretty(pg_database_size('midpoint'))")[0],
              "home": docker("exec", MIDPOINT, "du", "-sh", "/opt/midpoint/var").split()[0]}
    # Every password of the lab, in midPoint's log files and console output, and in PostgreSQL's.
    text = docker("exec", MIDPOINT, "sh", "-c", "cat /opt/midpoint/var/log/*") + docker_logs(MIDPOINT) + docker_logs(DATABASE)
    result["passwords_in_logs"] = sorted(f.name for f in (WORK / "secrets").iterdir() if f.read_text() in text)
    docker("restart", MIDPOINT)
    began = time.monotonic()
    wait(lambda: rest.get(f"resources/{DIRECTORY}?options=raw"), 300)
    result["restart_seconds"] = round(time.monotonic() - began, 1)
    time.sleep(60)
    return result | {"at_rest": usage()}


QUESTIONS = {"transport": transport, "connection": connection, "joiner": joiner, "leaver": leaver, "mover": mover, "empty-source": empty_source,
             "conflict": conflict, "api": api, "request": request, "campaign": campaign, "resources": resources}


def study(only: list[str]) -> dict:
    prepare()
    results = {"usage": {}}
    for name, question in QUESTIONS.items():
        if not only or name in only:
            began = time.monotonic()
            results[name] = question()
            results["usage"][name] = usage()
            print(f"{name}: {time.monotonic() - began:.0f} s", flush=True)
            print(json.dumps(results[name], indent=1), flush=True)
    return results
