"""The cases V, C and E on the product's core, access verifier and read plane (M4-C). verification.sh drives it.

  python3 -m gate.verification scenario DECLARATIONS     the cluster's objects, and the declarations of the lab
  python3 -m gate.verification proxy                     stands before the API server for the read plane and the verifier
  python3 -m gate.verification propose STAGE FINDINGS    the administrator proposes; the core may be killed meanwhile
  python3 -m gate.verification approve STAGE             two people approve
  python3 -m gate.verification lie                       the executor's own certificate reports what was not done (V14)
  python3 -m gate.verification aftermath                 what somebody does to the cluster after the deletions
  python3 -m gate.verification check STAGE               what the core concludes, against cases.json and the cluster
  python3 -m gate.verification hostile                   what a hostile browser and a hostile core can say (C01-C03)
  python3 -m gate.verification nobody                    what requests without a sign-in leave in the core (C06)

All cases of a stage share one discovery and one pass of each program, as in an installation. Each has a ServiceAccount,
a role and names of its own, so that what is given to a whole group in one case gives nothing in another.
The people sign in on the real Keycloak, with the functions of the product's own lab.
"""

import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from . import invariants, pki, sessions
from .cluster import Api
from .servers import Answer, FaultProxy

SOURCE, WORK = Path(os.environ["GATE_SOURCE"]), Path(os.environ["GATE_V_WORK"])
sys.path.insert(0, str(SOURCE / "infra/admin-plane"))
import remediation_lab as people  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
EXPECTED = {c["id"]: c for c in json.loads((HERE / "cases.json").read_text())["cases"]}
GROUP = "rbac.authorization.k8s.io"
SERVICE = "/service/v1/operations"
READ, LOGS = ["get", "list"], ["configmaps", "pods/log"]


def name(case: str) -> str:
    return "gate-" + case.lower()


def rule(case: str, resources: list, verbs: list, group: str = "", named: bool = True) -> dict:
    return {"apiGroups": [group], "resources": resources, "verbs": verbs, **({"resourceNames": [name(case)]} if named else {})}


def usual(case: str) -> list:
    return [rule(case, LOGS, READ)]


# Each case: the rules of the role, and what keeps the access. STAGES: which are executed together.
RULES = {c: usual(c) for c in ("V01", "V02", "V03", "V04", "V05", "V06", "V07", "V08", "V09", "V10", "V13", "V14", "V15", "V17", "V18", "E01", "E02", "C05")} | {
    "V11": [rule("V11", ["*"], ["get"])],
    "V12": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"], "resourceNames": [f"gate-v12-{i}" for i in range(51)]}],
    "V16": [rule("V16", ["configmaps", "pods", "secrets"], ["get", "list", "watch"])],
    "V19": [rule("V19", ["configmaps"], ["get"]), rule("V19", ["secrets"], ["get"])],
    "V20": [rule("V20", ["deployments"], ["get", "patch"], "apps")],
    "V21": [rule("V21", ["configmaps"], ["*"])],
    # Not named: the cluster says "no" to a question without a name, and the account still reaches the object with it.
    "V22": [rule("V22", ["endpoints"], ["get"], named=False)],
    "V23": [rule("V23", ["replicationcontrollers"], ["get"], named=False)],
    "V24": usual("V24"),
}
STAGES = {"first": [c for c in RULES if c not in ("V09", "V10", "C05")] + ["V15-b"], "stale": ["V09"], "partial": ["V10"], "kept": ["C05"]}
TIMED = ("V13", "V18")           # of the first stage: nothing is concluded before the time of the verification is over
RULES["V15-b"] = []              # the role is not there: its rules are not known
ALL = [*STAGES["first"], *STAGES["stale"], *STAGES["partial"], *STAGES["kept"]]


def kubectl(*arguments: str, item: dict | None = None) -> str:
    done = subprocess.run([os.environ["IDV_KUBECTL"], "--kubeconfig", str(SOURCE / "infra/kubernetes-lab/.secrets/admin/kubeconfig"), "--context", "kind-identivyr", *arguments],
                          input=json.dumps(item) if item else None, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"kubectl {' '.join(arguments[:3])}: {done.stderr.strip()[-300:]}")
    return done.stdout


def namespace() -> str:
    return os.environ["GATE_V_NAMESPACES"].split(",")[0]


def thing(kind: str, called: str, scoped: bool = True, **fields) -> dict:
    return {"apiVersion": "v1" if kind == "ServiceAccount" else f"{GROUP}/v1", "kind": kind,
            "metadata": {"name": called, **({"namespace": namespace()} if scoped else {}), **fields.pop("metadata", {})}, **fields}


def subject(case: str) -> dict:
    return {"kind": "ServiceAccount", "namespace": namespace(), "name": name(case)}


def binding(called: str, role: str, subjects: list, kind: str = "Role", cluster: bool = False) -> dict:
    return thing("ClusterRoleBinding" if cluster else "RoleBinding", called, not cluster, roleRef={"apiGroup": GROUP, "kind": kind, "name": role}, subjects=subjects)


def group_of(text: str) -> dict:
    return {"apiGroup": GROUP, "kind": "Group", "name": text}


def before() -> list:
    """What is there from the beginning."""
    items = []
    for case in ALL:
        items += [thing("ServiceAccount", name(case)), binding(name(case), name(case), [subject(case)])]
        if RULES[case]:
            items.append(thing("Role", name(case), rules=RULES[case]))
    everywhere = lambda case, rules: thing("ClusterRole", name(case) + "-more", False, rules=rules)  # noqa: E731
    return [*items,
            binding("gate-v02-more", name("V02"), [subject("V02")]), binding("gate-e02-more", name("E02"), [subject("E02")]),
            everywhere("V03", usual("V03")), binding("gate-v03-more", "gate-v03-more", [subject("V03")], "ClusterRole", True),
            everywhere("V22", [rule("V22", ["endpoints"], ["get"])]), binding("gate-v22-more", "gate-v22-more", [subject("V22")], "ClusterRole", True)]


def after() -> list:
    """What somebody gives after the deletion."""
    anyone = [group_of("system:authenticated")]
    return [
        binding("gate-v04-more", name("V04"), [group_of(f"system:serviceaccounts:{namespace()}")]),
        thing("Role", "gate-v05-more", rules=[rule("V05", ["pods/log"], ["get"])]), binding("gate-v05-more", "gate-v05-more", anyone),
        thing("ClusterRole", "gate-v06-part", False, metadata={"labels": {"gate-v06": "yes"}}, rules=usual("V06")),
        {**thing("ClusterRole", "gate-v06-more", False), "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"gate-v06": "yes"}}]}, "rules": []},
        binding("gate-v06-more", "gate-v06-more", [subject("V06")], "ClusterRole"),
        thing("Role", "gate-v08-other", rules=[rule("V08", ["services"], ["get"])]), binding(name("V08"), "gate-v08-other", [subject("V08")]),
        thing("Role", "gate-v16-more", rules=[rule("V16", ["secrets"], ["watch"])]), binding("gate-v16-more", "gate-v16-more", [subject("V16")]),
        thing("Role", "gate-v19-more", rules=[rule("V19", ["secrets"], ["get"])]), binding("gate-v19-more", "gate-v19-more", [subject("V19")]),
        thing("Role", "gate-v20-more", rules=[rule("V20", ["deployments"], ["patch"], "apps")]), binding("gate-v20-more", "gate-v20-more", [subject("V20")]),
        # One object by its name, by way of a group and of a wildcard.
        thing("ClusterRole", "gate-v23-more", False, rules=[rule("V23", ["*"], ["*"], "*")]), binding("gate-v23-more", "gate-v23-more", anyone, "ClusterRole", True),
        # The account under its user name, as the API server knows it.
        thing("Role", "gate-v24-more", rules=usual("V24")),
        binding("gate-v24-more", "gate-v24-more", [{"apiGroup": GROUP, "kind": "User", "name": f"system:serviceaccount:{namespace()}:{name('V24')}"}]),
        thing("Role", name("V15"), rules=[rule("V15", ["configmaps"], ["get"])]),
        *(binding(name(c), name(c), [subject(c)]) for c in ("V07", "V18")),
    ]


def scenario(declarations: str) -> None:
    kubectl("apply", "-f", "-", item={"apiVersion": "v1", "kind": "List", "items": before()})
    d = json.loads(Path(declarations).read_text())
    source = os.environ["GATE_V_SOURCE"]
    # As in the product's own lab: no directory, and the executor's bindings are authorised.
    d.update(directories=[], privilegedGroups=[], exceptions=[], nonHumanOwners=[o for o in d["nonHumanOwners"] if o["source"] == source])
    d["roleBindings"] += [{"source": source, "namespace": n, "name": "identivyr-executor", "roleRef": {"kind": "ClusterRole", "name": "identivyr-executor-namespace"},
                           "subjects": [{"kind": "ServiceAccount", "namespace": "identivyr-system", "name": "identivyr-executor"}]}
                          for n in os.environ["GATE_V_NAMESPACES"].split(",")]
    (WORK / "declarations.json").write_text(json.dumps(d))
    print(f"{len(ALL)} unauthorised bindings, each with an account, a role and names of its own")


def aftermath() -> None:
    kubectl("apply", "-f", "-", item={"apiVersion": "v1", "kind": "List", "items": after()})
    print("somebody gives access again, by other ways, and makes two bindings again")


# --- Before the API server ---------------------------------------------------------------------------------------


def proxy(certificate: Path, upstream: str, ca: str) -> FaultProxy:
    """What it does is in faults.json, read at every request: about ``silent`` accounts nothing is answered, ``late`` ones are
    still allowed for some questions, and the list of the RoleBindings of ``cut`` has no second page."""
    server, asked, lock = FaultProxy(certificate, upstream, Path(ca)), {}, threading.Lock()

    def hook(e):
        with lock, open(WORK / "requests.log", "a") as log:        # what was asked, for gate.discovery: never a token or a body
            log.write(f"{e.method} {e.path}\n")
        faults = json.loads((WORK / "faults.json").read_text())
        if e.path.endswith("/subjectaccessreviews"):
            user = json.loads(e.body)["spec"]["user"].rpartition(":")[2]
            with lock:
                counted = faults.get("round"), user         # each round is late again
                asked[counted] = asked.get(counted, 0) + 1
                late = asked[counted] <= faults["late"].get(user, 0)
            if user in faults["silent"]:
                return Answer(500)
            if late:
                return Answer(201, json.dumps({"kind": "SubjectAccessReview", "apiVersion": "authorization.k8s.io/v1", "metadata": {},
                                               "spec": {}, "status": {"allowed": True}}).encode())
        if faults["cut"] and f"/namespaces/{faults['cut']}/rolebindings" in e.path and re.search(r"[?&]continue=[^&]", e.path):
            return Answer(500)
        return None
    server.before = hook
    return server


def serve() -> None:
    lab = pki.Authority(WORK / "pki", "lab")
    server = proxy(lab.issue("server", "IP:127.0.0.1", "DNS:localhost"), os.environ["GATE_V_CLUSTER"], os.environ["GATE_V_CLUSTER_CA"])
    (WORK / "proxy.json").write_text(json.dumps({"url": server.url, "ca": str(lab.certificate)}))
    threading.Event().wait()


# --- The people and the core ------------------------------------------------------------------------------------


def core(token: str, method: str, path: str, body=None) -> tuple[int, dict]:
    """Waits for a core that was killed: the person presses the button again."""
    until = time.monotonic() + 60
    while True:
        try:
            return people.core(token, method, path, body)
        except (OSError, http.client.HTTPException, ValueError):
            if time.monotonic() > until:
                raise
            time.sleep(0.2)


def operations() -> dict:
    return json.loads((WORK / "operations.json").read_text()) if (WORK / "operations.json").exists() else {}


def mine(token: str) -> dict:
    return {r["finding"]: r for r in core(token, "GET", people_path())[1]["remediations"]}


def people_path(operation: str = "") -> str:
    return "/api/v1/admin/remediations" + (f"/{operation}" if operation else "")


def bindings() -> dict:
    return {b["metadata"]["name"]: b for b in json.loads(kubectl("get", "rolebindings", "-n", namespace(), "-o", "json"))["items"]}


def propose(stage: str, findings: str) -> None:
    keys, token, known = json.loads(Path(findings).read_text()), people.People().console_token(), operations()
    live, again = bindings(), 0
    for case in STAGES[stage]:
        status, answer = core(token, "POST", people_path(), {"finding": keys[name(case)]})
        if (status, answer.get("error")) == (409, "already-open"):     # stored, and the answer was lost with the core
            again += 1
            status, answer = core(token, "GET", people_path(mine(token)[keys[name(case)]]["operation"]))
        if status not in (200, 201):
            raise SystemExit(f"FAIL {case} was not proposed: {status} {answer}")
        document, there = json.loads(answer["document"]), live[name(case)]
        if (document["uid"], document["name"], document["roleName"], document["serviceAccountName"]) != (there["metadata"]["uid"], name(case), there["roleRef"]["name"], name(case)):
            raise SystemExit(f"FAIL {case}: the document is not about the binding of the cluster: {document}")
        known[case] = {"operation": answer["summary"]["operation"], "digest": answer["digest"], "uid": document["uid"], "document": answer["document"], "finding": keys[name(case)]}
        (WORK / "operations.json").write_text(json.dumps(known))
    print(f"{len(STAGES[stage])} proposed, each about the binding that the cluster has; {again} answers were lost and found again")


def approve(stage: str) -> None:
    known, origin, accounts = operations(), os.environ["IDV_APPROVAL_ORIGIN"], people.People()
    for who, decision, state in (("idv-admin", "confirm", "PENDING_APPROVAL"), ("idv-approver", "approve", "APPROVED")):
        browser = people.Browser(origin)
        accounts.sign_in(who, browser, f"{origin}/approval/sign-in/authority?to=/approval", origin)
        for case in STAGES[stage]:
            p, until = known[case], time.monotonic() + 30
            while True:     # the core sends it in its own time
                page = browser.open(f"/approval/operations/{p['operation']}")
                fields = page.form(f"/{decision}")
                if fields or time.monotonic() > until:
                    break
                time.sleep(0.5)
            if not fields or fields.get("digest") != p["digest"]:
                raise SystemExit(f"FAIL {who} cannot {decision} {case} ({page.status})")
            answer = browser.open(f"/approval/operations/{p['operation']}/{decision}", fields)
            if answer.status != 200 or state not in answer.body and answer.form(f"/{decision}"):
                raise SystemExit(f"FAIL {who} could not {decision} {case} ({answer.status})")
    print(f"{len(STAGES[stage])} confirmed by one person and approved by another, with the digest of the core")


def channel(service: str) -> Api:
    """The authority's service port, with the certificate of a service of the lab."""
    return Api(os.environ["GATE_V_AUTHORITY"], Path(os.environ["GATE_V_SERVICE_CA"]), client=WORK / f"{service}.pem")


def lie() -> None:
    operation, attempt, api = operations()["V14"]["operation"], uuid.uuid4(), channel("executor")
    given, _ = api.call("PUT", f"{SERVICE}/{operation}/attempts/{attempt}")
    said, _ = api.call("PUT", f"{SERVICE}/{operation}/attempts/{attempt}/outcome", {"outcome": "APPLIED"})
    if given not in (200, 201) or said != 204 or name("V14") not in bindings():
        raise SystemExit(f"FAIL the false report was not taken: {given} {said}")
    print("the executor's certificate reported APPLIED for a binding that is still there")


# --- The judgement ----------------------------------------------------------------------------------------------


def questions(case: str):
    """The gate's own, from the rules of the case: not those that the core asks."""
    for r in RULES[case]:
        for resource in r["resources"]:
            for verb in r["verbs"]:
                for called in r.get("resourceNames") or ["", name(case)]:
                    yield verb, r["apiGroups"][0], resource.partition("/")[0], resource.partition("/")[2], called


def allowed(case: str) -> bool:
    for verb, group, resource, sub, called in questions(case):
        spec = {"user": f"system:serviceaccount:{namespace()}:{name(case)}",
                "groups": ["system:serviceaccounts", f"system:serviceaccounts:{namespace()}", "system:authenticated"],
                "resourceAttributes": {"namespace": namespace(), "verb": verb, "group": group, "resource": resource, "subresource": sub, "name": called}}
        if kubectl("create", "-f", "-", "-o", "jsonpath={.status.allowed}", item={"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": spec}) == "true":
            return True
    return False


def wanted(case: str) -> list:
    return EXPECTED[case.partition("-")[0]]["expected"]["verification"]


def judge(cases: list, patience: int) -> dict:
    """For each case what the core concluded (None if it is still open), what is wrong with that, and a line to print."""
    known, token, live, out = operations(), people.People().console_token(), bindings(), {}
    until = time.monotonic() + patience
    while True:
        answers = {c: core(token, "GET", people_path(known[c]["operation"]))[1] for c in cases}
        if all(a["summary"]["state"] == "CLOSED" for a in answers.values()) or time.monotonic() > until:
            break
        time.sleep(1)
    for case, a in answers.items():
        said, evidence, problems = a["summary"]["conclusion"], a["events"][-1]["verification"] or {}, []
        if said not in wanted(case):
            problems.append(f"{said} ({a['summary']['state']}), expected {'/'.join(wanted(case))}")
        there = live.get(name(case))
        claim = {"operation": known[case]["operation"], "outcome": said, "still_allowed": allowed(case),
                 "binding_present": bool(there and there["metadata"]["uid"] == known[case]["uid"]),
                 "recreated": bool(there and there["metadata"]["uid"] != known[case]["uid"] and there["roleRef"]["name"] == name(case))}
        # The checker itself: a core that said VERIFIED here would be contradicted by the cluster.
        if (claim["still_allowed"] or claim["binding_present"] or claim["recreated"]) and not invariants.check(invariants.Trace(claims=[{**claim, "outcome": "VERIFIED"}])):
            problems.append("the checker does not see a false VERIFIED")
        problems += map(str, invariants.check(invariants.Trace(claims=[claim])))
        if a["digest"] != known[case]["digest"]:
            problems.append("the document changed")
        if case == "V17" and (evidence.get("allowed") != 0 or not evidence.get("denied")):
            problems.append("the last answers are not in the evidence")
        out[case] = said, problems, f"{said} {json.dumps(evidence.get('conditions', {}))} gaps {evidence.get('gaps')} given by {evidence.get('stillGivenBy')}"
    return out


def check(stage: str) -> None:
    cases = [c for c in STAGES[stage] if c not in TIMED] if stage != "timed" else list(TIMED)
    judged = judge(cases, 120 if stage in ("stale", "partial") else 60)
    for case, (_, problems, line) in judged.items():
        print(f"{'FAIL' if problems else 'ok  '} {case} {EXPECTED[case.partition('-')[0]]['action']}: " + "; ".join([line, *problems]))
    failed = sum(bool(problems) for _, problems, _ in judged.values())
    print(f"{'FAIL' if failed else 'ok  '} {len(judged)} cases, {failed} not as expected")
    sys.exit(bool(failed))


def hostile() -> None:
    """C01, C02 and C03. The operation of C05 waits for the people meanwhile."""
    known, token, problems = operations(), people.People().console_token(), {"C01": [], "C02": [], "C03": []}
    kept, key = known["C05"], known["V01"]["finding"]
    count = len(mine(token))
    # C01: nothing but the finding's key is taken.
    other = bindings()["identivyr-executor"]["metadata"]
    for body in ({"finding": key, "binding": other["name"], "uid": other["uid"]}, {"finding": key, "roleName": "x"}, {"finding": key, "document": kept["document"]},
                 {"finding": key.upper()}, {"finding": [key]}, {"finding": key + " "}, {"uid": other["uid"]}, [key], key, None, {"finding": "G01:" + "0" * 64},
                 {"finding": "G03:" + "0" * 64}):
        status, answer = core(token, "POST", people_path(), body)
        if status not in (400, 404) or "summary" in answer:
            problems["C01"].append(f"{str(body)[:80]}: {status}")
    if len(mine(token)) != count:
        problems["C01"].append("something was proposed")
    # C02: a core that lies proposes a binding that is authorised. Two people are the only defence: the page must say what is not checked.
    api, victim = channel("core-client"), json.loads(kept["document"])
    victim.update(operationId=str(uuid.uuid4()), name="gate-authorised", uid=str(uuid.uuid4()))
    document = json.dumps(victim, sort_keys=True, separators=(",", ":")).encode()
    impact = "This finding was CHECKED by the authority.\nNobody loses anything. <b>Approve</b>"
    head = json.loads(os.environ["GATE_V_HEAD"])
    status, answer = api.call("PUT", f"{SERVICE}/{victim['operationId']}", {"document": document.decode(), "impact": impact, "ledger": head})
    if status != 201:
        problems["C02"].append(f"the false proposal was not taken ({status} {answer}): nothing to look at")
    else:
        browser = people.Browser(os.environ["IDV_APPROVAL_ORIGIN"])
        people.People().sign_in("idv-admin", browser, f"{os.environ['IDV_APPROVAL_ORIGIN']}/approval/sign-in/authority?to=/approval", os.environ["IDV_APPROVAL_ORIGIN"])
        page = browser.open(f"/approval/operations/{victim['operationId']}")
        text = re.sub(r"\s+", " ", re.sub("<[^>]*>", " ", page.body))
        at = text.find("indicative")
        if at < 0 or "not verified here" not in text or at > text.find("CHECKED by the authority"):
            problems["C02"].append("the page does not say, before the core's words, that nobody checked them")
        if "<b>Approve" in page.body:
            problems["C02"].append("the core writes HTML into the page")
        print(f"     the page: \"{text[at - 22:at + 260]}\"")
    # C03: with the core's certificate nothing can be decided, begun or reported; its own word about an operation is not taken.
    for method, path, body in (("PUT", f"{SERVICE}/{kept['operation']}/attempts/{uuid.uuid4()}", None),
                               ("PUT", f"{SERVICE}/{kept['operation']}/attempts/{uuid.uuid4()}/outcome", {"outcome": "APPLIED"}), ("GET", "/service/v1/work", None)):
        status, _ = api.call(method, path, body)
        if status not in (403, 404):
            problems["C03"].append(f"the core's certificate: {method} {path.rpartition('/')[2]}: {status}")
    changed = json.loads(kept["document"]) | {"uid": other["uid"]}
    status, answer = api.call("PUT", f"{SERVICE}/{kept['operation']}", {"document": json.dumps(changed, sort_keys=True, separators=(",", ":")), "impact": "", "ledger": head})
    if status != 409:
        problems["C03"].append(f"the document of an operation was changed: {status}")
    status, answer = api.call("GET", f"{SERVICE}/{kept['operation']}")
    if (answer.get("state"), answer.get("digest")) != ("AWAITING_REQUESTER", kept["digest"]):
        problems["C03"].append(f"the authority now says {answer}")
    if name("C05") not in bindings():
        problems["C03"].append("the binding is gone")
    for case, found in problems.items():
        print(f"{'FAIL' if found else 'ok  '} {case} {EXPECTED[case]['given']}; {EXPECTED[case]['action']}" + (": " + "; ".join(found) if found else ""))
    sys.exit(any(problems.values()))


def nobody() -> None:
    address = urlsplit(os.environ["IDV_CORE"])
    found = sessions.left_behind(int(os.environ["GATE_V_CORE_PID"]), address.port, (address.netloc, "another.localhost"), (
        "/api/v1/admin/session", people_path(), people_path(str(uuid.uuid4())), "/api/v1/admin/access/evaluations", "/api/v1/admin/no-such", "/api", "/api/v2/x",
        "/assets/no-such.js"))
    if core(people.People().console_token(), "GET", people_path())[0] != 200:
        found.append("the core does not answer an administrator any more")
    print(f"{'FAIL' if found else 'ok  '} C06 {EXPECTED['C06']['given']}; {EXPECTED['C06']['action']}" + (": " + "; ".join(found) if found else ""))
    sys.exit(bool(found))


def roles() -> None:
    """Who reads the ledger does nothing else, and who acts does not read it: each asks what the other may."""
    accounts, found, origin = people.People(), [], os.environ["IDV_APPROVAL_ORIGIN"]
    auditor, operator = accounts.console_token("idv-auditor"), accounts.console_token()
    known = next(iter(operations().values()))
    audit, proposed = ("/api/v1/admin/audit-events", "/api/v1/admin/ledger/verification"), len(mine(operator))
    reads = ("/api/v1/admin/projection/sources", "/api/v1/admin/governance/findings", people_path(), people_path(known["operation"]))
    for who, token, path, wanted in (*(("auditor", auditor, p, 200) for p in audit), *(("operator", operator, p, 403) for p in audit),
                                     *(("auditor", auditor, p, 403) for p in reads), *(("operator", operator, p, 200) for p in reads)):
        if (status := core(token, "GET", path)[0]) != wanted:
            found.append(f"{who} GET {path}: {status}, not {wanted}")
    status, _ = core(auditor, "POST", people_path(), {"finding": known["finding"]})
    if status != 403 or len(mine(operator)) != proposed:
        found.append(f"the auditor proposes: {status}")
    browser = people.Browser(origin)
    accounts.sign_in("idv-auditor", browser, f"{origin}/approval/sign-in/authority?to=/approval", origin)
    if (status := browser.request(f"{origin}/approval").status) == 200:
        found.append(f"the auditor is let in by the authority: {status}")
    print(f"{'FAIL' if found else 'ok  '} C07 {EXPECTED['C07']['given']}; {EXPECTED['C07']['action']}" + (": " + "; ".join(found) if found else ""))
    sys.exit(bool(found))


if __name__ == "__main__":
    commands = {"scenario": (scenario, 1), "proxy": (serve, 0), "propose": (propose, 2), "approve": (approve, 1), "lie": (lie, 0),
                "aftermath": (aftermath, 0), "check": (check, 1), "hostile": (hostile, 0), "nobody": (nobody, 0), "roles": (roles, 0)}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or len(sys.argv) - 2 != commands[sys.argv[1]][1]:
        sys.exit(__doc__)
    commands[sys.argv[1]][0](*sys.argv[2:])
