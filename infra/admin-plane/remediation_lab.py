#!/usr/bin/env python3
"""The people and the scenario of the remediation lab (M4-C), for `admin-plane.sh remediation-discover`.

  remediation_lab.py scenario DECLARATIONS SOURCE NAMESPACES OUTPUT_DIR
        writes the RoleBindings that nobody authorised (bindings.json) and the declarations that say so
  remediation_lab.py propose FINDINGS OPERATIONS
        the administrator proposes the deletion of each binding at the console's API
  remediation_lab.py approve OPERATIONS
        the administrator confirms on the authority's page, the approver approves
  remediation_lab.py check OPERATIONS STATE
        compares what the core answers with what each case must give; STATE is `verifying` or `closed`
  remediation_lab.py changes OPERATIONS STATE
        compares what the core says of each observed change, whether it came from this path (FR-097), after the next
        evaluation (STATE `corrected`), and after the kept binding was deleted by hand and evaluated (`by-hand`)

People sign in on the real Keycloak, with password and second factor, as in a browser. The first time they change the
temporary password and enrol the second factor: `people.json` keeps both, so use a lab of its own for this. FINDINGS maps
the name of a binding to the key of its finding. Environment: IDV_ISSUER, IDV_CORE, IDV_APPROVAL_ORIGIN, IDV_SECRETS.
"""

import base64
import hashlib
import html
import http.client
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediation-gate"))
from gate.keycloak import totp  # noqa: E402
from gate.people import Browser, trust  # noqa: E402

RBAC = "rbac.authorization.k8s.io"
CONSOLE, CONSOLE_PAGE = "identivyr-admin-web", "http://localhost:4200/"

# What the cluster must be found to allow after the binding was deleted, and what the core must conclude from it.
CASES = {
    "idv-rem-only": "VERIFIED",                     # the only way to the access
    "idv-rem-second": "NOT_SATISFIED",              # a ClusterRoleBinding gives the same access
    "idv-rem-again": "NOT_SATISFIED",               # created again, with the same name, after the deletion
    "idv-rem-any": "PARTIALLY_VERIFIED",            # the role has a wildcard: nobody can ask about everything
    "idv-rem-part": "PARTIALLY_VERIFIED",           # a ClusterRoleBinding gives a part of it, on one name only
    "idv-rem-kept": "NOT_CHANGED",                  # the approver rejects it: it stays
    "idv-rem-protected": "NOT_ACCEPTED",            # in a namespace that the authority protects: it stays
}
KEPT, PROTECTED = "idv-rem-kept", "idv-rem-protected"
DELETED = [n for n in CASES if n not in (KEPT, PROTECTED)]
READ = [{"apiGroups": [""], "resources": ["configmaps", "pods/log"], "verbs": ["get", "list"]}]
ANY = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["*"]}]


def fail(message: str):
    sys.exit(f"FAIL: {message}")


def scenario(declarations: str, source: str, namespaces: str, output: str) -> None:
    covered = namespaces.split(",")
    first, second, items = covered[0], covered[1], []

    def add(kind: str, name: str, scoped: bool = True, namespace: str = first, **fields) -> None:
        api = "v1" if kind == "ServiceAccount" else f"{RBAC}/v1"
        items.append({"apiVersion": api, "kind": kind, "metadata": {"name": name, **({"namespace": namespace} if scoped else {})}, **fields})

    def binding(kind: str, name: str, role_kind: str, role: str, namespace: str = first) -> None:
        add(kind, name, kind == "RoleBinding", namespace, roleRef={"apiGroup": RBAC, "kind": role_kind, "name": role},
            subjects=[{"kind": "ServiceAccount", "namespace": namespace, "name": name}])

    add("Role", "idv-rem-read", rules=READ)
    add("Role", "idv-rem-any", rules=ANY)
    add("ClusterRole", "idv-rem-read-everywhere", False, rules=READ)
    add("Role", "idv-rem-read", namespace=second, rules=READ)
    for name in CASES:
        namespace = second if name == PROTECTED else first
        add("ServiceAccount", name, namespace=namespace)
        binding("RoleBinding", name, "Role", "idv-rem-any" if name == "idv-rem-any" else "idv-rem-read", namespace)
    binding("ClusterRoleBinding", "idv-rem-second", "ClusterRole", "idv-rem-read-everywhere")
    add("ClusterRole", "idv-rem-one-name", False, rules=[{**READ[0], "resourceNames": ["idv-rem-example"]}])
    binding("ClusterRoleBinding", "idv-rem-part", "ClusterRole", "idv-rem-one-name")

    d = json.loads(Path(declarations).read_text(encoding="utf-8"))
    # The organization of the governance lab, without its directory; and the executor's own bindings, which are authorised.
    d.update(directories=[], privilegedGroups=[], exceptions=[], nonHumanOwners=[o for o in d["nonHumanOwners"] if o["source"] == source])
    d["roleBindings"] += [{"source": source, "namespace": n, "name": "identivyr-executor",
                           "roleRef": {"kind": "ClusterRole", "name": "identivyr-executor-namespace"},
                           "subjects": [{"kind": "ServiceAccount", "namespace": "identivyr-system", "name": "identivyr-executor"}]} for n in covered]
    Path(output).mkdir(parents=True, exist_ok=True)
    (Path(output) / "bindings.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}, indent=1))
    (Path(output) / "declarations.json").write_text(json.dumps(d, indent=1))
    print(first)


class People:
    """The accounts of the realm. What each has chosen is kept in a file that only the owner reads."""

    def __init__(self):
        self.secrets, self.issuer = Path(os.environ["IDV_SECRETS"]), os.environ["IDV_ISSUER"]
        trust(os.environ["IDV_ISSUER_CA"])
        self.file = self.secrets / "people.json"
        self.known = json.loads(self.file.read_text()) if self.file.exists() else {}

    def save(self) -> None:
        self.file.touch(mode=0o600)
        self.file.write_text(json.dumps(self.known))

    def account(self, name: str) -> dict:
        if name not in self.known:
            initial = {"idv-admin": "initial_admin_password", "idv-auditor": "initial_auditor_password"}.get(name, "initial_approver_password")
            self.known[name] = {"password": (self.secrets / initial).read_text().strip(), "secret": None, "used": []}
        return self.known[name]

    def code(self, account: dict) -> str:
        """Keycloak takes each code once."""
        while True:
            now = int(time.time()) // 30
            free = [s for s in (now, now + 1) if s not in account["used"]]
            if free:
                account["used"] = [*account["used"][-4:], free[0]]
                self.save()
                return totp(account["secret"].encode(), free[0])
            time.sleep(1)

    def sign_in(self, name: str, browser: Browser, url: str, end: str) -> str:
        """Goes from ``url`` through Keycloak's pages until an address that starts with ``end``, which it returns unopened
        if it is the console's, opened otherwise."""
        account, realm, fields = self.account(name), urlsplit(self.issuer).netloc, None
        for _ in range(30):
            if url.startswith(end) and end == CONSOLE_PAGE:
                return url
            page = browser.request(url, fields)
            fields = None
            refresh = re.search(r'http-equiv="refresh" content="0;url=([^"]*)"', page.body)
            following = page.headers.get("Location") or refresh and html.unescape(refresh[1])
            if following:
                url = urljoin(url, following)
                continue
            if urlsplit(url).netloc != realm:
                return url
            form = re.search(r'<form[^>]*\baction="([^"]*)"', page.body)
            if not form or page.status != 200:
                fail(f"Keycloak does not let {name} in ({page.status}); was the account used before in this lab?")
            url = html.unescape(form[1])
            if 'name="totpSecret"' in page.body:
                account["secret"] = html.unescape(re.search(r'name="totpSecret"[^>]*value="([^"]*)"', page.body)[1])
                fields = {"totp": self.code(account), "totpSecret": account["secret"], "userLabel": "lab"}
            elif 'name="password-new"' in page.body:
                account["password"] = secrets.token_urlsafe(18)
                self.save()
                fields = {"password-new": account["password"], "password-confirm": account["password"]}
            elif 'name="otp"' in page.body:
                fields = {"otp": self.code(account)}
            else:
                fields = {"username": name, "password": account["password"], "credentialId": ""}
        fail(f"{name} did not reach {end}")

    def console_token(self, name: str = "idv-admin") -> str:
        """The console's sign-in: authorization code with PKCE, second factor, a public client."""
        b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
        verifier, state, browser = b64(secrets.token_bytes(32)), secrets.token_urlsafe(16), Browser(self.issuer)
        asked = {"response_type": "code", "client_id": CONSOLE, "redirect_uri": CONSOLE_PAGE, "scope": "openid", "acr_values": "mfa",
                 "state": state, "nonce": secrets.token_urlsafe(16), "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()),
                 "code_challenge_method": "S256", "max_age": "300"}
        end = self.sign_in(name, browser, f"{self.issuer}/protocol/openid-connect/auth?{urlencode(asked)}", CONSOLE_PAGE)
        answer = {k: v[0] for k, v in parse_qs(urlsplit(end).query).items()}
        if answer.get("state") != state or "code" not in answer:
            fail(f"the console's sign-in ended with {answer.get('error')}")
        page = Browser(self.issuer).request(f"{self.issuer}/protocol/openid-connect/token", {
            "grant_type": "authorization_code", "client_id": CONSOLE, "code": answer["code"], "redirect_uri": CONSOLE_PAGE, "code_verifier": verifier})
        if page.status != 200:
            fail(f"no token for the console ({page.status})")
        return json.loads(page.body)["access_token"]


def core(token: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    address = urlsplit(os.environ["IDV_CORE"])
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=20)
    try:
        connection.request(method, path, None if body is None else json.dumps(body),
                           {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        answer = connection.getresponse()
        raw = answer.read()
        return answer.status, json.loads(raw) if raw else {}
    finally:
        connection.close()


def keep(stage: str, answers: dict) -> None:
    """The answers as the console gets them, if IDV_DOCUMENTS names a directory."""
    if os.environ.get("IDV_DOCUMENTS"):
        directory = Path(os.environ["IDV_DOCUMENTS"])
        directory.mkdir(parents=True, exist_ok=True)
        for name, answer in answers.items():
            (directory / f"{stage}-{name}.json").write_text(json.dumps(answer, indent=2) + "\n", encoding="utf-8")


def read(token: str, proposed: dict) -> dict:
    return {n: core(token, "GET", f"/api/v1/admin/remediations/{p['operation']}")[1] for n, p in proposed.items()}


def propose(findings: str, operations: str) -> None:
    keys = json.loads(Path(findings).read_text())
    if set(keys) != set(CASES):
        fail(f"the open findings are {sorted(keys)}")
    token, proposed = People().console_token(), {}
    for name, key in keys.items():
        status, answer = core(token, "POST", "/api/v1/admin/remediations", {"finding": key})
        if status != 201 or json.loads(answer["document"])["name"] != name:
            fail(f"{name} was not proposed: {status} {answer.get('error')}")
        keep("proposed", {name: answer})
        proposed[name] = {"operation": answer["summary"]["operation"], "digest": answer["digest"]}
        if name == PROTECTED:
            continue  # the authority may refuse it at any moment, and then it can be proposed again
        status, answer = core(token, "POST", "/api/v1/admin/remediations", {"finding": key})
        if (status, answer.get("error")) != (409, "already-open"):
            fail(f"{name} was proposed twice: {status} {answer}")
    Path(operations).write_text(json.dumps(proposed, indent=1))
    deadline = time.time() + 30
    while True:
        answers = read(token, proposed)
        states = {n: (a["summary"]["state"], a["summary"]["conclusion"]) for n, a in answers.items()}
        if states == {n: ("CLOSED", "NOT_ACCEPTED") if n == PROTECTED else ("SUBMITTED", None) for n in CASES}:
            break
        if time.time() > deadline:
            fail(f"not submitted: {states}")
        time.sleep(1)
    keep("submitted", answers)
    print(f"{len(proposed)} deletions proposed by idv-admin, each of them once; the authority refused the one in a namespace it protects")


def approve(operations: str) -> None:
    proposed, people, origin = json.loads(Path(operations).read_text()), People(), os.environ["IDV_APPROVAL_ORIGIN"]
    for name, decision, status in (("idv-admin", "confirm", "PENDING_APPROVAL"), ("idv-approver", "approve", "APPROVED")):
        browser = Browser(origin)
        people.sign_in(name, browser, f"{origin}/approval/sign-in/authority?to=/approval", origin)
        for binding, p in proposed.items():
            if binding == PROTECTED:
                continue
            page = browser.open(f"/approval/operations/{p['operation']}")
            fields = page.form(f"/{decision}")
            if page.status != 200 or fields is None:
                fail(f"{name} is not offered to {decision} {binding} ({page.status})")
            if fields.get("digest") != p["digest"]:
                fail(f"the authority shows another document for {binding}")
            if name == "idv-admin" and page.form("/approve"):
                fail("the requester is offered to approve")
            action, expected = ("reject", "REJECTED") if (name, binding) == ("idv-approver", KEPT) else (decision, status)
            answer = browser.open(f"/approval/operations/{p['operation']}/{action}", fields)
            if answer.status != 200 or expected not in answer.body and answer.form(f"/{action}"):
                fail(f"{name} could not {action} {binding} ({answer.status})")
    print("confirmed by idv-admin, approved by idv-approver, with the digest that the core had computed; one rejected")


def check(operations: str, state: str) -> None:
    proposed, token = json.loads(Path(operations).read_text()), People().console_token()
    deadline = time.time() + 90
    while True:
        answers = read(token, proposed)
        if all(a["summary"]["state"] == (state.upper() if n in DELETED else "CLOSED") for n, a in answers.items()):
            break
        if time.time() > deadline:
            fail(f"not {state}: { {n: (a['summary']['state'], a['summary']['authorityState'], a['summary']['conclusion']) for n, a in answers.items()} }")
        time.sleep(1)
    keep(state, answers)
    keep(state, {"list": core(token, "GET", "/api/v1/admin/remediations")[1]})
    for name, a in answers.items():
        summary, evidence = a["summary"], a["events"][-1]["verification"]
        if name not in DELETED:
            if (summary["conclusion"], summary["outcome"], evidence) != (CASES[name], None, None):
                fail(f"{name}: {summary['conclusion']}, outcome {summary['outcome']}, evidence {evidence}")
            print(f"{name}: {summary['conclusion']}")
            continue
        if summary["outcome"] != "APPLIED":
            fail(f"{name}: the executor reported {summary['outcome']}")
        if state == "verifying":
            if summary["conclusion"] is not None:
                fail(f"{name}: a conclusion before the verification")
            continue
        if summary["conclusion"] != CASES[name]:
            fail(f"{name}: {summary['conclusion']} instead of {CASES[name]}: {evidence}")
        given = evidence.get("stillGivenBy", [])
        if ([g for g in given if g.startswith("ClusterRoleBinding ")] != [f"ClusterRoleBinding {name}"]) == (name in ("idv-rem-second", "idv-rem-part")):
            fail(f"{name}: the evidence names {given}")
        print(f"{name}: {summary['conclusion']} ({', '.join(f'{k} {v}' for k, v in evidence['conditions'].items())}; still given by {given or 'nothing known'})")
    if state == "verifying":
        print("every outcome is APPLIED, and none of them is taken for a result")


def changes(operations: str, state: str) -> None:
    proposed, token = json.loads(Path(operations).read_text()), People().console_token()
    status, answer = core(token, "GET", "/api/v1/admin/governance/changes?limit=200")
    if status != 200 or answer["evaluation"]["clustersNotEvaluable"] or answer["next"]:
        fail(f"the observed changes: {status} {answer.get('error')} {answer.get('evaluation')}")
    keep(state, {"changes": answer})
    last = answer["evaluation"]["sequence"]
    found = sorted((c["name"], c["change"], c["path"]["verdict"], c["path"]["reason"], c["path"]["operation"])
                   for c in answer["changes"] if c["evaluation"] == last)
    if state == "by-hand":
        expected = [(KEPT, "CLOSED_ABSENT", "OUTSIDE_REMEDIATION", "deleted-and-the-operation-was-never-attempted", proposed[KEPT]["operation"])]
    else:
        expected = [(n, "CLOSED_ABSENT", "THROUGH_REMEDIATION", "deleted-by-the-executor", proposed[n]["operation"]) for n in DELETED]
        expected.append(("idv-rem-again", "OPENED", "OUTSIDE_REMEDIATION", "created-or-changed", None))
    if found != sorted(expected, key=lambda c: c[:4]):
        fail(f"the observed changes are {found}")
    for name, change, verdict, reason, _ in found:
        print(f"{name}: {change}, {verdict} ({reason})")


if __name__ == "__main__":
    commands = {"scenario": (scenario, 4), "propose": (propose, 2), "approve": (approve, 1), "check": (check, 2), "changes": (changes, 2)}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or len(sys.argv) - 2 != commands[sys.argv[1]][1]:
        sys.exit(__doc__)
    commands[sys.argv[1]][0](*sys.argv[2:])
