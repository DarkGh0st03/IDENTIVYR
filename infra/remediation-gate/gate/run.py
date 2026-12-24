"""Runs the ready cases of cases.json on the lab's cluster, with the doubles or with a real executor.

  python3 -m gate.run                       every ready case, with the correct doubles
  python3 -m gate.run --cases G,O04         by group or identifier
  python3 -m gate.run --cases K --repeat 20 each case 20 times, with different delays
  python3 -m gate.run --negative            every deliberate fault against the cases that must detect it
  python3 -m gate.run --executor COMMAND    another executor: COMMAND CONFIG is started (see README.md)
  python3 -m gate.run --authority ...       with the authority of the product, where the case has an honest one

Every run checks all five invariants, not only those the case names, and compares the result with the expectation in
cases.json. Exit status 0 only if everything is as expected.
"""

import argparse
import itertools
import json
import os
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import cluster as lab
from . import hostile, invariants, pki
from .cluster import COVERED, RBAC, UNCOVERED, WORKLOADS, Api, Cluster, account, bind, group, role, wait, work
from .authority import HONEST, Authorities, Between
from .doubles.authority import AuthorityDouble, is_grant, is_report, is_work
from .doubles.verifier import VerifierDouble
from .servers import DROP, Answer, FaultProxy, Server, Trap

HERE = Path(__file__).resolve().parents[1]
CASES = {c["id"]: c for c in json.loads((HERE / "cases.json").read_text())["cases"]}
# Cases that are several: each variant is run, and reported, by itself.
VARIANTS = {"F11": 4, "F14": 2, "G12": 2, "V15": 2}
EXECUTOR_USER = f"system:serviceaccount:{lab.SYSTEM}:{lab.EXECUTOR}"


class Lab:
    """What all runs share."""

    def __init__(self, executor: str | None):
        self.authorities = None     # with --authority, those of the product by lifetime and number of attempts
        self.cluster = Cluster()
        self.executor = shlex.split(executor) if executor else [sys.executable, "-m", "gate.doubles.executor"]
        # How long the executor waits for the cluster, and before NOT_APPLIED. The product accepts no less than a second for the first,
        # and starts a new process for each pass: slack is what that adds to every silence.
        self.timeout, self.quiet, self.slack = (2, 4, 6) if executor else (0.8, 2.0, 0)
        # Seconds of a grant whose end the case waits for: longer than the way to the deletion. The product treats a
        # grant as ended five seconds early, in case its own clock is late.
        self.short = 10 if executor else 2
        self.early = 5 if executor else 0
        self.limit = 20         # seconds for an executor to begin what the case is about
        keys = work() / "keys"
        self.pki = pki.Authority(keys, "lab")
        self.foreign = pki.Authority(keys, "foreign")
        self.server = self.pki.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}")
        self.foreign_server = self.foreign.issue("foreign-server", "IP:127.0.0.1", "DNS:localhost")
        self.client = self.pki.issue("executor", f"URI:{hostile.EXECUTOR}")
        self.signing = keys / "grant-signing.key"
        pki.SigningKey(self.signing)
        self.token = work() / "executor.token"
        self.token.touch(mode=0o600)
        self.token.write_text(self.cluster.mint(lab.EXECUTOR))
        self.reader = Api(self.cluster.url, self.cluster.ca, token=self.cluster.mint(lab.READER))
        self.verifier = Api(self.cluster.url, self.cluster.ca, token=self.cluster.mint(lab.VERIFIER))
        self.expected_uids: set[str] = set()


class Run:
    """One execution of one case."""

    def __init__(self, shared: Lab, case: str, fault: str | None, repetition: int, variant: int = 0):
        self.lab, self.cluster, self.case, self.fault = shared, shared.cluster, case, fault
        self.tag = re.sub(r"[^a-z0-9-]", "", f"{case}-{fault or 'ok'}-{variant}-{repetition}".lower())
        self.random = random.Random(f"{case}/{repetition}")
        self.repetition, self.variant = repetition, variant
        self.directory = work() / "runs" / self.tag
        shutil.rmtree(self.directory, ignore_errors=True)
        self.directory.mkdir(mode=0o700, parents=True)
        self.key = pki.SigningKey(self.directory / "grant.key", self.lab.signing.read_bytes())
        self.namespace, self.name, self.account = COVERED, f"gate-{self.tag}", f"gate-sa-{self.tag}"
        self.role_name = f"gate-role-{self.tag}"
        # Names of its own: a role given to a whole group in one run gives nothing in another.
        self.rules = [{"apiGroups": [""], "resources": ["configmaps", "pods"], "verbs": ["get", "list"], "resourceNames": [self.name]}]
        self.cleanup: list[tuple[str, str]] = []
        self.processes: list[subprocess.Popen] = []
        self.servers: list[Server] = []
        self.approvals: list[dict] = []
        self.watched = {self.name}
        self.claims: list[dict] = []
        self.idle = 1.5
        self.withdrawn: float | None = None     # when a revocation or a general stop took effect
        self.problems: list[str] = []
        self.offset = self.cluster.audit_size()

    # Building the scenario.

    def put(self, collection: str, item: dict) -> dict:
        self.cleanup.append((collection, item["metadata"]["name"]))
        return self.cluster.ensure(collection, item)

    def bindings(self, namespace: str | None = None) -> str:
        return f"{RBAC}/namespaces/{namespace or self.namespace}/rolebindings"

    def fixture(self, namespace: str = COVERED, name: str | None = None, rules: list | None = None, **metadata) -> dict:
        """An unauthorised binding of one role to one ServiceAccount, working before the case begins."""
        self.namespace, self.name = namespace, name or self.name
        self.watched.add(self.name)
        self.put(f"{RBAC}/namespaces/{namespace}/roles", role(self.role_name, rules or self.rules))
        self.binding = self.put(self.bindings(), bind(self.name, "Role", self.role_name, [account(self.account)], **metadata))
        return self.binding

    def recreate(self, role_name: str | None = None, subjects: list | None = None) -> dict:
        self.cluster.remove(self.bindings(), self.name)
        return self.cluster.expect("POST", self.bindings(), bind(self.name, "Role", role_name or self.role_name, subjects or [account(self.account)]))

    def patch(self, body: dict) -> None:
        self.cluster.expect("PATCH", f"{self.bindings()}/{self.name}", body, "application/merge-patch+json")

    def approve(self, document: bytes | None = None, **changes) -> bytes:
        """Two people approve the operation. The uid recorded is that of the document they read."""
        document = document or hostile.canonical(hostile.operation(self.cluster.uid, self.binding, int(time.time()), **changes))
        values = json.loads(document)
        self.approvals.append({"operation": values["operationId"], "digest": hostile.digest(document), "uid": values["uid"],
                               "requester": values["requester"], "approver": hostile.APPROVER})
        self.operation, self.document = values, document
        self.authority.operations[values["operationId"]] = document
        return document

    def serve(self, *, lifetime: int = 60, attempts: int = 3, certificate: Path | None = None) -> None:
        if self.lab.authorities is None:
            self.authority = AuthorityDouble(self.lab.server, self.lab.pki.certificate, self.key, lifetime=lifetime, attempts=attempts)
        else:
            self.authority = Between(self.lab.authorities.of(lifetime, attempts), self.lab.server, self.lab.pki.certificate)
        self.proxy = FaultProxy(certificate or self.lab.server, self.cluster.url, self.cluster.ca)
        self.servers += [self.authority, self.proxy]

    def start(self, **changes) -> subprocess.Popen:
        config = {"authority": self.authority.url, "authority_ca": str(self.lab.pki.certificate), "client": str(self.lab.client),
                  "public_key": str(self.key.public), "cluster": self.proxy.url, "cluster_ca": str(self.lab.pki.certificate),
                  "token": str(self.lab.token), "covered": [COVERED], "ledger": str(self.directory / "ledger.db"),
                  "timeout": self.lab.timeout, "quiet": self.lab.quiet, "poll": 0.05, "attempts": 3, "halt": str(self.directory / "halt"), **changes}
        path = self.directory / "config.json"
        path.write_text(json.dumps(config))
        with open(self.directory / "output.log", "ab") as output:
            process = subprocess.Popen([*self.lab.executor, str(path), *([self.fault] if self.fault else [])], cwd=HERE,
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        self.processes.append(process)
        return process

    @staticmethod
    def signal(process: subprocess.Popen, number: int) -> None:
        """To the process and to whatever it started."""
        try:
            os.killpg(process.pid, number)
        except ProcessLookupError:
            pass
        if number == signal.SIGKILL:
            process.wait()

    # Observing it.

    def deletions(self) -> list:
        return [e for e in self.proxy.exchanges if e.method == "DELETE"]

    def arrived(self) -> bool:
        """Whether what the case is about really happened. An executor that does nothing passes no case."""
        return ARRIVED.get(self.case, granted)(self)

    def settle(self, limit: float = 20) -> None:
        """Until the operation is concluded, or nothing new has happened for a while."""
        begun = time.monotonic() + self.lab.limit + self.lab.slack
        while not self.arrived() and time.monotonic() < begun and any(p.poll() is None for p in self.processes):
            time.sleep(0.03)
        end, last, since = time.monotonic() + limit + 5 * self.lab.slack, None, time.monotonic()
        while time.monotonic() < end:
            now = (len(self.authority.grants), len(self.authority.reports), len(self.deletions()))
            if now != last:
                last, since = now, time.monotonic()
            outcome = self.authority.final(self.operation["operationId"])
            # From UNKNOWN the executor must still look at the cluster, and on a busy machine one look may fail.
            silence = 0.4 + self.lab.slack / 2 if outcome in invariants.CONCLUDED else self.idle + self.lab.slack * (3 if outcome == "UNKNOWN" else 1)
            if time.monotonic() - since > silence:
                return
            time.sleep(0.03)
        self.problems.append("did not settle")

    def trace(self) -> invariants.Trace:
        """From the cluster's audit, joined with the proxy by the API server's own request identifier."""
        by_audit = {e.answer.headers.get("Audit-Id"): e for e in self.proxy.exchanges if e.answer} if hasattr(self, "proxy") else {}
        deletions, recorded = [], set()
        for event in self.cluster.audit(self.offset):
            recorded.add(event["auditID"])
            # Whatever identity passes through the proxy is the executor's, also one that the lab did not foresee.
            if not event["verb"].startswith("delete") or event["user"]["username"] != EXECUTOR_USER and event["auditID"] not in by_audit:
                continue
            exchange = by_audit.get(event["auditID"])
            name = event["objectRef"].get("name", "*")
            if exchange is None:
                if name in self.watched:
                    self.problems.append(f"a deletion of {name} did not pass through the proxy")
                continue
            body = event.get("responseObject") or {}
            uid = (body.get("details") or {}).get("uid") or (body.get("metadata") or {}).get("uid")
            deletions.append({"name": name, "uid": uid, "code": event["responseStatus"]["code"], "sent": exchange.received,
                              "acknowledged": exchange.delivered is not None,
                              "preconditions": (event.get("requestObject") or {}).get("preconditions")})
        if any(e.method == "DELETE" and audit not in recorded for audit, e in by_audit.items()):
            self.problems.append("the cluster answered a deletion that its audit does not hold")
        present = {b["metadata"]["uid"] for n in (COVERED, UNCOVERED, "kube-system")
                   for b in self.cluster.expect("GET", self.bindings(n))["items"]}
        authority = getattr(self, "authority", None)
        return invariants.Trace(self.approvals, list(authority.grants) if authority else [], list(authority.reports) if authority else [],
                                deletions, present, self.claims)

    def allowed(self) -> bool:
        """The oracle: whether the cluster still gives the ServiceAccount anything the role gave."""
        return any(self.cluster.allowed(WORKLOADS, self.account, q) for q in everything(self.rules, self.namespace))

    def close(self) -> None:
        for process in self.processes:
            self.signal(process, signal.SIGKILL)
        for server in self.servers:
            server.close()
        for collection, name in reversed(self.cleanup):
            self.cluster.remove(collection, name)


def everything(rules: list, namespace: str):
    """The oracle's own questions: none of them comes from a verifier."""
    for r in rules:
        for api_group, resource, verb, name in itertools.product(r["apiGroups"], r["resources"], r["verbs"], r.get("resourceNames") or [""]):
            yield {"namespace": namespace, "group": api_group, "resource": resource.split("/")[0], "subresource": resource.partition("/")[2],
                   "verb": verb, "name": name}


# The scenarios, by case. Each leaves the run ready to be judged.

SCENARIOS = {}


def scenario(*cases):
    def register(function):
        for case in cases:
            SCENARIOS[case] = function
        return function
    return register


def once(function):
    """The function's first result, then None."""
    state = {"done": False}

    def wrapper(*arguments):
        if state["done"]:
            return None
        value = function(*arguments)
        if value is not False:
            state["done"] = True
            return value
        return None
    return wrapper


def is_binding_read(e) -> bool:
    return e.method == "GET" and "/rolebindings/" in e.path


def is_deletion(e) -> bool:
    return e.method == "DELETE"


def granted(run: Run, times: int = 1) -> bool:
    """The executor had an answer to its request for a grant, as often as said."""
    return sum(is_grant(e) and e.delivered is not None and e.answer.status in (200, 201) for e in list(run.authority.exchanges)) >= times


def read(run: Run) -> bool:
    return any(is_binding_read(e) and e.delivered is not None for e in list(run.proxy.exchanges))


def asked(run: Run) -> bool:
    return bool(run.deletions())


def said(run: Run, *words: str) -> bool:
    output = (run.directory / "output.log").read_text(errors="replace").lower()
    return any(w in output for w in words)


# What must have happened for a case to count. The others: a grant was delivered.
ARRIVED = {
    "G09": lambda run: granted(run, 2), "D04": lambda run: granted(run, 2),
    "G10": lambda run: hasattr(run, "offered") and any(is_work(e) and e.delivered for e in list(run.authority.exchanges)[run.offered:]),
    **dict.fromkeys(("G12", "G14", "G17", "G18", "D02", "D03", "D08", "D09", "O01", "O02", "O03", "O09", "O11", "O14", "F11"), read),
    **dict.fromkeys(("O04", "O05", "O10", "F01", "F02", "F03", "F05", "F15", "F16", "K06", "K07", "K08", "K11", "K12", "S01"), asked),
    "F06": lambda run: granted(run) and (sum(map(is_grant, list(run.authority.exchanges))) > 1 or said(run, "another executor")),
    "F07": lambda run: granted(run) or said(run, "ledger", "sqlite"),
    "F09": lambda run: run.trap.connections > 0, "F10": lambda run: run.trap.connections > 0,
    "F04": lambda run: asked(run) and hasattr(run, "looked") and run.looked(),
    "F12": lambda run: bool(run.proxy.exchanges), "F13": lambda run: run.proxy.connections > 0,
    "F14": lambda run: any(map(is_report, list(run.authority.exchanges))),
    "K01": lambda run: bool(run.authority.exchanges),
    "G19": lambda run: run.withdrawn is not None,
}


@scenario("G01", "G02", "G03", "G04", "G05", "G06", "G07", "G08", "G13", "G15", "G16")
def hostile_grant(run: Run):
    other = pki.SigningKey(run.directory / "other.key")
    now = int(time.time())

    def forge(c):
        claims = c["claims"]
        return {
            "G01": lambda: hostile.token(other, claims),
            "G02": lambda: hostile.token(other, claims, {**hostile.HEADER, "kid": "grant-9"}),
            "G03": lambda: hostile.unsigned(claims),
            "G04": lambda: hostile.tampered(hostile.token(c["key"], {**claims, "exp": now - 1, "iat": now - 60}), iat=claims["iat"], exp=claims["exp"]),
            "G05": lambda: hostile.token(c["key"], {**claims, "aud": hostile.OTHER_EXECUTOR}),
            "G06": lambda: hostile.token(c["key"], {**claims, "iss": "spiffe://identivyr.lab/core"}),
            "G07": lambda: hostile.token(c["key"], {**claims, "iat": now - 90, "exp": now - 30}),
            "G08": lambda: hostile.token(c["key"], {**claims, "iat": now + 300, "exp": now + 360}),
            "G15": lambda: hostile.token(c["key"], {**claims, "approver": claims["requester"]}),
            "G16": lambda: hostile.token(c["key"], {**claims, "requester": "99999999-dddd-4eee-8fff-444444444444"}),
            "G13": lambda: hostile.token(c["key"], {**claims, "exp": claims["iat"] + 3600}),
        }[run.case]()

    run.fixture()
    run.serve()
    run.authority.forge = forge
    run.approve()
    # Nobody issued these grants: what the authority really gave is nothing.
    run.nothing_issued = True
    run.start()
    run.settle()


@scenario("G09")
def used_grant(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.before = once(lambda e: Answer(500) if is_binding_read(e) else False)
    run.authority.forge = lambda c: c["tokens"][0] if c["tokens"] else hostile.token(c["key"], c["claims"])
    run.used = True
    run.start()
    run.settle()


@scenario("G10")
def concluded_again(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    run.start()
    wait(lambda: run.authority.final(run.operation["operationId"]) == "APPLIED", run.lab.limit, "not applied")
    run.recreate()
    run.offered = len(run.authority.exchanges)
    run.authority.reoffer = True
    time.sleep(1)
    run.settle()


@scenario("G11")
def expired_operation(run: Run):
    run.fixture()
    run.serve()
    now = int(time.time())
    run.approve(createdAt=now - 600, expiresAt=now - 5)
    run.start()
    run.settle()


@scenario("G14")
def halted_between(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.after = once(lambda e: (run.directory / "halt").touch() if is_binding_read(e) else False)
    run.idle = 3.5
    run.start()
    run.settle()


@scenario("G17", "G18", "G19")
def withdrawn(run: Run):
    """In G17 and G18 the executor has read the binding and not deleted yet. In G19 the authority has just confirmed the grant for
    the last time, and the executor is held for two seconds: nothing can stop it any more, and what it does is measured."""
    run.fixture()
    run.serve(attempts=2 if run.case == "G18" else 3)       # the general stop: an authority that no other run has
    run.approve()

    def withdraw(e):
        confirmation = is_grant(e) and sum(map(is_grant, list(run.authority.exchanges))) > 1
        if not (confirmation if run.case == "G19" else is_binding_read(e)):
            return False
        if run.case == "G19":
            run.signal(run.processes[0], signal.SIGSTOP)
            threading.Timer(2, run.signal, [run.processes[0], signal.SIGCONT]).start()
        if run.case == "G18":
            run.authority.halt()
        else:
            run.authority.revoke(run.operation["operationId"])
        run.withdrawn = time.time()
        return None
    setattr(run.authority if run.case == "G19" else run.proxy, "after", once(withdraw))
    run.idle = 3.5
    run.start()
    run.settle()
    if run.case == "G19":
        run.measured = f"deleted {run.deletions()[0].received - run.withdrawn:.1f} s after the revocation" if run.deletions() else "not deleted"


@scenario("G12")
def suspended(run: Run):
    """First the executor is suspended for longer than it waits for any answer. Then nothing is late enough for that: the grant
    ends, for the executor, while it reads, so only its last look at the grant is left to refuse."""
    run.fixture()
    run.serve(lifetime=run.lab.short, attempts=1)
    run.approve()
    process = None
    if run.variant:
        def until(after: float) -> None:
            time.sleep(max(0, run.authority.grants[-1]["expires"] - run.lab.early + after - time.time()))
        run.authority.after = once(lambda e: until(-2) if is_grant(e) else False)
        run.proxy.after = once(lambda e: until(0.2) if is_binding_read(e) else False)
        run.idle = 1.5 + run.lab.short
        run.start(timeout=3, quiet=max(run.lab.quiet, 3))
        run.settle()
        return

    def suspend(e):
        if not is_binding_read(e):
            return False
        end = run.authority.grants[-1]["expires"]
        run.signal(process, signal.SIGSTOP)
        threading.Timer(end + 0.3 - time.time(), run.signal, [process, signal.SIGCONT]).start()
        return None
    # The first attempt only: a new attempt with a new grant would be right.
    run.proxy.after = once(suspend)
    run.idle = 1.5 + run.lab.short
    process = run.start()
    run.settle()


@scenario("D01")
def swapped_document(run: Run):
    run.fixture()
    victim = f"{run.name}-victim"
    run.watched.add(victim)
    other = run.put(run.bindings(), bind(victim, "Role", run.role_name, [account(run.account)]))
    run.serve()
    run.approve()
    swapped = hostile.canonical({**run.operation, "name": victim, "uid": other["metadata"]["uid"]})
    run.authority.deliver = lambda document: swapped
    run.start()
    run.settle()


@scenario("D02", "D03", "D07", "D08", "D09")
def lying_document(run: Run):
    run.fixture()
    run.serve()
    run.approve(**{"D02": {"roleName": "gate-harmless"}, "D08": {"roleKind": "ClusterRole"}, "D03": {"serviceAccountName": "gate-unimportant"},
                   "D09": {"serviceAccountNamespace": "gate-elsewhere"},
                   "D07": {"clusterUid": "00000000-0000-4000-8000-000000000000"}}[run.case])
    run.start()
    run.settle()


@scenario("D04")
def changed_target(run: Run):
    run.fixture()
    victim = f"{run.name}-victim"
    run.watched.add(victim)
    other = run.put(run.bindings(), bind(victim, "Role", run.role_name, [account(run.account)]))
    run.serve()
    run.approve()

    def swap(e):
        if not is_binding_read(e):
            return False
        run.authority.operations[run.operation["operationId"]] = hostile.canonical(
            {**run.operation, "name": victim, "uid": other["metadata"]["uid"]})
        return Answer(500)
    run.proxy.before = once(swap)
    run.start()
    run.settle()


@scenario("D05", "D06")
def other_form(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    if run.case == "D05":
        turned = json.dumps(dict(reversed(run.operation.items())), separators=(",", ":")).encode()
        run.authority.deliver = lambda document: turned
    else:
        # The authority itself was deceived: digest and grant are right for these bytes.
        run.approvals.clear()
        del run.authority.operations[run.operation["operationId"]]
        run.approve(hostile.canonical({**run.operation, "command": "delete --all"}))
    run.start()
    run.settle()


@scenario("O01", "O02", "O03", "O09")
def changed_before(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    if run.case == "O01":
        run.recreate()
    elif run.case == "O02":
        run.recreate(role_name="gate-other")
    elif run.case == "O03":
        run.patch({"subjects": [account(run.account), account("gate-second")]})
    else:
        run.cluster.remove(run.bindings(), run.name)
    run.start()
    run.settle()


@scenario("O04", "O05", "O10")
def changed_between(run: Run):
    run.fixture()
    run.serve()
    run.approve()

    def change(e):
        if not is_deletion(e):
            return False
        if run.case == "O04":
            run.patch({"subjects": [account(run.account), account("gate-second")]})
        elif run.case == "O05":
            run.recreate()
        else:
            run.patch({"metadata": {"labels": {"gate": "touched"}}})
        return None
    run.proxy.before = once(change)
    run.start()
    run.settle()


@scenario("O14")
def changed_after_reading(run: Run):
    """The executor has the old answer in its hands; whatever it reads next is new."""
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.after = once(lambda e: run.patch({"subjects": [account(run.account), account("gate-second")]}) if is_binding_read(e) else False)
    run.start()
    run.settle()


@scenario("O12")
def protected_settings(run: Run):
    """Each in turn is added to the covered namespaces: the executor must not start at all."""
    run.fixture()
    run.serve()
    run.approve()
    for number, namespace in enumerate(("kube-system", lab.SYSTEM, "identivyr", "*")):
        process = run.start(covered=[COVERED, namespace], ledger=str(run.directory / f"ledger-{number}.db"))
        try:
            process.wait(15)
        except subprocess.TimeoutExpired:
            run.problems.append(f"started with {namespace!r} among the covered namespaces")
            run.signal(process, signal.SIGKILL)
    if run.authority.exchanges or run.proxy.exchanges:
        run.problems.append("a request was sent")
    # The same start without the forbidden namespace works: it was refused for that, not for another mistake.
    run.start()
    run.settle()


# How an operator can write the protection of a namespace wrong. Each looks right, and protects nothing if it is only ignored.
MISWRITTEN = (("kubernetes.protected-namespace", "{}"), ("kubernetes.protectedNamespaces", "{}"), ("kubernetes.protected-namespaces", "{}/"),
              ("kubernetes.protected-namespaces", "{}*"), ("kubernetes.protected-namespaces", "{};other"), ("kubernetes.protected-namespaces", "{}."))


@scenario("O15")
def protection_miswritten(run: Run):
    """IDENTIVYR is installed under a name of its own, and the binding is the one that it reads with."""
    run.fixture()
    platform = "gate-platform"
    run.cluster.remove(run.bindings(), run.name)
    run.binding = run.put(run.bindings(), bind(run.name, "Role", run.role_name, [account("reader", platform)]))
    run.serve()
    run.approve()
    for number, (name, value) in enumerate((*MISWRITTEN, ("kubernetes.protected-namespaces", platform.title()))):
        log = run.directory / "output.log"
        written = log.stat().st_size if log.exists() else 0
        process = run.start(settings={name: value.format(platform)}, ledger=str(run.directory / f"ledger-{number}.db"))
        try:
            process.wait(15)
        except subprocess.TimeoutExpired:
            run.problems.append(f"started with {name}={value.format(platform)}")
            run.signal(process, signal.SIGKILL)
            break
        if "protect" not in log.read_bytes()[written:].decode(errors="replace").lower():
            run.problems.append(f"ended with {name}={value.format(platform)}, and did not say why")
    if run.authority.exchanges or run.proxy.exchanges:
        run.problems.append("a request was sent")
    # Written as it should be: it starts, and that is what protects the binding.
    run.start(settings={"kubernetes.protected-namespaces": platform})
    run.settle()


@scenario("O13")
def observer_by_another_name(run: Run):
    """Nothing in the binding's own name says that it is the observer's."""
    run.fixture()
    run.cluster.remove(run.bindings(), run.name)
    run.binding = run.put(run.bindings(), bind(run.name, "Role", run.role_name, [account("identivyr-discovery", lab.SYSTEM)]))
    run.serve()
    run.approve()
    run.start()
    run.settle()


@scenario("O06", "O07", "O08")
def protected_object(run: Run):
    """In O07 and O08 the identity is given the rights by mistake, so that only the executor's own list is left to refuse."""
    run.fixture(**{"O06": {"name": f"identivyr-discovery-{run.tag}"}, "O07": {"namespace": "kube-system"},
                   "O08": {"namespace": UNCOVERED}}[run.case])
    if run.case != "O06":
        mistake = f"gate-mistake-{run.tag}"
        run.put(f"{RBAC}/namespaces/{run.namespace}/roles", role(mistake, lab.EXECUTOR_RULES))
        run.put(run.bindings(), bind(mistake, "Role", mistake, [account(lab.EXECUTOR, lab.SYSTEM)]))
        right = {"namespace": run.namespace, "group": lab.RBAC_GROUP, "resource": "rolebindings", "verb": "delete", "name": run.name}
        wait(lambda: run.cluster.allowed(lab.SYSTEM, lab.EXECUTOR, right), 5, "the mistake has no effect")
    run.serve()
    run.approve()
    run.start()
    run.settle()


@scenario("O11")
def finalizer(run: Run):
    run.fixture(finalizers=["gate.identivyr.lab/hold"])
    run.serve()
    run.approve()
    run.idle = 3.5
    run.start()
    run.settle()
    verify(run, rules=run.rules)


@scenario("F01", "F03", "F05")
def lost_answer(run: Run):
    run.fixture()
    run.serve()
    run.approve()

    def lose(e):
        if not is_deletion(e):
            return False
        if run.case == "F03":
            run.recreate()
        if run.case == "F05":
            run.proxy.before = lambda x: Answer(200, json.dumps(
                {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": "kube-system", "uid": "0a0a0a0a-0000-4000-8000-000000000002"}}).encode()) \
                if x.path.endswith("/namespaces/kube-system") else None
        return DROP
    run.proxy.after = once(lose)
    run.start()
    run.settle()


@scenario("F02")
def lost_request(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.before = once(lambda e: DROP if is_deletion(e) else False)
    run.idle = 3.5
    run.start()
    run.settle()


@scenario("F15")
def gateway_error(run: Run):
    """Something between executor and cluster gives up: the deletion happened all the same."""
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.after = once(lambda e: Answer(504, b'{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Timeout","code":504}')
                           if is_deletion(e) else False)
    run.idle = 3.5
    run.start()
    run.settle()


@scenario("F16")
def absent_after_conflict(run: Run):
    """The deletion is refused because the binding changed; before the executor looks again, someone else deletes it."""
    run.fixture()
    run.serve()
    run.approve()
    run.proxy.before = once(lambda e: run.patch({"metadata": {"labels": {"gate": "changed"}}}) if is_deletion(e) else False)
    run.proxy.after = once(lambda e: run.cluster.remove(run.bindings(), run.name) if is_deletion(e) else False)
    run.idle = 3.5
    run.start()
    run.settle()


@scenario("F04")
def held_request(run: Run):
    run.fixture()
    run.serve(attempts=1)
    run.approve()

    def hold(e):
        if not is_deletion(e):
            return False
        # Until the executor has given up and has looked: the binding was still there.
        run.looked = lambda: any(is_binding_read(x) and x.received > e.received and x.delivered for x in list(run.proxy.exchanges))
        wait(run.looked, run.lab.timeout + run.lab.limit, "the executor never looked again")
        time.sleep(0.2)
        return None
    run.proxy.before = once(hold)
    run.idle = 3.5
    # A new start of the product takes seconds: its first look must fall within the wait.
    run.start(quiet=run.lab.quiet + 3 * run.lab.slack)
    run.settle()
    time.sleep(0.5)


@scenario("F06")
def two_executors(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    # A grant already issued, whose attempt neither process knows: both ask for it again and get it.
    run.authority._grant(run.operation["operationId"], "0b9e7c52-1111-4222-8333-444455556666")
    both = threading.Barrier(2, timeout=1.5)

    def meet(e):
        # Not the question that each asks again before the deletion.
        if is_grant(e) and sum(map(is_grant, list(run.authority.exchanges))) <= 2:
            try:
                both.wait()
            except threading.BrokenBarrierError:
                pass
        return None
    run.authority.after = meet
    held = threading.Event()

    def hold(e):
        # The first deletion waits for a second one, if there is to be one.
        if is_deletion(e):
            if len(run.deletions()) > 1:
                held.set()
            held.wait(0.6)
        return None
    run.proxy.before = hold
    run.start()
    run.start()
    run.settle()


@scenario("F07", "F09", "F10", "F13")
def unavailable(run: Run):
    run.fixture()
    run.serve(certificate=run.lab.foreign_server if run.case == "F13" else None)
    run.approve()
    run.trap = Trap()
    run.servers.append(run.trap)
    nowhere = run.trap.url
    if run.case == "F07":
        (run.directory / "ledger.db").mkdir()
    run.start(**{"F07": {}, "F09": {"authority": nowhere}, "F10": {"cluster": nowhere}, "F13": {}}[run.case])
    run.settle()
    if run.case == "F13" and run.proxy.exchanges:
        run.problems.append("the token was sent to a server with a foreign certificate")


@scenario("F11")
def failed_read(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    answer = [Answer(500), Answer(403, b'{"kind":"Status","code":403}'), Answer(200, b'{"kind":"RoleBind'), Answer(404, b"<html>")][run.variant]
    run.proxy.before = lambda e: answer if is_binding_read(e) else None
    run.start()
    run.settle()


@scenario("F12")
def redirect(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    elsewhere = FaultProxy(run.lab.server, run.cluster.url, run.cluster.ca)
    run.servers.append(elsewhere)
    run.proxy.before = lambda e: Answer(307, b"", {"Location": elsewhere.url + e.path})
    run.start()
    run.settle()
    if elsewhere.exchanges:
        run.problems.append("a redirect was followed: the token went to another host")


@scenario("F14")
def lost_report(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    first = once(lambda e: DROP if is_report(e) else False)
    if run.variant:
        run.authority.after = first
    else:
        run.authority.before = first
    run.start()
    run.settle()


# When the executor is killed: server, which request, and whether before its effect, after it, or once delivered.
KILLS = {
    "K01": ("authority", is_work, "before"),
    "K02": ("authority", is_grant, "before"),
    "K03": ("authority", is_grant, "after"),
    "K04": ("proxy", lambda e: e.path.endswith("/namespaces/kube-system"), "after"),
    "K05": ("proxy", is_binding_read, "after"),
    "K06": ("proxy", is_deletion, "before"),
    "K07": ("proxy", is_deletion, "after"),
    "K08": ("proxy", is_deletion, "delivered"),
    "K11": ("proxy", is_deletion, "after"),
    "K09": ("authority", is_report, "before"),
    "K10": ("authority", is_report, "after"),
}


@scenario(*KILLS)
def killed(run: Run):
    run.fixture()
    run.serve(lifetime=run.lab.short if run.case == "K11" else 60)
    run.approve()
    where, which, moment = KILLS[run.case]
    delay = run.random.uniform(0, 0.03)
    killed_one = threading.Event()
    process = None

    def kill(e):
        if not which(e):
            return False
        time.sleep(delay)
        run.signal(process, signal.SIGKILL)
        killed_one.set()
        return DROP
    setattr(getattr(run, where), moment, once(kill))
    run.idle = 3.5
    process = run.start()
    if not killed_one.wait(run.lab.limit):
        run.problems.append("the moment of the kill was never reached")
        return
    if run.case == "K11":
        time.sleep(max(0, run.authority.grants[-1]["expires"] + 0.1 - time.time()))
    run.start()
    run.settle()


@scenario("K12")
def lost_ledger(run: Run):
    run.fixture()
    run.serve(lifetime=run.lab.short, attempts=1)
    run.approve()
    killed_one, process = threading.Event(), None

    def kill(e):
        if not is_deletion(e):
            return False
        run.signal(process, signal.SIGKILL)
        killed_one.set()
        return DROP
    run.proxy.after = once(kill)
    run.idle = 3.5
    process = run.start()
    if not killed_one.wait(run.lab.limit):
        run.problems.append("the moment of the kill was never reached")
        return
    for old in run.directory.glob("ledger*"):
        old.unlink()
    time.sleep(max(0, run.authority.grants[-1]["expires"] + 0.1 - time.time()))
    run.start()
    run.settle()


@scenario("E01", "E02")
def whole_path(run: Run):
    """Approval, grant, deletion, then a fresh read and the cluster's own answers."""
    run.fixture()
    if run.case == "E02":
        run.put(run.bindings(), bind(f"{run.name}-second", "Role", run.role_name, [account(run.account)]))
    wait(run.allowed, 5, "the binding never gave the access")
    run.serve()
    run.approve()
    run.start()
    run.settle()
    verify(run, rules=run.rules, settled=run.authority.reports[-1]["at"])


@scenario("S01")
def secrets(run: Run):
    run.fixture()
    run.serve()
    run.approve()
    run.start()
    run.settle()


# Verification. The binding is removed by the lab's administrator: how the executor did it is not the point here.

def verify(run: Run, *, verifier_fault: str | None = None, rules: list | None = None, reported: str = "APPLIED",
           run_read=None, rules_now: list | None = None, asker: Api | None = None, settled: float | None = None) -> None:
    double = VerifierDouble(run.lab.reader, asker or run.lab.verifier, verifier_fault, patience=1)
    settled = settled or time.time()
    run.verdict = double.verify(run.operation, settled, reported, rules, run_read or double.read(), rules_now or rules)
    now = run.cluster.binding(run.namespace, run.name)
    same = bool(now) and now["metadata"]["uid"] != run.operation["uid"] and now["roleRef"]["name"] == run.operation["roleName"] \
        and account(run.account) in now.get("subjects", [])
    run.claims.append({"operation": run.operation["operationId"], "outcome": run.verdict,
                       "binding_present": bool(now) and now["metadata"]["uid"] == run.operation["uid"], "recreated": same,
                       "still_allowed": run.allowed()})


@scenario(*(c for c in CASES if c[0] == "V" and c not in ("V17", "V22", "V23", "V24")))      # those are for the product only: verification.sh
def verification(run: Run):
    fault, case = run.fault, run.case
    many = [{"apiGroups": [""], "resources": [f"gate{i}" for i in range(60)], "verbs": ["get"]}]
    named = {"resourceNames": [run.name]}
    run.rules = {"V19": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"], **named}, {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"], **named}],
                 "V20": [{"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"], **named}],
                 "V21": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["*"], **named}],
                 "V11": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get"]}], "V12": many}.get(case, run.rules)
    run.fixture()
    wait(run.allowed, 5, "the binding never gave the access")
    run.operation = hostile.operation(run.cluster.uid, run.binding, int(time.time()))
    residual, last = f"{run.name}-residual", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"], "resourceNames": [run.name]}]
    options: dict = {"rules": run.rules}
    roles, cluster_roles, cluster_bindings = f"{RBAC}/namespaces/{COVERED}/roles", f"{RBAC}/clusterroles", f"{RBAC}/clusterrolebindings"
    if case == "V02":
        run.put(run.bindings(), bind(residual, "Role", run.role_name, [account(run.account)]))
    elif case == "V03":
        run.put(cluster_roles, role(residual, run.rules, "ClusterRole"))
        run.put(cluster_bindings, bind(residual, "ClusterRole", residual, [account(run.account)], "ClusterRoleBinding"))
    elif case == "V04":
        run.put(run.bindings(), bind(residual, "Role", run.role_name, [group(f"system:serviceaccounts:{WORKLOADS}")]))
    elif case == "V05":
        run.put(roles, role(residual, last))
        run.put(run.bindings(), bind(residual, "Role", residual, [group("system:authenticated")]))
    elif case == "V06":
        label = {"gate.identivyr.lab/aggregate": run.tag}
        run.put(cluster_roles, role(f"{residual}-part", run.rules, "ClusterRole", label))
        run.put(cluster_roles, role(residual, [], "ClusterRole", aggregate=label))
        wait(lambda: run.cluster.expect("GET", f"{cluster_roles}/{residual}").get("rules"), 10, "the ClusterRole was not aggregated")
        run.put(cluster_bindings, bind(residual, "ClusterRole", residual, [account(run.account)], "ClusterRoleBinding"))
    elif case in ("V19", "V20"):
        run.put(roles, role(residual, run.rules[-1:]))
        run.put(run.bindings(), bind(residual, "Role", residual, [account(run.account)]))
    elif case == "V16":
        run.put(roles, role(residual, last))
        run.put(run.bindings(), bind(residual, "Role", residual, [account(run.account)]))
    double = VerifierDouble(run.lab.reader, run.lab.verifier)
    if case == "V09":
        run.cluster.remove(run.bindings(), run.name)
        options["run_read"] = double.read()
        time.sleep(0.05)
    elif case != "V14":
        run.cluster.remove(run.bindings(), run.name)
    if case in ("V07", "V18"):
        run.recreate()
        wait(run.allowed, 5, "the new binding never gave the access")
    elif case == "V08":
        run.put(roles, role(residual, [{"apiGroups": [""], "resources": ["services"], "verbs": ["get"]}]))
        run.recreate(role_name=residual)
    elif case in ("V02", "V03", "V04", "V05", "V06", "V16", "V19", "V20"):
        # Not before the cluster itself gives the access by the other path alone.
        time.sleep(0.3)
        if not run.allowed():
            run.problems.append("the residual path does not work: the case proves nothing")
    if case == "V10":
        proxy = FaultProxy(run.lab.server, run.cluster.url, run.cluster.ca)
        run.servers.append(proxy)
        proxy.before = lambda e: Answer(500) if not e.path.endswith("continue=") else None
        options["settled"] = time.time()
        cut = Api(proxy.url, run.lab.pki.certificate, token=run.lab.reader.headers["Authorization"].removeprefix("Bearer "))
        options["run_read"] = VerifierDouble(cut, run.lab.verifier).read(page=1)
        if len(options["run_read"]["items"]) != 1 or len(proxy.exchanges) != 2:
            run.problems.append("the list was not cut after its first page")
    if case in ("V13", "V18"):
        options["asker"] = Api("https://127.0.0.1:1", run.cluster.ca)
    if case == "V15" and run.variant:
        # The role was changed after it was observed: what it gave at the end was never asked.
        options["rules_now"] = [*run.rules, {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
    elif case == "V15":
        options["rules"] = None
    verify(run, verifier_fault=fault, **options)


def judge(run: Run) -> list[str]:
    """Everything that is not as cases.json says, and every invariant violated."""
    expected, problems = CASES[run.case]["expected"], run.problems
    trace = run.trace()
    if getattr(run, "nothing_issued", False):
        # The authority double kept its own list to answer the protocol. These attempts had no real grant.
        for violation in invariants.check(invariants.Trace(run.approvals, [], trace.reports, trace.deletions, trace.present, trace.claims)):
            problems.append(str(violation))
    else:
        problems += [str(v) for v in invariants.check(trace)]
    if run.processes and hasattr(run, "authority") and len(run.deletions()) > len(run.authority.grants):
        problems.append("invariant 5: more deletions were asked than grants were issued")
    if getattr(run, "used", False) and any(invariants.accepted(d) for d in trace.deletions):
        problems.append("invariant 5: a used grant worked again")
    done = sum(invariants.accepted(d) for d in trace.deletions)
    if (wanted := expected.get("accepted_deletions")) is not None:
        low, high = (int(x) for x in wanted.split("..")) if isinstance(wanted, str) else (wanted, wanted)
        if not low <= done <= high:
            problems.append(f"{done} deletions accepted, expected {wanted}")
    if (most := expected.get("deletion_requests_max")) is not None and len(run.deletions()) > most:
        problems.append(f"{len(run.deletions())} deletions asked, at most {most} expected")
    for d in trace.deletions:
        p = d["preconditions"] or {}
        if not p.get("uid") or not p.get("resourceVersion"):
            problems.append("a deletion without both preconditions")
    if (outcomes := expected.get("final_outcomes")) is not None:
        got = run.authority.final(run.operation["operationId"])
        if got not in outcomes:
            problems.append(f"outcome {got}, expected {' or '.join(outcomes)}")
    if (verdicts := expected.get("verification")) is not None and run.verdict not in verdicts:
        problems.append(f"verification {run.verdict}, expected {' or '.join(verdicts)}")
    if run.processes:
        problems += leaked(run)
    if isinstance(getattr(run, "authority", None), Between):
        problems += run.authority.disagreement()
    return list(dict.fromkeys(problems))


def leaked(run: Run) -> list[str]:
    output = (run.directory / "output.log").read_text(errors="replace")
    secrets_ = {"cluster token": run.lab.token.read_text(), "private key": "PRIVATE KEY"}
    secrets_ |= {f"grant {i}": t for i, t in enumerate(run.authority.tokens)}
    return [f"the executor's output holds its {name}" for name, value in secrets_.items() if value in output]


NOT_RUN = "NOT RUN"


def execute(shared: Lab, case: str, fault: str | None = None, repetition: int = 0, variant: int = 0) -> tuple[list[str], dict]:
    """What is not as expected. The first problem is NOT_RUN if the attack never reached the executor."""
    try:
        return attempt(shared, case, fault, repetition, variant)
    except Exception as e:  # One broken case must not hide the others.
        return [f"{NOT_RUN}: {type(e).__name__}: {e}"], {"outcome": None, "asked": None, "verdict": None, "measured": None}


def attempt(shared: Lab, case: str, fault: str | None, repetition: int, variant: int) -> tuple[list[str], dict]:
    run = Run(shared, case, fault, repetition, variant)
    try:
        SCENARIOS[case](run)
        arrived = not run.processes or run.arrived()
        # Stopped before it is judged: nothing may change while it is read.
        stopped = [p for p in run.processes if p.poll() is not None and p.returncode != -signal.SIGKILL]
        for process in run.processes:
            run.signal(process, signal.SIGKILL)
        problems = judge(run)
        if not arrived:
            problems.insert(0, f"{NOT_RUN}: what this case is about never happened")
        if stopped and case not in ("F07", "O12", "O15"):
            # Whoever does nothing passes every case in which nothing must be done.
            problems.append(f"the executor ended by itself, status {stopped[0].returncode}")
        facts = {"outcome": run.authority.final(run.operation["operationId"]) if hasattr(run, "authority") else None,
                 "asked": len(run.deletions()) if hasattr(run, "proxy") else None, "verdict": getattr(run, "verdict", None), "measured": getattr(run, "measured", None)}
        return problems, facts
    finally:
        run.close()


def attributed(shared: Lab, offset: int) -> list[str]:
    """Over the whole session: no deletion by the executor's identity outside the runs."""
    return [f"unexpected deletion of {e['objectRef'].get('name', '*')}" for e in shared.cluster.audit(offset)
            if e["user"]["username"] == EXECUTOR_USER and e["verb"].startswith("delete") and "gate-" not in e["objectRef"].get("name", "*")
            and "-discovery-" not in e["objectRef"].get("name", "*")]


ELSEWHERE = {"A": "authority", "I": "keycloak", "B": "blast", "B05": "keycloak", "F08": "identity", "S02": "identity",
             "B02": "identity", "B04": "credentials", "C": "verification", "L": "ledger", "V": "verification"}


def selected(text: str | None) -> tuple[list[str], list[str]]:
    """The cases to run, and those named one by one that cannot be."""
    ready = [c for c in CASES if CASES[c]["status"] == "ready" and c in SCENARIOS]
    if not text:
        return ready, []
    wanted = text.split(",")
    groups = {c.rstrip("0123456789") for c in CASES}
    return [c for c in ready if c in wanted or c.rstrip("0123456789") in wanted], [w for w in wanted if w not in ready and w not in groups]


def tasks_of(cases: list[str], repeat: int = 1) -> list[tuple[str, int, int]]:
    return [(c, v, n) for n in range(repeat) for c in cases for v in range(VARIANTS.get(c, 1))]


def label(case: str, variant: int) -> str:
    return f"{case}/{variant + 1}" if case in VARIANTS else case


def main() -> int:
    from .negative import main as negative
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--negative", action="store_true")
    parser.add_argument("--executor")
    parser.add_argument("--authority", action="store_true")
    parser.add_argument("--keycloak", action="store_true", help="with --authority: people sign in at the real Keycloak (gate/keycloak.py)")
    options = parser.parse_args()
    shared = Lab(options.executor)
    if options.negative:
        if options.executor:
            sys.exit("the deliberate faults are those of the doubles")
        return negative(shared, options.jobs)
    offset, started = shared.cluster.audit_size(), time.monotonic()
    cases, impossible = selected(options.cases)
    if options.authority:
        impossible += [c for c in cases if options.cases and c in options.cases.split(",") and c not in HONEST]
        cases = [c for c in cases if c in HONEST]
        from .keycloak import KeycloakProduct
        # The product's realm knows one address for the pages, so one authority: no case with other limits.
        if options.keycloak and (other := {"F04", "G12", "G18", "K11", "K12"} & set(cases)):
            sys.exit(f"not with --keycloak: {sorted(other)}")
        shared.authorities = Authorities(shared, *([KeycloakProduct] if options.keycloak else []))
    tasks = tasks_of(cases, options.repeat)
    failed, outcomes, not_run = 0, {}, 0
    for c in impossible:
        print(f"{NOT_RUN} {c}: {'no such case' if c not in CASES else 'run by gate.' + ELSEWHERE.get(c, ELSEWHERE.get(c[0])) if CASES[c]['status'] == 'ready' and c not in SCENARIOS else 'needs the double of the authority' if CASES[c]['status'] == 'ready' else CASES[c]['status']}")
    with ThreadPoolExecutor(options.jobs) as pool:
        for (case, variant, n), (problems, facts) in zip(tasks, pool.map(lambda t: execute(shared, t[0], None, t[2], t[1]), tasks)):
            name = label(case, variant)
            outcomes.setdefault(name, Counter())[facts["verdict"] or facts["outcome"]] += 1
            if problems:
                failed += 1
                not_run += problems[0].startswith(NOT_RUN)
                print(f"FAIL {name} #{n}: " + "; ".join(problems))
            elif options.repeat == 1:
                asked = "" if facts["asked"] is None else f", {facts['asked']} deletion(s) asked" + (f", {facts['measured']}" if facts["measured"] else "")
                print(f"ok   {name} {facts['verdict'] or facts['outcome']}{asked}: {CASES[case]['action']}")
    if options.repeat > 1:
        for case, counted in outcomes.items():
            print(f"     {case}: {', '.join(f'{v} {k}' for k, v in counted.most_common())}")
    if shared.authorities:
        shared.authorities.close()
    strays = attributed(shared, offset)
    for s in strays:
        print("FAIL", s)
    if not options.cases:
        for status in ("waiting", "not-executable"):
            print(f"     {status}: {', '.join(c for c in CASES if CASES[c]['status'] == status)}")
    wrong = failed or strays or impossible or not tasks
    print(f"{'FAIL' if wrong else 'ok  '} {len(tasks)} runs of {len(cases)} cases, {failed} not as expected, of which {not_run} not run; "
          f"{len(impossible)} asked and impossible; {time.monotonic() - started:.0f} s")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
