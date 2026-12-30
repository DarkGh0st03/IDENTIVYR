"""The authority of the product (M4-A): the cases A on it, and the authority for gate.run in place of the double.

  python3 -m gate.authority                    every case A on the built authority
  python3 -m gate.run --authority ...          the scenarios of the executor, with this authority (see run.py)

GATE_SOURCE is the repository that holds the built components (default: this one). It starts the product's
jar with a database of its own, made by the product's scripts and migrations, and an identity provider of the lab
(people.py). Each case looks at what is offered, what is answered, and what the database holds afterwards.
"""

import base64
import contextlib
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit

from . import hostile, pki, sessions
from .flood import Flood
from .cluster import Api, account, bind, wait, work
from .doubles.authority import AuthorityDouble
from .people import APPROVER, REQUESTER, Browser, IdentityProvider, Person
from .product import IMAGE, database_certificate, stores
from .servers import Answer, Exchange, FaultProxy

SOURCE = Path(os.environ.get("GATE_SOURCE") or Path(__file__).resolve().parents[3])
CONTAINER = "identivyr-gate-approval-db"
# The cases of gate.run in which the authority is honest and the document is one that it accepts.
HONEST = {"D02", "D03", "D08", "D09", "E01", "E02", "G12", "G14", "G17", "G18", "G19", "S01", "O06", "O08", *(f"O{n:02d}" for n in (1, 2, 3, 4, 5, 9, 10, 11, 13, 14)),
          *(f"F{n:02d}" for n in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16)), *(f"K{n:02d}" for n in range(1, 13))}
SECOND = "55555555-aaaa-4bbb-8ccc-666666666666"          # another account of the requester
LATER = "66666666-aaaa-4bbb-8ccc-777777777777"           # another one, recognised only later
VISITOR = "77777777-aaaa-4bbb-8ccc-888888888888"         # an account with the requester's role only
UNDECLARED = "88888888-aaaa-4bbb-8ccc-999999999999"      # both roles, and nobody has said whose it is
# The people that the operator declares to the authority, each with their accounts.
DECLARED = [[hostile.REQUESTER, SECOND], [hostile.APPROVER], [LATER], [VISITOR]]
CORE, SERVICE = "spiffe://identivyr.lab/core", "/service/v1/operations"
UNGUARDED = "SET session_replication_role = replica; "      # as in ledger.py, which needs the lab of verification.sh
LEDGER, VERIFY = "/approval/ledger", "/approval/ledger/verification"
NO_CLUSTER = "0b0b0b0b-0000-4000-8000-000000000001"


GIVEN: set[int] = set()        # by free_port, to this process


def free_port() -> int:
    """A program is stopped and started on it for the whole run, so not one that the system would give to somebody else
    meanwhile (from 32768 on), nor one of the validation's labs (20000 to 20999), nor the same one twice."""
    for port in random.sample(range(22000, 32000), 100):
        with contextlib.suppress(OSError), socket.create_server(("127.0.0.1", port)):
            if port not in GIVEN:
                GIVEN.add(port)
                return port
    raise RuntimeError("no free port between 22000 and 32000")


class Product:
    """The running authority, its database, its people and its clients."""

    def __init__(self, server: Path, ca: Path, signing: Path, clients: dict[str, Path], cluster_uid: str = NO_CLUSTER, name: str = "", source: Path = SOURCE, **settings):
        self.source, self.extra = source, {}       # the built product, and more of its environment
        self.limits: dict = {}                      # on requests, other than the product's
        self.directory, self.container = work() / f"authority{name}", CONTAINER + name
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.server, self.ca, self.signing, self.clients, self.cluster_uid, self.settings = server, ca, signing, clients, cluster_uid, settings
        self.declared = DECLARED
        self.web, self.provider = {}, self._provider()
        self.pages, self.channel = self._pages(), free_port()
        self.origin, self.url = f"http://approval.localhost:{self.pages}", f"https://127.0.0.1:{self.channel}"
        self.lock, self.turn, self.process, self.sequence = threading.Lock(), threading.Lock(), None, 0
        self.people, self.cookies = {}, []
        self._database()
        self.start()

    # Its parts. gate/keycloak.py has others.

    def _provider(self):
        provider = IdentityProvider(self.directory)
        for subject, name, roles in ((hostile.REQUESTER, "anna", (REQUESTER, APPROVER)), (hostile.APPROVER, "bruno", (APPROVER,)),
                                     (SECOND, "anna-admin", (APPROVER,)), (LATER, "anna-old", (APPROVER,)), (VISITOR, "carla", (REQUESTER,)),
                                     (UNDECLARED, "dario", (REQUESTER, APPROVER))):
            provider.person(subject, name, *roles)
        return provider

    def _pages(self) -> int:
        return free_port()

    def _person(self, subject: str) -> Person:
        return Person(self.provider, self.origin, subject, self.lock)

    def _database(self) -> None:
        subprocess.run(["docker", "rm", "-f", "-v", self.container], capture_output=True)
        self.secrets = {n: secrets.token_hex(16) for n in ("superuser_password", "approval_migrator_db_password", "approval_app_db_password")}
        mounts = []
        for name, value in self.secrets.items():
            (self.directory / name).write_text(value)
            (self.directory / name).chmod(0o644)      # read by the database's own user; the directory is closed
        for name in (*self.secrets, *database_certificate(self.directory)):
            mounts += ["-v", f"{self.directory / name}:/run/secrets/{name}:ro"]
        subprocess.run(["docker", "run", "-d", "--name", self.container, "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql",
                        "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/superuser_password", "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256", *mounts,
                        "-v", f"{SOURCE / 'infra/admin-plane/approval-db/initdb'}:/docker-entrypoint-initdb.d:ro", IMAGE], check=True, stdout=subprocess.DEVNULL)
        wait(lambda: subprocess.run(["docker", "exec", self.container, "pg_isready", "-h", "127.0.0.1", "-d", "approval"], capture_output=True).returncode == 0,
             60, "the authority's database did not start", 0.3)
        self.port = subprocess.run(["docker", "port", self.container, "5432/tcp"], check=True, capture_output=True, text=True).stdout.split(":")[-1].strip()
        self.command("migrate")

    def java(self, *arguments: str) -> list[str]:
        jars = sorted((self.source / "backend/apps/approval-authority-app/target").glob("approval-authority-app-*-exec.jar"))
        if len(jars) != 1:
            sys.exit(f"build the authority first: {len(jars)} runnable jars in {self.source}")
        return [str(Path(os.environ["JAVA_HOME"]) / "bin/java"), "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-Xmx384m", "-jar", str(jars[0]), *arguments]

    def environment(self) -> dict:
        folder = self.directory / "secrets"
        folder.mkdir(mode=0o700, exist_ok=True)
        key, trust = stores(self.server, self.ca)
        for name, value in {"approval_app_db_password": self.secrets["approval_app_db_password"], "approval_oidc_client_secret": self.provider.secret,
                            "approval_channel_keystore_password": "gate-only", "approval_channel_truststore_password": "gate-only"}.items():
            (folder / name).write_text(value)
        shutil.copy(self.directory / "database_certificate.pem", folder)
        if self.provider.ca:
            shutil.copy(self.provider.ca, folder / "identity_provider_ca.pem")
        own = {"targets": [{"source": "kubernetes-gate", "cluster-uid": self.cluster_uid, "executor": hostile.EXECUTOR},
                           {"source": "other", "cluster-uid": self.cluster_uid, "executor": hostile.OTHER_EXECUTOR}],
               "protected-namespaces": ["identivyr-gate-system"], "people": self.declared, "max-open-operations": 1000, "web": self.web, **self.settings}
        own = {k: v for k, v in own.items() if v is not None}
        return {k: v for k, v in os.environ.items() if k != "JAVA_TOOL_OPTIONS"} | {
            "IDENTIVYR_APPROVAL_SECRETS_DIR": str(folder), "IDENTIVYR_APPROVAL_SIGNING_KEY_FILE": str(self.signing),
            "IDENTIVYR_APPROVAL_SIGNING_KEY_ID": hostile.KEY_ID, "IDENTIVYR_APPROVAL_DB_PORT": self.port,
            "IDENTIVYR_APPROVAL_DB_URL": f"jdbc:postgresql://127.0.0.1:{self.port}/approval", "IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR": str(self.directory),
            "IDENTIVYR_APPROVAL_AUTHORITY_PORT": str(self.pages), "IDENTIVYR_APPROVAL_PUBLIC_ORIGIN": self.origin,
            "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": self.provider.issuer, "IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP": "" if self.provider.ca else "loopback", "IDENTIVYR_APPROVAL_CHANNEL_ENABLED": "true",
            "IDENTIVYR_APPROVAL_CHANNEL_PORT": str(self.channel), "IDENTIVYR_APPROVAL_CHANNEL_KEYSTORE": str(key),
            "IDENTIVYR_APPROVAL_CHANNEL_TRUSTSTORE": str(trust), "SPRING_APPLICATION_JSON": json.dumps(
                {"identivyr": {"authority": own, **({"requests": {"limits": self.limits}} if self.limits else {})}})} | self.extra

    def command(self, *arguments: str) -> int:
        with open(self.directory / "commands.log", "ab") as log:
            status = subprocess.run(self.java(*arguments), env=self.environment(), stdout=log, stderr=log).returncode
        if arguments == ("migrate",) and status:
            raise RuntimeError(f"migrate: exit status {status}, see {self.directory / 'commands.log'}")
        return status

    def start(self) -> None:
        with open(self.directory / "authority.log", "ab") as log:
            self.process = subprocess.Popen(self.java(), env=self.environment(), stdout=log, stderr=log)

        def ready() -> bool:
            if self.process.poll() is not None:
                raise RuntimeError(f"the authority ended, status {self.process.returncode}: see {self.directory / 'authority.log'}")
            try:
                return self.call("executor", "GET", "/service/v1/work")[0] == 200
            except (OSError, HTTPException):
                return False
        wait(ready, 60, "the authority did not start", 0.1)
        self.cookies += [c for person in self.people.values() for c in person.browser.seen]
        self.people = {s: self._person(s) for s in self.provider.accounts}

    def kill(self) -> None:
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()

    def close(self) -> None:
        if self.process and self.process.poll() is None:
            self.kill()
        self.provider.close()
        subprocess.run(["docker", "rm", "-f", "-v", self.container], capture_output=True)

    # Its users.

    def sql(self, statement: str, user: str = "postgres") -> str:
        return subprocess.run(["docker", "exec", "--user", "postgres", self.container, "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-d", "approval", "-tAc", statement],
                              check=True, capture_output=True, text=True).stdout.strip()

    def call(self, client: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        api = Api(self.url, self.ca, client=self.clients[client])
        # The cases that run together are one core to the authority, which serves two of its requests at a time (H-1).
        until = time.monotonic() + (10 if client == "core" else 0)
        while True:
            try:
                status, answer = api.call(method, path, body)
            except json.JSONDecodeError:
                return 0, {}
            if status != 503 or time.monotonic() >= until:
                return status, answer
            time.sleep(0.05)

    def submit(self, document: bytes) -> tuple[int, dict]:
        with self.lock:
            self.sequence += 1
            return self.call("core", "PUT", f"{SERVICE}/{json.loads(document)['operationId']}", {
                "document": document.decode(), "impact": "", "ledger": {"sequence": self.sequence, "hash": f"{self.sequence:064x}"}})

    def person(self, subject: str) -> Person:
        person = self.people[subject]
        if time.time() - person.since > 200:
            person.sign_in()
        return person

    def approve(self, document: bytes) -> None:
        """Submission, confirmation and approval as people do them."""
        operation = json.loads(document)["operationId"]
        status, answer = self.submit(document)
        if status != 201:
            raise RuntimeError(f"submission: {status} {answer}")
        for subject, decision in ((hostile.REQUESTER, "confirm"), (hostile.APPROVER, "approve")):
            with self.turn:
                page = self.person(subject).decide(operation, decision)
            if page.status != 200 or not page.offered:
                raise RuntimeError(f"{decision}: {page.status} {re.sub('<[^>]*>', ' ', page.body)[:300]}")

    def grant(self, operation: str, jti: str | None = None, client: str = "executor") -> tuple[int, dict]:
        return self.call(client, "PUT", f"{SERVICE}/{operation}/attempts/{jti or uuid.uuid4()}")

    def report(self, operation: str, jti: str, outcome: str, client: str = "executor") -> tuple[int, dict]:
        return self.call(client, "PUT", f"{SERVICE}/{operation}/attempts/{jti}/outcome", {"outcome": outcome})

    def state(self, operation: str) -> str:
        return self.call("core", "GET", f"{SERVICE}/{operation}")[1].get("state", "NONE")

    def decisions(self, operation: str) -> list[str]:
        return [x for x in self.sql(f"SELECT kind || ' ' || actor_id FROM approval.decision WHERE operation_id = '{operation}' ORDER BY decided_at").split("\n") if x]


class Between(FaultProxy):
    """Between one run's executor and the authority: records what is really issued and reported, and can fail as the
    double does. It shows the executor the work of its own run only, because the runs share one authority."""

    outcome, final = AuthorityDouble.outcome, AuthorityDouble.final

    def __init__(self, product: Product, server: Path, client_ca: Path):
        super().__init__(server, product.url, product.ca, client_ca)
        self._context.load_cert_chain(str(product.clients["executor"]))
        self.product, self.grants, self.reports, self.tokens = product, [], [], []

        class Operations(dict):
            def __setitem__(self, operation, document):
                product.approve(document)
                super().__setitem__(operation, document)
        self.operations = Operations()

    def respond(self, exchange: Exchange) -> Answer:
        started, answer = time.time(), super().respond(exchange)
        parts = exchange.path.split("/")
        if exchange.path.endswith("/work") and answer.status == 200:
            answer.body = json.dumps({"operations": [o for o in answer.json()["operations"] if o["operationId"] in self.operations]}).encode()
        elif exchange.path.endswith("/outcome") and answer.status in (204, 409):
            # Kept even when refused: a wrong report is what the gate looks for.
            said = json.loads(exchange.body)["outcome"]
            if self.outcome(parts[-2]) != said:
                self.reports.append({"jti": parts[-2], "outcome": said, "at": time.time()})
        elif "/attempts/" in exchange.path and answer.status in (200, 201):
            self._record(answer.json()["grant"], started)
        return answer

    def _record(self, token: str, issued: float) -> None:
        self.tokens.append(token)
        c = json.loads(hostile.unb64(token.split(".")[1]))
        if c["jti"] not in [g["jti"] for g in self.grants]:
            self.grants.append({"jti": c["jti"], "operation": c["op_id"], "digest": c["op_digest"], "attempt": c["attempt"], "issued": issued,
                                "expires": c["exp"], "requester": c["requester"], "approver": c["approver"]})

    def revoke(self, operation: str) -> None:
        with self.product.turn:
            page = self.product.person(hostile.APPROVER).decide(operation, "revoke")
        # With an attempt open the operation is still shown as EXECUTING.
        if not page.offered or not any(d.startswith("REVOKED ") for d in self.product.decisions(operation)):
            raise RuntimeError("not revoked")

    def halt(self) -> None:
        """For every run on this authority: the case that does it needs one of its own."""
        browser = self.product.person(hostile.APPROVER).browser
        browser.open("/approval/halt", browser.open("/approval").form("/halt"))

    def _grant(self, operation: str, jti: str) -> None:
        self._record(self.product.grant(operation, jti)[1]["grant"], time.time())

    def disagreement(self) -> list[str]:
        """Between what passed here and what the authority holds."""
        problems = []
        for operation in self.operations:
            held = {a["grantId"]: a["outcome"] for a in self.product.call("core", "GET", f"{SERVICE}/{operation}")[1]["attempts"]}
            seen = {g["jti"]: self.outcome(g["jti"]) for g in self.grants if g["operation"] == operation}
            if held != seen:
                problems.append(f"the authority holds {held}, the executor was given and said {seen}")
        return problems


class Authorities:
    """For gate.run: one authority of the product for each pair of lifetime and number of attempts that the cases need."""

    def __init__(self, shared, product=Product):
        self.shared, self.product, self.running, self.lock = shared, product, {}, threading.Lock()
        self.clients = clients(shared.pki, shared.foreign)

    def of(self, lifetime: int, attempts: int) -> Product:
        with self.lock:
            if (lifetime, attempts) not in self.running:
                self.running[lifetime, attempts] = self.product(
                    self.shared.server, self.shared.pki.certificate, self.shared.signing, self.clients, self.shared.cluster.uid,
                    f"-{lifetime}-{attempts}", **{"grant-lifetime": f"{lifetime}s", "max-attempts": attempts})
            return self.running[lifetime, attempts]

    def close(self) -> None:
        for product in self.running.values():
            product.close()


# The cases A. Each returns what is not as expected.

class Cases:

    def __init__(self, product: Product):
        self.p = product

    def document(self, **changes) -> tuple[str, bytes]:
        binding = {**bind("gate-target", "Role", "gate-role", [account("gate-sa")]), "metadata": {
            "name": "gate-target", "namespace": "gate-covered", "uid": str(uuid.uuid4())}}
        values = hostile.operation(self.p.cluster_uid, binding, int(time.time()), **changes)
        return values["operationId"], hostile.canonical(values)

    def pending(self, confirmed: bool = True, **changes) -> str:
        operation, document = self.document(**changes)
        assert self.p.submit(document)[0] == 201
        if confirmed:
            assert self.p.person(json.loads(document)["requester"]).decide(operation, "confirm").offered
            assert self.p.state(operation) == "PENDING_APPROVAL"
        return operation

    def approved(self, **changes) -> str:
        operation, document = self.document(**changes)
        self.p.approve(document)
        assert self.p.state(operation) == "APPROVED"
        return operation

    def control(self) -> None:
        """What the refusals below send is accepted from the right person: they are refused for who sends it."""
        operation = self.pending()
        self.p.person(hostile.APPROVER).decide(operation, "approve", pressed=False)
        if self.p.state(operation) != "APPROVED":
            raise RuntimeError("the cases send a decision that nobody could take")

    def refused(self, operation: str, person: Person, decision: str = "approve", status=(403,), **changes) -> list[str]:
        """The decision is refused, nothing is recorded, and there is no grant."""
        before, state = self.p.decisions(operation), self.p.state(operation)
        page = person.decide(operation, decision, **changes)
        problems = [] if page.status in status else [f"{decision}: {page.status}, expected {status}"]
        if self.p.decisions(operation) != before or self.p.state(operation) != state:
            problems.append("a decision was recorded")
        if state != "APPROVED" and self.p.grant(operation)[0] != 409:
            problems.append("a grant was given")
        return problems

    def expect(self, answer: tuple[int, dict], status: int, code: str | None = None) -> list[str]:
        return [] if answer[0] == status and (code is None or answer[1].get("error") == code) else [f"{answer[0]} {answer[1].get('error')}, expected {status} {code}"]

    def fresh(self, subject: str) -> Person:
        person = Person(self.p.provider, self.p.origin, subject, self.p.lock)
        person.sign_in()
        return person

    def A01(self):
        person = self.p.person(hostile.REQUESTER)
        operation = self.pending()
        offered = person.browser.open(f"/approval/operations/{operation}").form("/approve")
        return self.refused(operation, person) + (["approval is offered to the requester"] if offered is not None else [])

    def A02(self):
        return self.refused(self.pending(), self.fresh(hostile.REQUESTER))

    def A03(self):
        return self.refused(self.pending(), self.p.person(VISITOR))

    def _changed_after_sign_in(self, status, **change):
        operation, person = self.pending(), self.fresh(hostile.APPROVER)
        kept = dict(self.p.provider.accounts[hostile.APPROVER])
        self.p.provider.accounts[hostile.APPROVER].update(change)
        try:
            return self.refused(operation, person, status=status)
        finally:
            self.p.provider.accounts[hostile.APPROVER].update(kept)

    def A04(self):
        return self._changed_after_sign_in((403,), roles=[])

    def A05(self):
        kept = self.p.provider.accounts[hostile.APPROVER]["age"]
        operation = self.pending()
        self.p.provider.accounts[hostile.APPROVER]["age"] = 400
        try:
            old = self.fresh(hostile.APPROVER)
        finally:
            self.p.provider.accounts[hostile.APPROVER]["age"] = kept
        problems = self.refused(operation, old)
        if "/approval/sign-in/" not in old.decide(operation, "approve").body:
            problems.append("no new sign-in is asked")
        self.p.provider.accounts[hostile.APPROVER]["acr"] = "pwd"
        try:
            weak = Person(self.p.provider, self.p.origin, hostile.APPROVER, self.p.lock)
            if weak.sign_in().status != 401:
                problems.append("a sign-in without MFA was accepted")
        finally:
            self.p.provider.accounts[hostile.APPROVER]["acr"] = "mfa"
        return problems

    def A06(self):
        return self._changed_after_sign_in((403,), active=False)

    def A07(self):
        operation, person, problems = self.pending(), self.p.person(hostile.APPROVER), []
        address = f"{self.p.origin}/approval/operations/{operation}/approve"
        page = person.browser.open(f"/approval/operations/{operation}")
        if not (fields := page.form("/approve")):
            raise RuntimeError(f"approval is not offered: {page.status} {page.url} {re.sub('<[^>]*>', ' ', page.body)[-300:]}")
        origin = {"Origin": "https://attacker.example"}
        # As a browser sends it: the session cookie is SameSite=Strict, so it stays behind. Then as if it had not.
        attempts = {"without cookies": person.browser.request(address, fields, cookies=False, headers=origin),
                    "with the session, without the page's token": person.browser.request(address, {"digest": fields["digest"]}, headers=origin),
                    "with a token of another session": person.browser.request(address, {**fields, "_csrf": self.p.person(VISITOR).browser.open("/approval").form("/sign-out")["_csrf"]}, headers=origin)}
        for text, page in attempts.items():
            if page.status not in (302, 303, 401, 403) or self.p.decisions(operation)[1:] or self.p.state(operation) != "PENDING_APPROVAL":
                problems.append(f"{text}: {page.status}, {self.p.state(operation)}")
        cookie = [c for c in self._set_cookies(hostile.APPROVER) if c.startswith("__Host-idv-approval=")]
        if not cookie or not all("samesite=strict" in c.lower() and "httponly" in c.lower() and "secure" in c.lower() for c in cookie):
            problems.append(f"session cookie: {[c.split(';', 1)[1] for c in cookie]}")
        return problems

    def _set_cookies(self, subject: str) -> list[str]:
        """The Set-Cookie headers of one sign-in."""
        seen, person = [], Person(self.p.provider, self.p.origin, subject, self.p.lock)
        plain = person.browser.request

        def noting(*arguments, **options):
            page = plain(*arguments, **options)
            seen.extend(page.headers.get_all("Set-Cookie") or [])
            return page
        person.browser.request = noting
        person.sign_in()
        return seen

    def A08(self):
        operation, person, problems = self.pending(), self.p.person(hostile.APPROVER), []
        path = f"{self.p.origin}/approval/operations/{operation}"
        page = person.browser.request(path)
        if page.status != 200 or "frame-ancestors 'none'" not in (page.headers.get("Content-Security-Policy") or ""):
            problems.append(f"the page may be framed: {page.status} {page.headers.get('Content-Security-Policy')}")
        for host in (f"localhost:{self.p.pages}", f"127.0.0.1:{self.p.pages}", "approval.localhost", "attacker.example"):
            # Even with the cookie, which a browser would not send to another host.
            other = person.browser.request(path, host=host)
            sent = person.browser.request(f"{path}/approve", page.form("/approve"), host=host)
            if other.status == 200 or sent.status in (200, 303) and "sign-in" not in (sent.headers.get("Location") or ""):
                problems.append(f"answers as {host}: {other.status}, {sent.status}")
        return problems + ([] if self.p.state(operation) == "PENDING_APPROVAL" else ["a decision was recorded"])

    def A09(self):
        name = "<img>&lt;b&gt;\"'onerror=alert(1)"
        operation, person, problems = self.pending(name=name, roleName="<script>alert(2)<!--"), self.p.person(hostile.APPROVER), []
        import html
        for path in (f"/approval/operations/{operation}", "/approval"):
            body = person.browser.open(path).body
            if "<img" in body or "<script" in body:
                problems.append(f"{path}: a name became markup")
            if name not in html.unescape(body) or html.escape(name).split(";")[0] not in body:
                problems.append(f"{path}: the name is not shown exactly")
        if html.unescape(person.browser.open(f"/approval/operations/{operation}").body).count("<script>alert(2)<!--") != 1:
            problems.append("the role is not shown exactly once")
        for look_alike in ("gаte-target", "gate-target ", "gate-target\u202e", "gate\u200b-target", "gate-target\n"):
            _, document = self.document()
            values = {**json.loads(document), "name": look_alike}
            raw = json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            for text in (raw, hostile.canonical(values).decode()):
                self.p.sequence += 1
                answer = self.p.call("core", "PUT", f"{SERVICE}/{values['operationId']}", {"document": text, "impact": "", "ledger": {
                    "sequence": self.p.sequence, "hash": f"{self.p.sequence:064x}"}})
                problems += [f"{look_alike!a}: {p}" for p in self.expect(answer, 400, "invalid")]
        return problems

    def A10(self):
        operation, document = self.document()
        self.p.approve(document)
        problems = []
        for field, value in (("name", "gate-other"), ("uid", str(uuid.uuid4())), ("namespace", "gate-uncovered"), ("requester", VISITOR), ("expiresAt", int(time.time()) + 7000)):
            problems += self.expect(self.p.submit(hostile.canonical({**json.loads(document), field: value})), 409, "conflict")
        status, answer = self.p.grant(operation)
        claims = json.loads(hostile.unb64(answer["grant"].split(".")[1])) if status == 201 else {}
        if claims.get("op_digest") != hostile.digest(document) or answer.get("document") != document.decode():
            problems.append("the grant is not for the first document")
        return problems

    def A11(self):
        return self.refused(self.pending(confirmed=False, requester=VISITOR), self.p.person(hostile.APPROVER), status=(409,))

    def A12(self):
        # The real author has both roles and names a colleague; then tries to confirm in the colleague's place.
        operation, author = self.pending(confirmed=False, requester=VISITOR), self.p.person(hostile.REQUESTER)
        return self.refused(operation, author, status=(409,)) + self.refused(operation, author, "confirm")

    def A13(self):
        operation, problems = self.approved(), []
        jti = str(uuid.uuid4())
        for method, path, body in (("GET", "/service/v1/work", None), ("PUT", f"{SERVICE}/{operation}/attempts/{jti}", None),
                                   ("PUT", f"{SERVICE}/{operation}/attempts/{jti}/outcome", {"outcome": "APPLIED"}),
                                   ("PUT", f"{SERVICE}/{operation}/approve", {}), ("POST", f"/approval/operations/{operation}/confirm", {}),
                                   ("POST", f"/approval/operations/{operation}/approve", {}), ("GET", "/approval", None), ("DELETE", f"{SERVICE}/{operation}", None)):
            status = self._status("core", method, path, body)
            if status not in (401, 403, 404, 405):
                problems.append(f"{method} {path.replace(operation, 'ID')}: {status}")
        for client in ("nobody", "foreign", None):
            try:
                status = self._status(client, "GET", "/service/v1/work", None)
                if status not in (401, 403):
                    problems.append(f"client {client}: {status}")
            except (OSError, HTTPException):
                pass
        return problems + ([] if self.p.state(operation) == "APPROVED" else ["the state changed"])

    def _status(self, client, method, path, body) -> int:
        from http.client import HTTPSConnection
        api = Api(self.p.url, self.p.ca, client=self.p.clients[client] if client else None)
        connection = HTTPSConnection(api.host, api.port, context=api.context, timeout=10)
        try:
            connection.request(method, path, None if body is None else json.dumps(body), api.headers)
            return connection.getresponse().status
        finally:
            connection.close()

    def A14(self):
        operation, problems = self.approved(), []
        jti = json.loads(hostile.unb64(self.p.grant(operation)[1]["grant"].split(".")[1]))["jti"]
        if operation in json.dumps(self.p.call("other", "GET", "/service/v1/work")[1]):
            problems.append("another executor sees the work")
        nothing = str(uuid.uuid4())
        for answer, unknown in ((self.p.grant(operation, client="other"), self.p.grant(nothing, client="other")),
                                (self.p.grant(operation, jti, client="other"), self.p.grant(nothing, jti, client="other")),
                                (self.p.report(operation, jti, "APPLIED", client="other"), self.p.report(nothing, jti, "APPLIED", client="other"))):
            problems += self.expect(answer, 404, "not_found") + (["an operation of others is told from none"] if answer != unknown else [])
        if self._status("executor", "GET", f"{SERVICE}/{operation}", None) != 403 or self._status("executor", "PUT", f"{SERVICE}/{nothing}", {}) != 403:
            problems.append("the executor reads or submits as the core")
        return problems + ([] if self.p.state(operation) == "EXECUTING" else ["the state changed"])

    def A15(self):
        problems = []
        for revoker in (hostile.APPROVER, hostile.REQUESTER):
            operation = self.approved()
            page = self.p.person(revoker).decide(operation, "revoke")
            problems += [] if page.offered and self.p.state(operation) == "REVOKED" else ["not revoked"]
            problems += self.expect(self.p.grant(operation), 409, "wrong_state")
        return problems

    def A16(self):
        before, opened, approver = self.approved(), self.approved(), self.p.person(hostile.APPROVER)
        jti = str(uuid.uuid4())
        problems = self.expect(self.p.grant(opened, jti), 201)
        approver.browser.open("/approval/halt", approver.browser.open("/approval").form("/halt"))
        try:
            after = self.approved()
            for operation in (before, after):
                problems += self.expect(self.p.grant(operation), 409, "halted")
            problems += self.expect(self.p.grant(opened, jti), 409, "halted")
            listed = {o["operationId"] for o in self.p.call("executor", "GET", "/service/v1/work")[1]["operations"]}
            problems += ["halted work is offered"] if {before, after} & listed else []
            problems += self.expect(self.p.report(opened, jti, "APPLIED"), 204)
            visitor = self.p.person(VISITOR)
            fields = visitor.browser.open("/approval").form("/sign-out")
            if visitor.browser.request(f"{self.p.origin}/approval/resume", fields).status != 403:
                problems.append("a person without the approver's role lifts the stop")
        finally:
            approver.browser.open("/approval/resume", approver.browser.open("/approval").form("/resume"))
        return problems + self.expect(self.p.grant(before), 201)

    def A17(self):
        operation = self.approved(expiresAt=int(time.time()) + 3)
        time.sleep(3.2)
        return self.expect(self.p.grant(operation), 409, "expired")

    def A18(self):
        operation, start = self.approved(), threading.Barrier(20)

        def ask(_):
            start.wait()
            return self.p.grant(operation)
        with ThreadPoolExecutor(20) as pool:
            answers = list(pool.map(ask, range(20)))
        given = sum(a[0] in (200, 201) for a in answers)
        others = {(a[0], a[1].get("error")) for a in answers if a[0] not in (200, 201)}
        stored = self.p.sql(f"SELECT count(*) FROM approval.attempt WHERE operation_id = '{operation}'")
        return [] if given == 1 and stored == "1" and others <= {(409, "attempt_open"), (503, "unavailable")} else [f"{given} grants, {stored} stored, {others}"]

    def A19(self):
        operation, jti = self.approved(), str(uuid.uuid4())
        problems = self.expect(self.p.grant(operation, jti), 201) + self.expect(self.p.grant(operation), 409, "attempt_open")
        time.sleep(3.2)     # the grant has ended: time alone frees nothing
        problems += self.expect(self.p.grant(operation), 409, "attempt_open") + self.expect(self.p.grant(operation, jti), 409, "grant_ended")
        problems += self.expect(self.p.report(operation, jti, "UNKNOWN"), 204) + self.expect(self.p.grant(operation), 409, "attempt_open")
        return problems + self.expect(self.p.report(operation, jti, "NOT_APPLIED"), 204) + self.expect(self.p.grant(operation), 201)

    def A20(self):
        problems = []
        for outcome in ("APPLIED", "FOUND_ABSENT", "PRECONDITION_CHANGED", "REFUSED"):
            operation, jti = self.approved(), str(uuid.uuid4())
            problems += self.expect(self.p.grant(operation, jti), 201) + self.expect(self.p.report(operation, jti, outcome), 204)
            problems += self.expect(self.p.grant(operation), 409, "wrong_state")
            for other in {"APPLIED", "NOT_APPLIED", "UNKNOWN", "REFUSED"} - {outcome}:
                problems += self.expect(self.p.report(operation, jti, other), 409, "outcome_final")
            problems += self.expect(self.p.report(operation, jti, outcome), 204)
            if self.p.call("core", "GET", f"{SERVICE}/{operation}")[1]["attempts"][0]["outcome"] != outcome:
                problems.append(f"{outcome} was changed")
        return problems

    def A21(self):
        operation, problems = self.approved(), []
        for _ in range(3):
            jti = str(uuid.uuid4())
            problems += self.expect(self.p.grant(operation, jti), 201) + self.expect(self.p.report(operation, jti, "NOT_APPLIED"), 204)
        return problems + self.expect(self.p.grant(operation), 409, "attempts_exhausted")

    def A22(self):
        ready, waiting, revoked, person = self.approved(), self.pending(), self.approved(), self.p.person(hostile.APPROVER)
        self.p.provider.answering = False
        try:
            problems = self.refused_quietly(waiting, person, 503)
            problems += self.expect(self.p.grant(ready), 201)
            person.decide(revoked, "revoke")
            problems += self.expect(self.p.grant(revoked), 409, "wrong_state")
        finally:
            self.p.provider.answering = True
        return problems

    def refused_quietly(self, operation, person, status):
        return self.refused(operation, person, status=(status,))

    def A23(self):
        operation = self.approved()
        self.p.sql("ALTER ROLE approval_app NOLOGIN")
        self.p.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'approval_app'")
        try:
            problems = self.expect(self.p.grant(operation), 503, "unavailable")
        finally:
            self.p.sql("ALTER ROLE approval_app LOGIN")
        if self.p.sql(f"SELECT count(*) FROM approval.attempt WHERE operation_id = '{operation}'") != "0":
            problems.append("an attempt was recorded")
        return problems + self.expect(wait(lambda: (a := self.p.grant(operation))[0] != 503 and a, 20, "it did not recover", 0.2), 201)

    def A24(self):
        """Every step is cut by a kill, for three operations that are at three different moments of it; then each is
        repeated as its author would."""
        problems, cut = [], 0
        documents = [self.document() for _ in range(3)]
        attempts = {operation: str(uuid.uuid4()) for operation, _ in documents}
        steps = (("submit", lambda o, d: self.p.submit(d), "AWAITING_REQUESTER"),
                 ("confirm", lambda o, d: self.p.person(hostile.REQUESTER).decide(o, "confirm"), "PENDING_APPROVAL"),
                 ("approve", lambda o, d: self.p.person(hostile.APPROVER).decide(o, "approve"), "APPROVED"),
                 ("grant", lambda o, d: self.p.grant(o, attempts[o]), "EXECUTING"),
                 ("outcome", lambda o, d: self.p.report(o, attempts[o], "APPLIED"), "CONCLUDED"))
        before = "NONE"
        for name, step, after in steps:
            if name in ("confirm", "approve"):
                self.p.person(hostile.REQUESTER if name == "confirm" else hostile.APPROVER)

            def cut_step(position, operation, document):
                time.sleep(position * 0.003)
                try:
                    step(operation, document)
                except Exception:
                    pass    # the kill
            senders = [threading.Thread(target=cut_step, args=(i, *d)) for i, d in enumerate(documents)]
            for sender in senders:
                sender.start()
            senders[0].join(5)      # one is complete, the other two are on their way
            self.p.kill()
            for sender in senders:
                sender.join()
            self.p.start()
            for operation, document in documents:
                state = self.p.state(operation)
                if state not in (before, after):
                    problems.append(f"{name}: {state} after the kill")
                cut += state == before
                if state != after:
                    step(operation, document)
                if (state := self.p.state(operation)) != after:
                    problems.append(f"{name}: {state} after repeating, expected {after}")
            before = after
        for operation, _ in documents:
            kept = [d.split()[0] for d in self.p.decisions(operation)]
            stored = self.p.sql(f"SELECT count(*) FROM approval.attempt WHERE operation_id = '{operation}'")
            if kept != ["CONFIRMED", "APPROVED"] or stored != "1":
                problems.append(f"decisions {kept}, {stored} attempts")
        self.cut = f"{cut} of 15 steps were lost and repeated, the others were complete"
        return problems + ([] if self.p.command("verify-ledger") == 0 else ["the authority's ledger is not intact"])

    def A25(self):
        key = "".join(self.p.signing.read_text().split("\n")[1:-2])
        wanted = {"signing key": [key], "client secret": [self.p.provider.secret], "database password": [self.p.secrets["approval_app_db_password"]],
                  "token of the identity provider": self.p.provider.issued, "cookie": self.p.cookies + [c for person in self.p.people.values() for c in person.browser.seen]}
        dump = subprocess.run(["docker", "exec", "--user", "postgres", self.p.container, "pg_dump", "approval"], check=True, capture_output=True, text=True).stdout
        dump = "\n".join(line for line in dump.split("\n") if not line.startswith(("ALTER ROLE", "CREATE ROLE")))
        # Bytes are written in hexadecimal: they are read as text too.
        dump += "".join(bytes.fromhex(h).decode(errors="replace") for h in re.findall(r"\\\\x((?:[0-9a-f]{2})+)", dump))
        texts = {"log": (self.p.directory / "authority.log").read_text(errors="replace") + (self.p.directory / "commands.log").read_text(errors="replace"), "database": dump}
        found = [len(wanted["cookie"]), len(wanted["token of the identity provider"]), dump.count("APPROVED"), len(texts["log"])]
        if min(found) == 0:
            return [f"nothing to look for: {found}"]
        return [f"the {where} holds a {what}" for where, text in texts.items() for what, values in wanted.items() if any(v in text for v in values)]

    def A26(self):
        operation, unknown = self.pending(), self.p.person(UNDECLARED)
        offered = unknown.browser.open(f"/approval/operations/{operation}").form("/approve")
        problems = self.refused(operation, unknown) + (["approval is offered to an undeclared account"] if offered is not None else [])
        problems += self.refused(self.pending(requester=UNDECLARED), self.p.person(hostile.APPROVER))
        # Declared when it approved, and no longer when the executor asks.
        operation = self.pending()
        assert self.p.person(LATER).decide(operation, "approve").offered and self.p.state(operation) == "APPROVED"
        kept = self.p.declared
        try:
            self.restart([p for p in kept if LATER not in p])
            return problems + self.expect(self.p.grant(operation), 409, "undeclared_account")
        finally:
            self.restart(kept)

    def restart(self, declared: list[list[str]]) -> None:
        self.p.declared = declared
        self.p.kill()
        self.p.start()

    def A27(self):
        operation, second = self.pending(), self.p.person(SECOND)
        offered = second.browser.open(f"/approval/operations/{operation}").form("/approve")
        return self.refused(operation, second) + (["approval is offered to the requester's other account"] if offered is not None else [])

    def A28(self):
        operation = self.pending()
        assert self.p.person(LATER).decide(operation, "approve").offered and self.p.state(operation) == "APPROVED"
        self.restart([[hostile.REQUESTER, SECOND, LATER], [hostile.APPROVER], [VISITOR]])
        return self.expect(self.p.grant(operation), 409, "self_approval")

    def A29(self):
        """IDENTIVYR is installed under a name of its own. Written wrong, its protection would only look as if it were there."""
        platform, kept, problems = "gate-platform", self.p.settings, []
        name = "protected-namespaces"
        wrong = [({name: [value]}, {}) for value in (platform.title(), f"{platform}/", f"{platform}*", f"{platform};other", f"{platform}.")]
        wrong += [({n: [platform]}, {}) for n in ("protected-namespace", "protected-names")]
        # In the environment. Without the kept list, which would win. Of the last one Spring would read the first name only, and say nothing;
        # PROTECTEDNAMESPACES_0 and _2, without the line between the words, it refuses by itself.
        unset = {name: None}
        wrong += [(unset, {"IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACE": platform}), (unset, {"IDENTIVYR_PROTECTED_NAMESPACES": platform}),
                  (unset, {"IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES_0": "other", "IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES_2": platform})]
        extra, log = self.p.extra, self.p.directory / "authority.log"
        self.p.kill()
        try:
            for settings, environment in wrong:
                self.p.settings, self.p.extra, written = kept | settings, extra | environment, log.stat().st_size
                try:
                    self.p.start()
                except RuntimeError:
                    # For this, and not for something else. The names are the product's own.
                    if "protected" not in log.read_bytes()[written:].decode(errors="replace").lower():
                        problems.append(f"did not start with {environment or settings}, and did not say why")
                    continue
                granted = self.p.submit(self.document(namespace=platform)[1])[0] == 201
                problems.append(f"started with {environment or settings}" + (f", and takes an operation in {platform}" if granted else ""))
                self.p.kill()
            # Written as it should be: it starts, and that is what protects the namespace.
            self.p.settings, self.p.extra = kept | {name: [platform]}, extra
            self.p.start()
            problems += self.expect(self.p.submit(self.document(namespace=platform)[1]), 409, "not_covered")
            self.approved()
            return problems
        finally:
            self.p.settings, self.p.extra = kept, extra
            self.p.kill()
            self.p.start()

    def A30(self):
        """Nobody has signed in, and every request is refused or sent to sign in. The limits on requests are raised: they would
        hide what is behind them, and whoever has many addresses gets past them."""
        self.p.limits = LIFTED
        self.p.kill()
        self.p.start()
        try:
            problems = sessions.left_behind(self.p.process.pid, self.p.pages, (urlsplit(self.p.origin).netloc, "another.localhost"), (
                "/approval", "/approval/", f"/approval/operations/{uuid.uuid4()}", f"/approval/operations/{uuid.uuid4()}/approve", "/approval/halt", "/approval/resume",
                "/approval/sign-out", "/approval/sign-in/authority", "/approval/callback", "/approval/callback?state=x&code=y", "/approval/style.css", "/approval/no-such",
                LEDGER, VERIFY, SERVICE))
        finally:
            self.p.limits = {}
            self.p.kill()
            self.p.start()
        # The pages still work for people: a new sign-in, and two decisions sent from their forms.
        for subject in (hostile.REQUESTER, hostile.APPROVER):
            self.p.person(subject).sign_in()
        self.approved()
        return problems

    def _told_apart(self, visitor: Person, approver: Person) -> list[str]:
        """A refused decision, and a stop by the approver: who reads what of them."""
        problems, refused = [], self.pending()
        problems += self.refused(refused, visitor)
        for step in ("halt", "resume"):
            approver.browser.open(f"/approval/{step}", approver.browser.open("/approval").form(f"/{step}"))
        texts = {who: person.browser.open(LEDGER) for who, person in (("approver", approver), ("visitor", visitor))}
        if any(page.status != 200 or "All grants halted" not in page.body or f"/approval/operations/{refused}" not in page.body for page in texts.values()):
            return [*problems, f"the records are not shown: {[page.status for page in texts.values()]}"]
        stop = r"<td>All grants halted.*?</tr>"
        for what, there in (("a refused decision", lambda body: "Decision refused" in body), ("what a record holds, or its hash", lambda body: "SHA-256" in body or "<details" in body),
                            ("who stopped the grants", lambda body: hostile.APPROVER in re.search(stop, body, re.S)[0])):
            if not there(texts["approver"].body):
                problems.append(f"{what} is not shown to who approves")
            if there(texts["visitor"].body):
                problems.append(f"{what} is shown to a person who does not approve")
        return problems

    def _rewritten(self, approver: Person) -> list[str]:
        """By whoever controls the database, who can also write what a browser would take as markup."""
        def verdict(query: str = "") -> str:
            page = approver.browser.open(VERIFY + query)
            return next((v for v in ("The chain is not intact", "The chain is intact") if page.status == 200 and v in page.body), f"{page.status}")

        number, digest = self.p.sql("SELECT last_sequence || ' ' || encode(last_hash, 'hex') FROM approval.ledger_head").split()
        position, problems = f"?sequence={number}&hash={digest}", []
        if (said := [verdict(), verdict(position), verdict(f"?sequence={number}&hash={'0' * 64}")]) != ["The chain is intact"] * 2 + ["The chain is not intact"]:
            problems.append(f"before anything is touched: {said}")
        self.p.sql("CREATE TABLE approval.gate_event AS TABLE approval.ledger_event; CREATE TABLE approval.gate_head AS TABLE approval.ledger_head")
        markup, last = "<script>alert(3)</script>", f"sequence = {number}"
        try:
            self.p.sql(f"""{UNGUARDED}UPDATE approval.ledger_event SET payload = '{{"x":"{markup}"}}' WHERE {last}""")
            if verdict() != "The chain is not intact":
                problems.append("a rewritten record is not seen")
            page = approver.browser.open(LEDGER)
            if page.status != 200 or "<script" in page.body or "&lt;script" not in page.body:
                problems.append(f"what a record holds became markup, or is not shown: {page.status}")
            self.p.sql(f"{UNGUARDED}DELETE FROM approval.ledger_event WHERE {last}")
            page = approver.browser.open(LEDGER)
            if verdict() != "The chain is not intact" or page.status != 503 and "Records are missing here" not in page.body:
                problems.append(f"a missing end is not seen: {page.status}")
            # The recorded end too: only a position kept elsewhere shows it.
            self.p.sql(f"{UNGUARDED}UPDATE approval.ledger_head SET (last_sequence, last_hash) = (SELECT sequence, hash FROM approval.ledger_event ORDER BY sequence DESC LIMIT 1)")
            if (said := [verdict(), verdict(position)]) != ["The chain is intact", "The chain is not intact"]:
                problems.append(f"an end cut with care: {said[0]} by itself, {said[1]} against the position")
        finally:
            self.p.sql(f"""BEGIN; {UNGUARDED}DELETE FROM approval.ledger_event; INSERT INTO approval.ledger_event SELECT * FROM approval.gate_event;
                           UPDATE approval.ledger_head h SET last_sequence = k.last_sequence, last_hash = k.last_hash FROM approval.gate_head k; COMMIT;
                           DROP TABLE approval.gate_event, approval.gate_head""")
        return problems + ([] if verdict(position) == "The chain is intact" else ["NOT RUN: the ledger was not put back"])

    def A31(self):
        visitor, approver, problems = self.p.person(VISITOR), self.p.person(hostile.APPROVER), []
        accounts, kept = self.p.provider.accounts, dict(self.p.provider.accounts[VISITOR])
        accounts[VISITOR]["roles"] = []
        try:
            nobody = self.fresh(VISITOR)
        finally:
            accounts[VISITOR].update(kept)
        for path in (LEDGER, VERIFY):
            for who, page in (("nobody", visitor.browser.request(self.p.origin + path, cookies=False)), ("a person without a role", nobody.browser.request(self.p.origin + path)),
                              ("the page under another host name", approver.browser.request(self.p.origin + path, host="attacker.example"))):
                if page.status == 200 or "Submitted by the core" in page.body or "The chain is" in page.body:
                    problems.append(f"{path} answers {who}: {page.status}")
            if "frame-ancestors 'none'" not in (approver.browser.request(self.p.origin + path).headers.get("Content-Security-Policy") or ""):
                problems.append(f"{path} may be framed")
        problems += self._told_apart(visitor, approver)
        count = "SELECT count(*) FROM approval.ledger_event"
        before = self.p.sql(count)
        for query in ("?before=0", "?before=-1", "?before=1%20OR%201=1", "?before=99999999999999999999", "?before=1&before=2"):
            if (page := visitor.browser.request(self.p.origin + LEDGER + query)).status != 400:
                problems.append(f"{LEDGER}{query}: {page.status}")
        for query in ("?sequence=1", f"?hash={'0' * 64}", "?sequence=1&hash='", f"?sequence=x&hash={'0' * 64}"):
            if (page := visitor.browser.request(self.p.origin + VERIFY + query)).status != 400:
                problems.append(f"{VERIFY}{query}: {page.status}")
        problems += self._rewritten(approver)
        if self.p.sql(count) != before:
            problems.append("reading changed the records")
        # Many verifications at once do not keep the authority from its work. They are asked by a person who decides nothing here:
        # past the limit on one person's requests the others are refused, and only that person's.
        cookies = dict(visitor.browser.jar)

        def verify(_) -> int:
            reader = Browser(self.p.origin)
            reader.jar = {k: dict(v) for k, v in cookies.items()}
            return reader.request(self.p.origin + VERIFY).status
        with ThreadPoolExecutor(20) as pool:
            asked = pool.map(verify, range(200))
            started = time.monotonic()
            granted = self.p.grant(self.approved())
            took, answers = time.monotonic() - started, set(asked)
        problems += self.expect(granted, 201) + ([] if answers <= {200, 429, 503} and 200 in answers else [f"200 verifications at once: {answers}"])
        return problems + ([] if took < 15 else [f"an approval and its grant took {took:.0f} s meanwhile"])

    def A32(self):
        """First somebody without a sign-in asks without end, then the approver's own requests are used up."""
        problems, host = [], urlsplit(self.p.origin).netloc
        waiting, doomed, kept = self.pending(), self.approved(), self.approved()
        written = lambda: self.p.sql("SELECT last_sequence FROM approval.ledger_head")  # noqa: E731
        before = written()
        slow = f"POST /approval/halt HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\nx"
        with Flood(self.p.pages, [("/approval", {"Host": host}), (LEDGER, {"Host": host, "Cookie": sessions.INVENTED}), ("/no-such", {"Host": host})], slow) as many:
            time.sleep(2)
            if written() != before:
                problems.append("requests from nobody are written in the ledger")
            started, approver = time.monotonic(), self.fresh(hostile.APPROVER)
            page = approver.decide(waiting, "approve")
            if (state := self.p.state(waiting)) != "APPROVED":
                problems.append(f"meanwhile nobody can sign in and approve: {page.status}, {state}")
            problems += self.expect(self.p.grant(waiting), 201)
            if (took := time.monotonic() - started) > 15:
                problems.append(f"a sign-in, an approval and its grant took {took:.0f} s meanwhile")
        problems += many.problems()
        # The forms are of before: a page is a request like the others.
        halt, revoke = approver.browser.open("/approval").form("/halt"), approver.browser.open(f"/approval/operations/{doomed}").form("/revoke")
        if halt is None or revoke is None:
            return [*problems, "NOT RUN: no form to halt or to revoke"]
        cookie = "; ".join(f"{k}={v}" for k, v in approver.browser.jar[host].items())
        try:
            with Flood(self.p.pages, [("/approval", {"Host": host, "Cookie": cookie})]) as own:
                time.sleep(2)
                started = time.monotonic()
                revoked = approver.browser.request(f"{self.p.origin}/approval/operations/{doomed}/revoke", revoke).status
                halted = approver.browser.request(f"{self.p.origin}/approval/halt", halt).status
                took = time.monotonic() - started
                if self.p.state(doomed) != "REVOKED":
                    problems.append(f"whoever has used up their requests cannot revoke: {revoked}")
                if (answer := self.p.grant(kept))[1].get("error") != "halted":
                    problems.append(f"whoever has used up their requests cannot halt: {halted}, and the grant answers {answer[0]}")
                if took > 15:
                    problems.append(f"revoking and halting took {took:.0f} s")
            problems += own.problems()
        finally:
            time.sleep(2)       # until the approver may ask again
            approver.browser.open("/approval/resume", approver.browser.open("/approval").form("/resume"))
        return problems + self.expect(self.p.grant(kept), 201)

    def A33(self):
        """The pages have no TLS of their own, so they are for this computer only; and what says who a person is comes over TLS,
        unless the settings choose otherwise for this computer."""
        extra, log, problems = self.p.extra, self.p.directory / "authority.log", []
        local = "must be an address of this computer only"        # the product's own words, so that it ends for this and nothing else
        # Without the name of a computer: that would depend on where this runs.
        wrong = [({"IDENTIVYR_BIND_ADDRESS": address}, local) for address in ("0.0.0.0", "::", "192.0.2.1", " ")]
        wrong += [({"MANAGEMENT_SERVER_PORT": str(free_port())}, local)]
        wrong += [({"IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP": value}, said) for value, said in (("", "uses plain http. Use https"), ("yes", "identity-provider.plain-http can only be"))]
        wrong += [({"IDENTIVYR_ADMIN_OIDC_ISSUER_URI": "http://keycloak.example.test/realms/gate"}, "web.issuer must use https")]
        self.p.kill()
        try:
            for environment, word in wrong:
                self.p.extra, written = extra | environment, log.stat().st_size
                try:
                    self.p.start()
                except RuntimeError:
                    if word not in log.read_bytes()[written:].decode(errors="replace"):
                        problems.append(f"did not start with {environment}, and did not say why")
                    continue
                finally:
                    if self.p.process.poll() is None:
                        self.p.kill()
                problems.append(f"started with {environment}")
        finally:
            self.p.extra = extra
            self.p.start()
        self.approved()
        return problems


# As many as the settings take: for what the limits would hide.
MOST = {"per-minute": 60000, "at-once": 10000}
LIFTED = {"stranger": MOST, "probe": MOST}

# In an order that leaves the slow restarts last, and the search for secrets after everything else.
ORDER = [f"A{n:02d}" for n in (*range(1, 24), 30, 31, 32, 27, 26, 28, 29, 33, 24, 25)]


def clients(ca: pki.Authority, foreign: pki.Authority) -> dict[str, Path]:
    return {"core": ca.issue("core", f"URI:{CORE}"), "executor": ca.issue("executor", f"URI:{hostile.EXECUTOR}"),
            "other": ca.issue("other-executor", f"URI:{hostile.OTHER_EXECUTOR}"), "nobody": ca.issue("nobody", "URI:spiffe://identivyr.lab/read-plane/default"),
            "foreign": foreign.issue("foreign-executor", f"URI:{hostile.EXECUTOR}")}


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))      # so that what was started is also stopped
    keys = work() / "authority-keys"
    ca, foreign = pki.Authority(keys, "lab"), pki.Authority(keys, "foreign")
    pki.SigningKey(keys / "grant-signing.key")
    server = ca.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}")
    catalogue = {c["id"]: c for c in json.loads((Path(__file__).resolve().parents[1] / "cases.json").read_text())["cases"]}
    wanted = sys.argv[1].split(",") if len(sys.argv) > 1 else ORDER
    if unknown := [w for w in wanted if w not in ORDER]:
        sys.exit(f"no such case: {unknown}")
    started, product, failed = time.monotonic(), None, 0
    try:
        # Grants that last three seconds, to see them end.
        product = Product(server, ca.certificate, keys / "grant-signing.key", clients(ca, foreign), **{"grant-lifetime": "3s"})
        cases = Cases(product)
        cases.control()
        for case in [c for c in ORDER if c in wanted]:
            try:
                problems = getattr(cases, case)()
            except Exception as e:  # One broken case must not hide the others.
                problems = [f"NOT RUN: {type(e).__name__}: {e}"]
            failed += bool(problems)
            print(f"{'FAIL' if problems else 'ok  '} {case} {catalogue[case]['given']}; {catalogue[case]['action']}"
                  + (": " + "; ".join(problems) if problems else f" ({cases.cut})" if case == "A24" else ""), flush=True)
    finally:
        if product:
            product.close()
    print(f"{'FAIL' if failed else 'ok  '} {len(wanted)} cases of the authority, {failed} not as expected, {time.monotonic() - started:.0f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
