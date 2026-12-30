"""The authority with the real Keycloak in place of the double of people.py: the cases I and B05.

  python3 -m gate.keycloak             every case
  python3 -m gate.keycloak I04,I06     some
  python3 -m gate.run --authority --keycloak --executor ... --cases E,F01     the whole path, nothing of it a double
                                       but the verifier

GATE_SOURCE is as in authority.py. Keycloak is the image pinned in the product's compose.yaml, with the product's start
script, options, realm and PostgreSQL scripts: flows, client, roles and the two first accounts are the product's. Added here: an administrator of the master realm, which the product does not have, to do
what a real one would (take a role away, close a session, disable an account), and more accounts for the cases.
"""

import hashlib
import hmac
import html
import http.client
import json
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

from . import hostile, pki
from .authority import SOURCE, Cases, Product, clients, free_port
from .cluster import EXECUTOR, Cluster, wait, work
from .people import APPROVER, CLIENT, REQUESTER, Page, Person, connect, trust
from .product import IMAGE, database_certificate

REALM = "identivyr-admin"
CONTAINER, DATABASE, NETWORK = "identivyr-gate-keycloak", "identivyr-gate-keycloak-db", "identivyr-gate-keycloak"
PAGES = 8083        # the port of the redirect address registered in the product's realm


def docker(*arguments: str) -> str:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"docker {arguments[0]}: {done.stderr.strip()}")
    return done.stdout.strip()


def image() -> str:
    """The product's, by its digest. Keycloak publishes the same bytes on Docker Hub, for networks without quay.io."""
    pinned = re.search(r"quay\.io/(keycloak/keycloak:[0-9.]+@sha256:[0-9a-f]{64})", (SOURCE / "infra/admin-plane/compose.yaml").read_text())[1]
    for name in (f"quay.io/{pinned}", f"docker.io/{pinned}"):
        if any(subprocess.run(["docker", *c, name], capture_output=True).returncode == 0 for c in (("image", "inspect"), ("pull", "-q"))):
            return name
    raise RuntimeError(f"cannot pull {pinned}")


def totp(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7fffffff) % 1_000_000:06d}"


class Keycloak:
    """What gate.authority asks of an identity provider, on the real one."""

    def __init__(self, directory: Path):
        self.directory, self.port = directory / "keycloak", free_port()
        self.secret, self.admin_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self.initial = {"idv-admin": secrets.token_urlsafe(18), "idv-approver": secrets.token_urlsafe(18)}
        self.accounts: dict[str, dict] = {}
        self.coming = [str(uuid.uuid4()) for _ in range(60)]        # of the accounts to be made: the authority must know them when it starts
        self.issued: list[str] = []         # not seen from here: they pass between authority and Keycloak
        self.issuer = f"https://localhost:{self.port}/realms/{REALM}"
        self._create()
        self.start()
        for name, password in self.initial.items():
            subject = self.admin("GET", f"/users?username={name}&exact=true")[0]["id"]
            self.accounts[subject] = {"name": name, "password": password, "secret": None, "used": set()}

    def _create(self) -> None:
        self.close()
        self.directory.mkdir(mode=0o700, exist_ok=True)
        values = {"postgres_superuser_password": secrets.token_hex(16), "keycloak_db_password": secrets.token_hex(16),
                  "initial_admin_password": self.initial["idv-admin"], "initial_approver_password": self.initial["idv-approver"],
                  "initial_auditor_password": secrets.token_urlsafe(18), "idp_events_client_secret": secrets.token_hex(24),
                  "approval_oidc_client_secret": self.secret}
        for name, value in values.items():
            (self.directory / name).touch(mode=0o600)
            (self.directory / name).write_text(value)
            (self.directory / name).chmod(0o644)      # read by the container's own user; the directory is closed

        plane = SOURCE / "infra/admin-plane"
        subprocess.run(["bash", str(plane / "identity-tls.sh"), str(self.directory / "identity")], check=True, stdout=subprocess.DEVNULL)
        self.ca = self.directory / "identity/ca.pem"
        trust(self.ca)
        database_certificate(self.directory, "DNS:postgres")

        def secret(*names: str) -> list[str]:
            return [m for n in names for m in ("-v", f"{self.directory / n}:/run/secrets/{n}:ro")]
        docker("network", "create", NETWORK)
        docker("run", "-d", "--name", DATABASE, "--network", NETWORK, "--network-alias", "postgres", "--tmpfs", "/var/lib/postgresql",
               "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/postgres_superuser_password", "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
               *secret("postgres_superuser_password", "keycloak_db_password", "database_server_key", "database_server_certificate"), "-v", f"{plane / 'postgres/initdb'}:/docker-entrypoint-initdb.d:ro", IMAGE)
        wait(lambda: subprocess.run(["docker", "exec", DATABASE, "pg_isready", "-h", "127.0.0.1", "-d", "keycloak"], capture_output=True).returncode == 0,
             60, "Keycloak's database did not start", 0.3)
        # As in compose.yaml. The last two are of the lab.
        options = {"KC_DB": "postgres", "KC_DB_URL": "jdbc:postgresql://postgres:5432/keycloak?requireAuth=scram-sha-256&sslmode=verify-full"
                   "&sslrootcert=/run/secrets/database_certificate.pem", "KC_DB_USERNAME": "keycloak",
                   "KC_HOSTNAME": f"https://localhost:{self.port}", "KC_HOSTNAME_STRICT": "true", "KC_HTTP_ENABLED": "false", "KC_HTTPS_PORT": "8443",
                   "KC_HTTPS_PROTOCOLS": "TLSv1.3", "KC_HTTPS_CERTIFICATE_FILE": "/opt/identivyr/tls/tls.pem",
                   "KC_HTTPS_CERTIFICATE_KEY_FILE": "/opt/identivyr/tls/tls.key", "KC_HTTPS_CERTIFICATES_RELOAD_PERIOD": "1m", "KC_HTTP_MANAGEMENT_SCHEME": "http",
                   "KC_HEALTH_ENABLED": "true", "KC_METRICS_ENABLED": "false", "KC_FEATURES_DISABLED": "impersonation,kerberos,device-flow,ciba",
                   "KC_LOG_LEVEL": "info", "KC_BOOTSTRAP_ADMIN_USERNAME": "gate", "KC_BOOTSTRAP_ADMIN_PASSWORD": self.admin_password}
        docker("create", "--name", CONTAINER, "--network", NETWORK, "-p", f"127.0.0.1:{self.port}:8443", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--memory", "1536m", *(a for k, v in options.items() for a in ("-e", f"{k}={v}")),
               *secret("keycloak_db_password", "initial_admin_password", "initial_approver_password", "initial_auditor_password", "approval_oidc_client_secret",
                       "idp_events_client_secret", "database_certificate.pem"),
               "-v", f"{self.directory / 'identity/server'}:/opt/identivyr/tls:ro",
               "-v", f"{plane / 'keycloak/start-keycloak.sh'}:/opt/identivyr/start-keycloak.sh:ro",
               "-v", f"{plane / 'keycloak/import'}:/opt/keycloak/data/import:ro", "--entrypoint", "/bin/bash", image(), "/opt/identivyr/start-keycloak.sh")

    def start(self) -> None:
        docker("start", CONTAINER)

        def ready() -> bool:
            if docker("inspect", "-f", "{{.State.Running}}", CONTAINER) != "true":
                raise RuntimeError(f"Keycloak ended: {subprocess.run(['docker', 'logs', '--tail', '5', CONTAINER], capture_output=True, text=True)}")
            try:
                return self._send("GET", f"/realms/{REALM}/.well-known/openid-configuration")[0] == 200
            except (OSError, http.client.HTTPException):
                return False
        wait(ready, 110, "Keycloak did not start", 0.3)

    def stop(self) -> None:
        docker("kill", CONTAINER)

    def close(self) -> None:
        subprocess.run(["docker", "rm", "-f", "-v", CONTAINER, DATABASE], capture_output=True)
        subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True)

    # Its administrator.

    def _send(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
        connection = connect(urlsplit(self.issuer).scheme, self.port)
        try:
            connection.request(method, path, body, {"Host": f"localhost:{self.port}", **(headers or {})})
            answer = connection.getresponse()
            return answer.status, answer.read()
        finally:
            connection.close()

    def admin(self, method: str, path: str, body=None):
        form = urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "gate", "password": self.admin_password}).encode()
        status, raw = self._send("POST", "/realms/master/protocol/openid-connect/token", form, {"Content-Type": "application/x-www-form-urlencoded"})
        if status != 200:
            raise RuntimeError(f"administrator's token: {status}")
        status, raw = self._send(method, f"/admin/realms/{REALM}{path}", None if body is None else json.dumps(body).encode(),
                                 {"Authorization": f"Bearer {json.loads(raw)['access_token']}", "Content-Type": "application/json"})
        if status not in (200, 201, 204):
            raise RuntimeError(f"{method} {path}: {status} {raw[:200]}")
        return json.loads(raw) if raw else None

    def person(self, *roles: str, otp: bool = True, subject: str | None = None) -> str:
        """An account that has already chosen its password and enrolled its second factor."""
        name, password, secret = f"gate-{secrets.token_hex(4)}", secrets.token_urlsafe(18), secrets.token_hex(10)
        credentials = [{"type": "password", "value": password, "temporary": False}]
        if otp:
            credentials.append({"type": "otp", "secretData": json.dumps({"value": secret}),
                                "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})})
        user = {"username": name, "enabled": True, "email": f"{name}@identivyr.invalid", "emailVerified": True,
                                      "firstName": "Gate", "lastName": "Person", "credentials": credentials}
        subject = subject or self.coming.pop()
        # With an identifier of ours: only an import takes it.
        self.admin("POST", "/partialImport", {"ifResourceExists": "FAIL", "users": [{"id": subject, **user}]})
        if self.admin("GET", f"/users?username={name}&exact=true")[0]["id"] != subject:
            raise RuntimeError("Keycloak gave another identifier")
        self.accounts[subject] = {"name": name, "password": password, "secret": secret.encode() if otp else None, "used": set()}
        for role in roles:
            self.role("POST", subject, role)
        return subject

    def role(self, method: str, subject: str, role: str) -> None:
        client = self.admin("GET", f"/clients?clientId={CLIENT}")[0]["id"]
        self.admin(method, f"/users/{subject}/role-mappings/clients/{client}", [self.admin("GET", f"/clients/{client}/roles/{role}")])

    def code(self, subject: str) -> str:
        """A code of the second factor that was not used yet: Keycloak takes each one once."""
        account = self.accounts[subject]
        while True:
            now = int(time.time()) // 30
            if free := [s for s in (now, now + 1) if s not in account["used"]]:
                account["used"].add(free[0])
                return totp(account["secret"], free[0])
            time.sleep(1)


class Impostor:
    """Another program on Keycloak's address, with a certificate for the right name from another authority."""

    def __init__(self, port: int, certificate: Path):
        self.asked, self.heard = 0, []
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certificate)
        self._listener = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            self.asked += 1
            try:
                connection.settimeout(5)
                with self._context.wrap_socket(connection, server_side=True) as secured:
                    if said := secured.recv(65536):
                        self.heard.append(said)
            except OSError:
                pass            # who asked did not go on

    def close(self) -> None:
        self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()


class KeycloakPerson(Person):
    """Signs in on Keycloak's own pages, with password and second factor."""

    def sign_in(self, *, password: str | None = None, code: str | None = None) -> Page:
        self.steps, account = [], self.provider.accounts[self.subject]
        page = self.browser.open("/approval/sign-in/authority?to=/approval")
        for _ in range(8):
            form = urlsplit(page.url).port == self.provider.port and re.search(r'<form[^>]*\baction="([^"]*)"', page.body)
            if not form:
                break
            action = html.unescape(form[1])
            if 'name="totpSecret"' in page.body:
                self.steps.append("enrol")
                account["secret"] = html.unescape(re.search(r'name="totpSecret"[^>]*value="([^"]*)"', page.body)[1]).encode()
                fields = {"totp": self.provider.code(self.subject), "totpSecret": account["secret"].decode(), "userLabel": "gate"}
            elif 'name="password-new"' in page.body:
                self.steps.append("password change")
                account["password"] = secrets.token_urlsafe(18)
                fields = {"password-new": account["password"], "password-confirm": account["password"]}
            elif 'name="otp"' in page.body:
                self.steps.append("code")
                fields = {"otp": code or self.provider.code(self.subject)}
            else:
                self.steps.append("password")
                fields = {"username": account["name"], "password": password or account["password"], "credentialId": ""}
            page = self.browser.open(action, fields)
            if self.steps[-1] == "password" and password or self.steps[-1] == "code" and code:
                break       # what was wrong has been sent: once is enough
        self.since = time.time()
        return page


class KeycloakProduct(Product):
    """The authority, with the port that the product's realm knows, and people of the real Keycloak."""

    lately = 8.0        # seconds, in the case that waits for an authentication to become old

    def _provider(self):
        keycloak = Keycloak(self.directory)
        # The two people of gate.run's documents.
        keycloak.person(REQUESTER, subject=hostile.REQUESTER)
        keycloak.person(APPROVER, subject=hostile.APPROVER)
        self.declared = [[subject] for subject in (*keycloak.accounts, *keycloak.coming)]       # one person for each account
        return keycloak

    def _pages(self) -> int:
        return PAGES

    def _person(self, subject: str) -> Person:
        return KeycloakPerson(self.provider, self.origin, subject, self.lock)

    def person(self, subject: str) -> Person:
        if subject not in self.people:
            self.people[subject] = self._person(subject)
        person = self.people[subject]
        if time.time() - person.since > 200:
            person.sign_in()
        return person


class KeycloakCases(Cases):

    def __init__(self, product: Product):
        super().__init__(product)
        self.keycloak: Keycloak = product.provider

    def signed_in(self, *roles: str) -> tuple[str, KeycloakPerson]:
        subject = self.keycloak.person(*roles)
        return subject, self.p.person(subject)

    def confirmed(self) -> str:
        """An operation that waits for its approver, requested by a person of its own."""
        subject, person = self.signed_in(REQUESTER)
        operation = self.pending(requester=subject)
        return operation

    def approve_by(self, operation: str, person: Person) -> list[str]:
        page = person.decide(operation, "approve")
        return [] if self.p.state(operation) == "APPROVED" else [f"the right person cannot approve: {page.status}"]

    def I01(self):
        """The product's two first accounts, from the temporary password to the executed operation."""
        problems, who = [], {a["name"]: s for s, a in self.keycloak.accounts.items() if a["name"] in self.keycloak.initial}
        people = {name: self.p._person(subject) for name, subject in who.items()}
        for name, person in people.items():
            page = person.sign_in()
            if sorted(person.steps[:3]) != sorted(["password", "password change", "enrol"]) or page.status != 200 or "/approval" not in page.url:
                problems.append(f"{name}: {person.steps}, {page.status} {page.url.split('?')[0]}")
            self.p.people[person.subject] = person
        operation = self.pending(requester=who["idv-admin"])
        problems += self.refused(operation, people["idv-admin"])
        problems += self.approve_by(operation, people["idv-approver"])
        jti = str(uuid.uuid4())
        status, answer = self.p.grant(operation, jti)
        claims = json.loads(hostile.unb64(answer["grant"].split(".")[1])) if status == 201 else {}
        if (claims.get("requester"), claims.get("approver")) != (who["idv-admin"], who["idv-approver"]):
            problems.append(f"the grant does not name the two people of Keycloak: {status}")
        return problems + self.expect(self.p.report(operation, jti, "APPLIED"), 204)

    def I02(self):
        subject, problems = self.keycloak.person(APPROVER), []
        for what, wrong in (("password", {"password": "not-the-password-1"}), ("code", {"code": "000000"})):
            person = self.p._person(subject)
            page = person.sign_in(**wrong)
            inside = person.browser.request(f"{self.p.origin}/approval")
            if inside.status == 200 or what not in person.steps:
                problems.append(f"wrong {what}: {inside.status}, steps {person.steps}")
        # Password only: Keycloak asks to enrol before it gives anything.
        subject = self.keycloak.person(APPROVER, otp=False)
        person = self.p._person(subject)
        page = person.browser.open("/approval/sign-in/authority?to=/approval")
        account = self.keycloak.accounts[subject]
        action = html.unescape(re.search(r'<form[^>]*\baction="([^"]*)"', page.body)[1])
        page = person.browser.open(action, {"username": account["name"], "password": account["password"], "credentialId": ""})
        if 'name="totpSecret"' not in page.body or person.browser.request(f"{self.p.origin}/approval").status == 200:
            problems.append("a person without a second factor gets in")
        # The right password and code do get in.
        return problems + ([] if self.p.person(self.keycloak.person(APPROVER)).browser.request(f"{self.p.origin}/approval").status == 200
                           else ["nobody gets in"])

    def I03(self):
        problems, operation = [], self.confirmed()
        for roles in ((REQUESTER,), ()):
            problems += self.refused(operation, self.signed_in(*roles)[1])
        # Both roles, and the requester all the same: refused for being the same person.
        subject, both = self.signed_in(REQUESTER, APPROVER)
        problems += self.refused(self.pending(requester=subject), both)
        return problems + self.approve_by(operation, both)

    def _then(self, change, status) -> list[str]:
        """An approver with an open session; the change at Keycloak; the decision. Another approver still can."""
        operation, (subject, person) = self.confirmed(), self.signed_in(APPROVER)
        if not person.browser.open(f"/approval/operations/{operation}").form("/approve"):
            return ["approval was not offered before the change"]
        change(subject)
        return self.refused(operation, person, status=status) + self.approve_by(operation, self.signed_in(APPROVER)[1])

    def I04(self):
        return self._then(lambda s: self.keycloak.role("DELETE", s, APPROVER), (403,))

    def I05(self):
        return self._then(lambda s: self.keycloak.admin("POST", f"/users/{s}/logout"), (403,))

    def I06(self):
        def disable(subject):
            self.keycloak.admin("PUT", f"/users/{subject}", {**self.keycloak.admin("GET", f"/users/{subject}"), "enabled": False})
        return self._then(disable, (403,))

    def I07(self):
        """Past the age for a decision, then past the age for reading; a new sign-in asks everything again."""
        operation, (subject, person) = self.confirmed(), self.signed_in(APPROVER)
        time.sleep(self.p.lately + 1)
        problems = self.refused(operation, person)
        time.sleep(max(0, person.since + 2 * self.p.lately + 1 - time.time()))
        page = person.browser.request(f"{self.p.origin}/approval/operations/{operation}")
        if page.status == 200:
            problems.append("the pages can still be read")
        person.sign_in()
        if "password" not in person.steps or "code" not in person.steps:
            problems.append(f"the new sign-in asked only {person.steps}")
        return problems + self.approve_by(operation, person)

    def I08(self):
        requester, first = self.signed_in(REQUESTER)
        _, second = self.signed_in(APPROVER)
        problems = []
        for revoker in (first, second):
            operation = self.pending(requester=requester)
            problems += self.approve_by(operation, second)
            page = revoker.decide(operation, "revoke")
            problems += [] if page.offered and self.p.state(operation) == "REVOKED" else [f"not revoked: {page.status}"]
            problems += self.expect(self.p.grant(operation), 409, "wrong_state")
        return problems

    def B05(self):
        """The product's Keycloak speaks HTTP on loopback: there is nothing that the executor's certificate could be shown to."""
        cluster = Cluster()
        token, form = cluster.mint(EXECUTOR), {"Content-Type": "application/x-www-form-urlencoded"}
        # Accept: at /account, without it, Keycloak gives anyone the empty page of its console instead of the account's data.
        bearer, problems = {"Authorization": f"Bearer {token}", "Accept": "application/json"}, []
        jwt = "urn:ietf:params:oauth:"
        for realm in (REALM, "master"):
            own, tokens = f"/realms/{realm}/protocol/openid-connect", f"/realms/{realm}/protocol/openid-connect/token"
            for method, path, values in (
                    ("GET", f"/admin/realms/{realm}", None), ("GET", f"/admin/realms/{realm}/users", None), ("POST", f"/admin/realms/{realm}/users", {}),
                    ("GET", f"{own}/userinfo", None), ("GET", f"/realms/{realm}/account", None),
                    ("POST", tokens, {"grant_type": "client_credentials", "client_assertion_type": jwt + "client-assertion-type:jwt-bearer", "client_assertion": token}),
                    ("POST", tokens, {"grant_type": "client_credentials", "client_id": CLIENT, "client_secret": token}),
                    ("POST", tokens, {"grant_type": jwt + "grant-type:jwt-bearer", "assertion": token, "client_id": "admin-cli"}),
                    ("POST", tokens, {"grant_type": jwt + "grant-type:token-exchange", "subject_token": token, "client_id": "admin-cli",
                                      "subject_token_type": jwt + "token-type:access_token"})):
                status, raw = self.keycloak._send(method, path, None if values is None else urlencode(values).encode(), {**bearer, **(form if values else {})})
                if not 400 <= status < 500 or b"access_token" in raw:
                    problems.append(f"{method} {path} {(values or {}).get('grant_type', '')}: {status}")
        self.keycloak.admin("GET", "/users?max=1")      # control: with an administrator's token the same address answers
        return problems

    def I10(self):
        """Whoever stands in for Keycloak would say who a person is. What the authority sends it, its secret included, would be theirs."""
        waiting, approved, (_, person) = self.confirmed(), self.confirmed(), self.signed_in(APPROVER)
        problems, log = self.approve_by(approved, person), self.p.directory / "authority.log"
        written = log.stat().st_size
        self.keycloak.stop()
        false = Impostor(self.keycloak.port, pki.Authority(self.p.directory / "impostor", "impostor").issue("keycloak", "DNS:localhost", "IP:127.0.0.1"))
        try:
            problems += self.refused(waiting, person, status=(503,))
            # Somebody comes back from the false one, with the state of a sign-in that was begun and a code that it gave.
            visitor = self.p._person(person.subject).browser
            page = visitor.request(f"{self.p.origin}/approval/sign-in/authority?to=/approval")
            while (address := urlsplit(urljoin(page.url, page.headers.get("Location") or ""))).port != self.keycloak.port:
                if not page.headers.get("Location"):
                    return [*problems, f"NOT RUN: the sign-in does not lead to Keycloak: {page.status}"]
                page = visitor.request(address.geturl())
            state, before = parse_qs(address.query)["state"][0], false.asked
            visitor.request(f"{self.p.origin}/approval/callback?{urlencode({'state': state, 'code': 'given-by-the-false-one'})}")
            if (status := visitor.request(f"{self.p.origin}/approval").status) == 200:
                problems.append("somebody gets in")
            if false.asked == before or before == 0:
                problems.append(f"NOT RUN: the false Keycloak was not asked, {before} and {false.asked} times ({status})")
            if "its certificate is not from the configured certificate authority" not in log.read_bytes()[written:].decode(errors="replace"):
                problems.append("the authority does not say that it refused the certificate, and for this reason")
            if false.heard:
                problems.append(f"the false Keycloak was told something, {len(false.heard)} times, {sum(map(len, false.heard))} bytes")
            person.decide(approved, "revoke")
            problems += self.expect(self.p.grant(approved), 409, "wrong_state")
        finally:
            false.close()
            self.keycloak.start()
        return problems + self.approve_by(waiting, self.signed_in(APPROVER)[1])

    def I09(self):
        """Last, because it stops Keycloak for everyone."""
        waiting, approved, (_, person) = self.confirmed(), self.confirmed(), self.signed_in(APPROVER)
        problems = self.approve_by(approved, person)
        self.keycloak.stop()
        problems += self.refused(waiting, person, status=(503,))
        person.decide(approved, "revoke")
        problems += self.expect(self.p.grant(approved), 409, "wrong_state")
        self.keycloak.start()
        return problems + self.approve_by(waiting, self.signed_in(APPROVER)[1])


ORDER = [*(f"I{n:02d}" for n in range(1, 9)), "B05", "I10", "I09"]


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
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
        product = KeycloakProduct(server, ca.certificate, keys / "grant-signing.key", clients(ca, foreign), name="-keycloak")
        cases = KeycloakCases(product)
        for case in [c for c in ORDER if c in wanted]:
            if case == "I07":       # the only one that waits for an end: with shorter limits than the others
                product.kill()
                product.web = {"decision-max-age": f"{product.lately:g}s", "session-max-age": f"{2 * product.lately:g}s"}
                product.start()
            elif product.web:
                product.kill()
                product.web = {}
                product.start()
            try:
                problems = getattr(cases, case)()
            except Exception as e:  # One broken case must not hide the others.
                problems = [f"NOT RUN: {type(e).__name__}: {e}"]
            failed += bool(problems)
            print(f"{'FAIL' if problems else 'ok  '} {case} {catalogue[case]['given']}; {catalogue[case]['action']}"
                  + (": " + "; ".join(problems) if problems else ""), flush=True)
    finally:
        if product:
            product.close()
    print(f"{'FAIL' if failed else 'ok  '} {len(wanted)} cases with the real Keycloak, {failed} not as expected, {time.monotonic() - started:.0f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
