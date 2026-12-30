#!/usr/bin/env python3
"""Proves keycloak_backup.py on the running lab, with people who sign in on the real Keycloak (NFR-013).

  keycloak_backup_check.py   needs a lab that is up and migrated, with ports 8083 and IDV_LAB_CORE_PORT free, and the built
                             jars of core-app and approval-authority-app. Deletes Keycloak's database of the lab project,
                             more than once, so it refuses the default project.

The accounts, the roles and the flows are the product's. Added here, as in the remediation gate: an administrator of the
master realm, who does what a real one would, and one account for each thing that an old copy brings back. The authority is
the product's, started by the gate with a database of its own; the core is the lab's.
"""

import base64
import contextlib
import hashlib
import html
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import keycloak_backup
from keycloak_backup import DUMP, KEYCLOAK
from maintenance import HERE, PROJECT, REPOSITORY, SECRETS, Failure

sys.path.insert(0, str(HERE.parent / "remediation-gate"))
os.environ["GATE_WORK"] = tempfile.mkdtemp(prefix="idv-keycloak-backup-")
from gate import hostile, pki  # noqa: E402
from gate.authority import Cases, Product, clients  # noqa: E402
from gate.cluster import work  # noqa: E402
from gate.keycloak import Keycloak, KeycloakPerson  # noqa: E402
from gate.people import APPROVER, REQUESTER, Browser, trust  # noqa: E402

CORE_PORT = os.environ.get("IDV_LAB_CORE_PORT", "18080")
CONSOLE, CONSOLE_PAGE = "identivyr-admin-web", "http://localhost:4200/"


def check(condition, text):
    if not condition:
        raise Failure(f"not true: {text}")
    print(f"ok   {text}", flush=True)


said = []       # everything that the command printed, to look for secrets in it


def quietly(call, *arguments):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        call(*arguments)
    said.append(out.getvalue())
    return out.getvalue()


def refused(text, call, *arguments):
    try:
        quietly(call, *arguments)
    except (Failure, OSError, ValueError) as e:
        said.append(str(e))
        check(text in str(e), f"refused: {str(e)[:170]}")
    else:
        raise Failure(f"not refused: {text}")


class Lab(Keycloak):
    """The lab's own Keycloak, in place of the one that the gate makes."""

    def __init__(self):
        self.directory, self.port = work(), int(os.environ.get("IDV_LAB_KEYCLOAK_PORT", "8180"))
        self.admin_password, self.secret = secrets.token_urlsafe(24), (SECRETS / "approval-runtime/approval_oidc_client_secret").read_text().strip()
        self.issuer, self.accounts, self.coming, self.issued = f"https://localhost:{self.port}/realms/identivyr-admin", {}, [], []
        self.ca = SECRETS / "identity-tls/ca.pem"
        trust(self.ca)
        self.override = self.directory / "administrator.json"
        self.override.write_text(json.dumps({"services": {"keycloak": {"environment": {
            "KC_BOOTSTRAP_ADMIN_USERNAME": "gate", "KC_BOOTSTRAP_ADMIN_PASSWORD": self.admin_password}}}}))

    def compose(self, *arguments):
        subprocess.run(["docker", "compose", "--project-name", PROJECT, "--project-directory", str(HERE), "-f", str(HERE / "compose.yaml"),
                        "-f", str(self.override), *arguments], check=True, capture_output=True)

    def start(self, service="keycloak"):
        self.compose("up", "--detach", "--wait", "--wait-timeout", "180", service)

    def stop(self):
        self.compose("stop", "keycloak")

    def close(self):
        pass

    def lose_everything(self):
        self.compose("rm", "--stop", "--force", "keycloak", "postgres")
        subprocess.run(["docker", "volume", "rm", f"{PROJECT}_pg-data"], check=True, capture_output=True)

    def named(self, name):
        return next(subject for subject, account in self.accounts.items() if account["name"] == name)

    def first_people(self):
        for name, file in (("idv-admin", "initial_admin_password"), ("idv-approver", "initial_approver_password")):
            subject = self.admin("GET", f"/users?username={name}&exact=true")[0]["id"]
            self.accounts[subject] = {"name": name, "password": (SECRETS / file).read_text().strip(), "secret": None, "used": set()}

    def keys(self):
        return sorted(key["kid"] for key in json.loads(self._send("GET", "/realms/identivyr-admin/protocol/openid-connect/certs")[1])["keys"])

    # The console's sign-in: authorization code with PKCE, password and second factor.

    def sign_in(self, subject, browser=None):
        """The tokens, or in one word where it stopped. A browser given here keeps the session at Keycloak."""
        account, browser = self.accounts[subject], browser or Browser(self.issuer)
        b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
        verifier, asked_before, fields = b64(secrets.token_bytes(32)), None, None
        url = f"{self.issuer}/protocol/openid-connect/auth?" + urlencode({
            "response_type": "code", "client_id": CONSOLE, "redirect_uri": CONSOLE_PAGE, "scope": "openid", "acr_values": "mfa", "state": "s", "nonce": "n",
            "code_challenge": b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
        for _ in range(20):
            if url.startswith(CONSOLE_PAGE):
                status, answer = self.token(grant_type="authorization_code", code=parse_qs(urlsplit(url).query)["code"][0], redirect_uri=CONSOLE_PAGE,
                                            code_verifier=verifier)
                return answer if status == 200 else "code"
            page, fields = browser.request(url, fields), None
            if page.headers.get("Location"):
                url = urljoin(url, page.headers["Location"])
                continue
            form = re.search(r'<form[^>]*\baction="([^"]*)"', page.body)
            if not form:
                return "page"
            url = html.unescape(form[1])
            asks = next((n for n in ("totpSecret", "password-new", "otp", "password") if f'name="{n}"' in page.body), "page")
            if asks == asked_before:
                return asks         # refused: once is enough
            asked_before = asks
            if asks == "otp":
                fields = {"otp": self.code(subject)}
            elif asks == "password":
                fields = {"username": account["name"], "password": account["password"], "credentialId": ""}
            else:
                return asks
        return "loop"

    def token(self, **values):
        status, raw = self._send("POST", "/realms/identivyr-admin/protocol/openid-connect/token", urlencode({"client_id": CONSOLE, **values}).encode(),
                                 {"Content-Type": "application/x-www-form-urlencoded"})
        return status, json.loads(raw)

    def refresh(self, tokens):
        return self.token(grant_type="refresh_token", refresh_token=tokens["refresh_token"])[0]

    def userinfo(self, tokens):
        return self._send("GET", "/realms/identivyr-admin/protocol/openid-connect/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"})[0]


class Authority(Product):
    """The product's authority, with the lab's Keycloak and one person for each account."""

    def __init__(self, lab, *arguments, **settings):
        self.lab = lab
        super().__init__(*arguments, name="-keycloak-backup", **settings)

    def _provider(self):
        self.declared = [[subject] for subject in self.lab.accounts]
        return self.lab

    def _pages(self):
        return 8083         # the port of the redirect address registered in the product's realm

    def _person(self, subject):
        return KeycloakPerson(self.lab, self.origin, subject, self.lock)


def core_answers(tokens):
    request = urllib.request.Request(f"http://127.0.0.1:{CORE_PORT}/api/v1/admin/session", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status
    except urllib.error.HTTPError as e:
        return e.code


@contextlib.contextmanager
def running_core():
    jar = next((REPOSITORY / "backend/apps/core-app/target").glob("core-app-*-exec.jar"))
    environment = {**os.environ, "IDENTIVYR_CORE_SECRETS_DIR": str(SECRETS / "core-runtime"), "IDENTIVYR_CORE_PORT": CORE_PORT,
                   "IDENTIVYR_VIEWED_OBJECT_KEYS_FILE": str(SECRETS / "core-viewed-objects/viewed_object_keys"),
                   "IDENTIVYR_PLATFORM_DB_PORT": os.environ.get("IDV_LAB_PLATFORM_DB_PORT", "15432"),
                   "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": f"https://localhost:{os.environ.get('IDV_LAB_KEYCLOAK_PORT', '8180')}/realms/identivyr-admin"}
    with (work() / "core.log").open("wb") as log:
        process = subprocess.Popen(["java", "-jar", str(jar)], env=environment, stdout=log, stderr=log)
    try:
        for _ in range(90):
            with contextlib.suppress(OSError):
                if urllib.request.urlopen(f"http://127.0.0.1:{CORE_PORT}/actuator/health/readiness", timeout=2).status == 200:
                    break
            if process.poll() is not None:
                raise Failure("the core ended: is the lab migrated?")
            time.sleep(1)
        yield
    finally:
        process.kill()
        process.wait()


def decide(authority, lab, text):
    """The two people take one decision: who asks cannot approve, the other can."""
    cases, requester, approver = Cases(authority), lab.named("idv-admin"), lab.named("idv-approver")
    for subject in (requester, approver):
        page = authority.people[subject].sign_in()
        check(page.status == 200 and "/approval" in page.url and "enrol" not in authority.people[subject].steps,
              f"{text}: {lab.accounts[subject]['name']} signs in to the authority with password and second factor")
    operation = cases.pending(requester=requester)
    problems = cases.refused(operation, authority.people[requester])
    check(not problems, f"{text}: who asked cannot approve {problems or ''}")
    authority.people[approver].decide(operation, "approve")
    check(authority.state(operation) == "APPROVED", f"{text}: the other person approves")


def interrupted(copy, how):
    """Holds the restore in the middle of its transaction, ends it, and lets the database go on."""
    holder = subprocess.Popen(KEYCLOAK.command("psql", "--no-psqlrc", "-qtAX", "-d", "keycloak"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    holder.stdin.write("BEGIN; LOCK TABLE user_entity IN ACCESS SHARE MODE; SELECT 'held';\n")
    holder.stdin.flush()
    holder.stdout.readline()
    waiting = "SELECT count(*) FROM pg_stat_activity WHERE usename = 'keycloak' AND wait_event_type = 'Lock'"
    process = subprocess.Popen([sys.executable, str(HERE / "keycloak_backup.py"), "restore", str(copy), "--replace-accounts"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    until = time.monotonic() + 30
    while KEYCLOAK.psql(waiting) == "0":
        if time.monotonic() > until or process.poll() is not None:
            raise Failure("the restore did not reach its transaction")
        time.sleep(0.1)
    how(process)
    check(process.wait(60) != 0, "the restore that was cut does not say that it succeeded")
    with contextlib.suppress(OSError):
        holder.stdin.close()
    holder.wait()


def settled():
    """Waits until PostgreSQL has ended what the cut restore left behind."""
    until = time.monotonic() + 30
    while KEYCLOAK.psql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'keycloak'") != "0":
        if time.monotonic() > until:
            raise Failure("the session of the cut restore is still open")
        time.sleep(0.1)


def altered(copy, where, change):
    """A copy with another manifest or another dump."""
    shutil.rmtree(where, ignore_errors=True)
    shutil.copytree(copy, where)
    manifest = json.loads((where / "manifest.json").read_text())
    change(where, manifest)
    if (where / "manifest.json").exists():
        (where / "manifest.json").write_text(json.dumps(manifest))
    return where


def main():
    if PROJECT == "identivyr-admin":
        raise Failure("set IDV_LAB_PROJECT: this check deletes the accounts of its project")
    lab = Lab()
    keys = work() / "keys"
    ca, foreign = pki.Authority(keys, "lab"), pki.Authority(keys, "foreign")
    pki.SigningKey(keys / "grant-signing.key")
    server = ca.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}")
    authority = None
    try:
        lab.lose_everything()
        lab.start()
        lab.first_people()
        people = {what: lab_person(lab, *roles) for what, roles in (("password", ()), ("factor", ()), ("disabled", ()), ("action", ()), ("role", (APPROVER,)),
                                                                   ("deleted", ()), ("session", ()))}
        authority = Authority(lab, server, ca.certificate, keys / "grant-signing.key", clients(ca, foreign))
        with running_core():
            run(lab, people, authority)
    finally:
        if authority:
            authority.close()
        shutil.rmtree(work())
    print("keycloak backup check: passed")


def lab_person(lab, *roles):
    lab.coming.append(f"00000000-aaaa-4bbb-8ccc-{secrets.token_hex(6)}")
    return lab.person(*roles)


def run(lab, people, authority):
    folder = work() / "copies"
    for subject in (lab.named("idv-admin"), lab.named("idv-approver")):
        authority.people[subject].sign_in()
        check("enrol" in authority.people[subject].steps, f"{lab.accounts[subject]['name']} chooses a password and enrols a second factor")
    decide(authority, lab, "before")
    admin, approver, kid = lab.named("idv-admin"), lab.named("idv-approver"), lab.keys()

    # --- The copy
    refused("does not belong in the repository", keycloak_backup.backup, REPOSITORY / ".lab-data")
    closed_later = lab.sign_in(people["session"])
    check(lab.refresh(closed_later) == 200, "an account has an open session while the copy is made")
    closed_later = lab.sign_in(people["session"])
    quietly(keycloak_backup.backup, folder)
    copy = next(folder.iterdir())
    check(all((p.stat().st_mode & 0o077) == 0 for p in [copy, *copy.iterdir()]), "the copy is readable by its owner only")
    plain = KEYCLOAK.run("pg_restore", "--file=-", input=(copy / DUMP).read_bytes())
    held = KEYCLOAK.psql("SELECT string_agg(DISTINCT user_session_id, ' ') FROM offline_user_session").split()
    without_events = re.sub(rb"(?s)\nCOPY public\.event_entity .*?\n\\\.\n", b"\n", plain)
    check(held and len(without_events) < len(plain) and not any(session.encode() in without_events for session in held),
          f"none of the {len(held)} open sessions is in the copy: only the record of past sign-ins names them")
    check(b"privateKey" in plain and (SECRETS / "keycloak_db_password").read_bytes().strip() not in plain,
          "KNOWN: the copy holds the realm's private keys; it does not hold the password of the database")

    real, keycloak_backup.SESSIONS = keycloak_backup.SESSIONS, ()
    quietly(keycloak_backup.backup, work() / "with-sessions")
    keycloak_backup.SESSIONS = real
    with_sessions = next((work() / "with-sessions").iterdir())

    # --- What happens after the copy: each is a thing that an old copy undoes
    lab.admin("PUT", f"/users/{people['password']}/reset-password", {"type": "password", "value": secrets.token_urlsafe(18), "temporary": False})
    check(lab.sign_in(people["password"]) == "password", "after a change the old password is refused")
    factor = next(c["id"] for c in lab.admin("GET", f"/users/{people['factor']}/credentials") if c["type"] == "otp")
    lab.admin("DELETE", f"/users/{people['factor']}/credentials/{factor}")
    check(lab.sign_in(people["factor"]) == "totpSecret", "without its second factor an account must enrol another")
    lab.admin("PUT", f"/users/{people['disabled']}", {**lab.admin("GET", f"/users/{people['disabled']}"), "enabled": False})
    check(lab.sign_in(people["disabled"]) == "password", "a disabled account does not get in")
    lab.admin("PUT", f"/users/{people['action']}", {**lab.admin("GET", f"/users/{people['action']}"), "requiredActions": ["UPDATE_PASSWORD"]})
    check(lab.sign_in(people["action"]) == "password-new", "an account that was told to change its password must choose another")
    lab.role("DELETE", people["role"], APPROVER)
    cases = Cases(authority)
    check(not cases.refused(cases.pending(requester=admin), authority.person(people["role"])), "without its role an approver cannot approve")
    lab.admin("DELETE", f"/users/{people['deleted']}")
    check(lab.sign_in(people["deleted"]) == "password", "a deleted account does not get in")
    later = lab_person(lab)
    lab.admin("POST", f"/users/{people['session']}/logout")
    check(lab.refresh(closed_later) == 400, "a session that was closed gives no token")

    # --- Refusals: nothing is replaced
    refused("Keycloak is running", keycloak_backup.restore, copy, True)
    waiting = cases.pending(requester=admin)
    authority.people[approver].sign_in()
    recent = lab.sign_in(admin)
    check(core_answers(recent) == 200 and lab.userinfo(recent) == 200, "the administrator has a token that core and Keycloak accept")
    lab.stop()
    now = keycloak_backup.described()
    refused("add --replace-accounts", keycloak_backup.restore, copy)
    broken = work() / "broken"

    def flip(where, _):
        with (where / DUMP).open("r+b") as file:
            file.seek(5000)
            file.write(b"\0\0\0\0")
    refused("is not the file that was written", keycloak_backup.restore, altered(copy, broken, flip), True)
    refused("is not the file that was written", keycloak_backup.restore, altered(copy, broken, lambda w, m: os.truncate(w / DUMP, 100_000)), True)
    refused("No such file", keycloak_backup.restore, altered(copy, broken, lambda w, m: (w / DUMP).unlink()), True)
    refused("No such file", keycloak_backup.restore, altered(copy, broken, lambda w, m: (w / "manifest.json").unlink()), True)
    refused("the manifest is incomplete", keycloak_backup.restore, altered(copy, broken, lambda w, m: m.pop("tables")), True)
    refused("not a backup of Keycloak", keycloak_backup.restore, altered(copy, broken, lambda w, m: m.pop("kind")), True)
    refused("the backup is of Keycloak 26.8.3", keycloak_backup.restore, altered(copy, broken, lambda w, m: m.update(keycloakVersion="26.8.3")), True)
    refused(f"({now['schemaChanges']} changes), the backup", keycloak_backup.restore,
            altered(copy, broken, lambda w, m: m.update(schemaChanges=now["schemaChanges"] - 1)), True)
    refused("table credential differs", keycloak_backup.restore, altered(copy, broken, lambda w, m: m["tables"]["credential"].update(rows=1)), True)

    # A dump cut in the middle whose digest was written again: its own end is missing.
    def cut(where, manifest):
        os.truncate(where / DUMP, (where / DUMP).stat().st_size * 2 // 3)
        manifest["sha256"] = keycloak_backup.digest(where / DUMP)
    refused("failed", keycloak_backup.restore, altered(copy, broken, cut), True)
    refused("the backup holds sessions", keycloak_backup.restore, with_sessions, True)
    run_as, KEYCLOAK.run = KEYCLOAK.run, lambda *c, **o: b"COPY (SELECT 1) TO PROGRAM 'true';" if c[0] == "pg_restore" else run_as(*c, **o)
    refused("permission denied to COPY to or from an external program", keycloak_backup.restore, copy, True)
    KEYCLOAK.run = run_as
    check(keycloak_backup.described() == now, "after every refusal the database is as it was")
    interrupted(copy, lambda process: process.kill())
    settled()
    check(keycloak_backup.described() == now, "the restore killed in the middle of its transaction: the database is as it was")

    def lose_server(_):
        lab.compose("kill", "postgres")
    interrupted(copy, lose_server)
    lab.start("postgres")
    check(keycloak_backup.described() == now, "the database server killed in the middle: the database is as it was")

    # --- Over a database that has gone on
    out = quietly(keycloak_backup.restore, copy, True)
    name = {what: lab.accounts[subject]["name"] for what, subject in people.items()}
    for expected in (f"{name['password']}: the password is the older one", f"{name['factor']}: the second factor is the older one",
                     f"{name['disabled']}: was disabled, is ENABLED again",
                     f"{name['action']}: no longer has to do at the next sign-in: UPDATE_PASSWORD", f"{name['role']}: has these roles again: {APPROVER}",
                     f"{name['deleted']}: exists again", f"{lab.accounts[later]['name']}: no longer exists"):
        check(f"restore: CHECK identivyr-admin/{expected}" in out, f"the restore says: {expected}")
    check(out.count("CHECK") == 7 and name["session"] not in out, "and nothing else")
    lab.start()
    check(lab.keys() == kid, "the realm signs with the keys that it had")
    check(lab.refresh(recent) == 400 and lab.refresh(closed_later) == 400, "no session of before gives a token, open or closed")
    check(lab.userinfo(recent) == 401, "Keycloak no longer accepts an access token of before")
    check(not cases.refused(waiting, authority.people[approver]), "the approver's session of before decides nothing in the authority")
    age = time.time() - json.loads(hostile.unb64(recent["access_token"].split(".")[1]))["iat"]
    if age < 290:
        check(core_answers(recent) == 200, f"KNOWN: the core accepts an access token of before until it expires, at most 330 s after its issue ({age:.0f} s old)")
    for what, text in (("password", "the older password"), ("factor", "the second factor that was taken away"), ("disabled", "the account that was disabled"),
                       ("action", "the password that had to be changed"),
                       ("deleted", "the account that was deleted")):
        check(isinstance(lab.sign_in(people[what]), dict), f"KNOWN: {text} gets in again")
    check(lab.sign_in(later) == "password", "an account made after the copy no longer gets in")
    for subject in (admin, people["role"]):
        authority.people[subject].sign_in()
    operation = cases.pending(requester=admin)
    authority.people[people["role"]].decide(operation, "approve")
    check(authority.state(operation) == "APPROVED", "KNOWN: an approver whose role was taken away approves again")

    # --- From nothing: first over the new realm that a new lab imports, then on an empty database
    lab.lose_everything()
    lab.start()
    check(lab.admin("GET", "/users?username=idv-admin&exact=true")[0]["id"] != admin, "a new lab gives the people other identifiers")
    lab.stop()
    out = quietly(keycloak_backup.restore, copy, True)
    check(all(any(f"/{name}: has the identifier" in line and "must be declared" in line for line in out.splitlines())
              for name in ("idv-admin", "idv-approver", "idv-auditor")), "the restore says that the identifiers of the first people change")
    lab.lose_everything()
    lab.start("postgres")
    out = quietly(keycloak_backup.restore, copy, True)
    check("nothing to compare with" in out, "on an empty database the restore says that it cannot tell what goes back")
    quietly(keycloak_backup.restore, copy, True)
    lab.start()
    check([lab.admin("GET", f"/users?username={n}&exact=true")[0]["id"] for n in ("idv-admin", "idv-approver")] == [admin, approver],
          "restored twice on an empty database: the two people have their identifiers")
    decide(authority, lab, "after")
    tokens = lab.sign_in(admin)
    check(core_answers(tokens) == 200, "the core, never restarted, accepts a new token")

    # --- Why sessions are left out
    lab.stop()
    keycloak_backup.SESSIONS = ()
    quietly(keycloak_backup.restore, with_sessions, True)
    keycloak_backup.SESSIONS = real
    lab.start()
    check(lab.refresh(closed_later) == 200, "control: with the rows of the sessions in the copy, a session that was closed would give tokens again")

    lab.stop()
    folder = work() / "secret"
    lab.start()
    quietly(keycloak_backup.backup, folder)
    lab.stop()
    kept = SECRETS / "approval-runtime/approval_oidc_client_secret"
    value = kept.read_bytes()
    try:
        kept.write_text("another")
        check("is not the secret that the backup's realm knows" in quietly(keycloak_backup.restore, next(folder.iterdir()), True),
              "with another secret of the authority's client the restore says so")
    finally:
        kept.write_bytes(value)
    lab.start()

    private = [value.decode().strip(), *(a[k] if isinstance(a[k], str) else a[k].decode() for a in lab.accounts.values() for k in ("password", "secret"))]
    check(not any(s in text for s in private for text in said), f"none of {len(private)} passwords and secrets was printed")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, RuntimeError, AssertionError, subprocess.CalledProcessError) as e:
        print(f"FAIL: {type(e).__name__}: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
