#!/usr/bin/env python3
"""The life of the keys that name viewed objects (ADR-065), on the running lab: upgrade, rotation, loss and destruction.

  viewed_keys_check.py [OLD_JAR]    needs a lab that is up and migrated, after `admin-plane.sh discover`, with no application running,
                                    and the built core. Replaces the core's database and the lab's keys, and puts both back, so it refuses the
                                    default project. OLD_JAR is a core from before the keys: with it the upgrade is tried too.

A stand-in for the admin realm on 127.0.0.1 signs its tokens, as in governance_api.py.
"""

import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import maintenance
from governance_api import REALM, b64, openssl
from maintenance import DATABASES, Failure, HERE, PROJECT, SECRETS, VIEWED_KEYS, viewed_key_name
from recovery_check import PORTS, check, java, quietly
from startup_check import App, free_port

CORE = DATABASES[0]
API = "/api/v1/admin/"


class Realm:
    def __init__(self, private):
        self.key = str(private / "realm.pem")
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.key)
        modulus = bytes.fromhex(openssl("rsa", "-in", self.key, "-noout", "-modulus").decode().strip().split("=")[1])
        keys = json.dumps({"keys": [{"kty": "RSA", "kid": "lab", "use": "sig", "alg": "RS256", "n": b64(modulus), "e": "AQAB"}]}).encode()

        class Keys(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == REALM + "/protocol/openid-connect/certs" else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(keys)

            def log_message(self, *_):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Keys)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.issuer = f"http://127.0.0.1:{self.server.server_port}{REALM}"

    def token(self):
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": "lab-administrator", "aud": "identivyr-core-api", "azp": "identivyr-admin-web", "typ": "Bearer",
                  "acr": "mfa", "iat": now, "auth_time": now, "exp": now + 300, "jti": "lab", "sid": "lab",
                  "resource_access": {"identivyr-core-api": {"roles": ["platform-admin"]}}}
        signed = ".".join(b64(json.dumps(p).encode()) for p in ({"alg": "RS256", "typ": "JWT", "kid": "lab"}, claims))
        return signed + "." + b64(openssl("dgst", "-sha256", "-sign", self.key, data=signed.encode()))


class Core(App):
    def __init__(self, realm, jar=None):
        super().__init__("core-app", free_port(), "", 401, {
            "IDENTIVYR_CORE_SECRETS_DIR": str(SECRETS / "core-runtime"), "IDENTIVYR_PLATFORM_DB_PORT": PORTS["platform-db"],
            "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": realm.issuer, "IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP": "loopback",
            "IDENTIVYR_VIEWED_OBJECT_KEYS_FILE": str(VIEWED_KEYS)})
        self.environment["IDENTIVYR_CORE_PORT"] = str(self.port)
        self.realm, self.jar = realm, jar

    def start(self):
        if self.jar is None:
            super().start()
            return
        with self.log.open("ab") as out:
            self.process = subprocess.Popen(["java", "-jar", str(self.jar)], env={**os.environ, **self.environment}, stdout=out, stderr=out)

    def ask(self, path, **parameters):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{API}{path}?{urllib.parse.urlencode(parameters)}",
                                         headers={"Authorization": "Bearer " + self.realm.token()})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
            return json.load(response)


@contextlib.contextmanager
def running(realm, jar=None):
    core = Core(realm, jar)
    try:
        core.start()
        core.until("readiness", 200, 90, "ready" if jar is None else "the program of before is ready")
        yield core
    finally:
        core.stop()
        core.log.unlink()


def command(*arguments):
    """maintenance.py as a person runs it: status and text."""
    result = subprocess.run([sys.executable, str(HERE / "maintenance.py"), *arguments], capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def bootstrap():
    result = subprocess.run(["bash", str(HERE / "admin-plane.sh"), "bootstrap"], capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def names():
    return [viewed_key_name(key) for key in VIEWED_KEYS.read_text().split()]


def look(core, account):
    source, kind, native = account
    core.ask(f"projection/sources/{source}/neighbours", type=kind, nativeId=native, limit=1)


def who_looked(core, account):
    """The key names of the rows found, and the two counts of what the search cannot tell."""
    source, kind, native = account
    keys, after, others, unnamed = [], 0, 0, 0
    while True:
        page = core.ask("audit-events", objectSource=source, objectType=kind, objectNativeId=native, after=after)
        keys += [event["targetId"].split(".")[1] for event in page["events"]]
        others += page["search"]["otherKeys"]
        unnamed += page["search"]["unnamed"]
        after = page["search"]["through"]
        if page["search"]["complete"]:
            return sorted(keys), others, unnamed


def refuses_to_start(realm, reason):
    core = Core(realm)
    try:
        core.start()
        status = core.process.wait(90)
        said = core.log.read_text()
        check(status != 0 and core.health("liveness") == 0 and "APPLICATION FAILED TO START" in said and str(VIEWED_KEYS) in said and reason in said,
              f"the core does not start and says why: {VIEWED_KEYS.name} {reason}")
        check("admin-plane.sh bootstrap" in said, "and how the file is made")
    finally:
        core.stop()
        core.log.unlink()


def run(work, old_jar):
    realm = Realm(work)
    rows = CORE.lines("SELECT source_system, object_type, native_id FROM identivyr.source_object ORDER BY 1, 2, 3 LIMIT 2")
    check(len(rows) == 2, "the lab has accounts to look at")
    account, other = rows
    if maintenance.viewed_rows():
        raise Failure("somebody has looked at an account in this lab already: this check needs one where nobody has")
    saved = VIEWED_KEYS.read_bytes() if VIEWED_KEYS.exists() else None
    quietly(maintenance.backup, work / "start", ["core"])
    try:
        # --- The upgrade: a core of before, then the new one
        VIEWED_KEYS.unlink(missing_ok=True)
        before = 0
        if old_jar:
            with running(realm, old_jar) as core:
                look(core, account)
            before = int(CORE.psql("SELECT count(*) FROM identivyr.ledger_event WHERE target_type = 'source_system' AND payload::jsonb->>'view' = 'neighbours'"))
            check(before > 0, "the program of before leaves a row that names the source only")
        refuses_to_start(realm, "is missing")
        code, out = java("core-app", "verify-ledger", IDENTIVYR_CORE_SECRETS_DIR=str(SECRETS / "core-runtime"),
                         IDENTIVYR_PLATFORM_DB_PORT=PORTS["platform-db"], IDENTIVYR_VIEWED_OBJECT_KEYS_FILE=str(VIEWED_KEYS))
        check(code == 0, "a command of the core needs no key: verify-ledger passes without the file")
        code, out = bootstrap()
        check(code == 0 and "WARNING" not in out, "bootstrap makes the first key, and has nothing to warn of")
        [first] = names()
        with running(realm) as core:
            check(who_looked(core, account)[0] == [], "nobody has looked at the account with a key yet")
            check(who_looked(core, account)[2] >= before, f"the rows of before are counted as rows that do not say: {who_looked(core, account)[2]}")
            look(core, account)
            look(core, other)
            check(who_looked(core, account)[0] == [first], "a reading is found by its account, and that of another account is not")

            # --- A rotation while the core runs
            code, out = command("rotate-viewed-key")
            second = names()[0]
            check(code == 0 and names() == [second, first], "rotate-viewed-key puts a new key first")
            look(core, account)
            check(who_looked(core, account)[0] == [first] * 2, "the core that runs goes on with the key of before")
        with running(realm) as core:
            look(core, account)
            check(who_looked(core, account)[:2] == (sorted([first, first, second]), 0), "after a restart the new key writes, and the search finds the rows of both")

            # --- A key destroyed
            code, out = command("forget-viewed-key", first)
            check(code == 1 and "cannot be undone" in out and names() == [second, first], "a key is not destroyed without saying so")
            code, out = command("forget-viewed-key", first, "--destroy")
            check(code == 0 and "restart it" in out and names() == [second], "forget-viewed-key removes it and asks for a restart")
            check(who_looked(core, account)[0].count(first) == 2, "until then the core still finds its rows")
        with running(realm) as core:
            found, others, _ = who_looked(core, account)
            check(found == [second] and others == 3, f"after the restart its rows are only counted: {others} of a key that is not there")
        code, out = command("list-viewed-keys")
        check(code == 0 and f"{first} is not in the file, 3 rows" in out, "list-viewed-keys names the key that is gone and its rows")

        # --- The copy does not have the key, and the restore says which one it needs
        text = quietly(maintenance.backup, work / "copies", ["core"])
        check(str(VIEWED_KEYS) in text, "backup says that the key is to be copied apart")
        copy = next((work / "copies").iterdir())
        plain = CORE.run("pg_restore", "--file=-", input=(copy / "core.dump").read_bytes())
        check(VIEWED_KEYS.read_bytes().strip() not in plain, "the key is not in the copy")
        kept = VIEWED_KEYS.read_bytes()
        VIEWED_KEYS.unlink()
        check(second in quietly(maintenance.restore, copy, ["core"], None), "a restore without the key warns and names it")
        code, out = bootstrap()
        check(code == 1 and second in out and not VIEWED_KEYS.exists(), "bootstrap does not replace a lost key in silence")
        VIEWED_KEYS.write_bytes(kept)
        VIEWED_KEYS.chmod(0o600)
        with running(realm) as core:
            check(who_looked(core, account)[0] == [second], "with its key back, the search finds the row again")
        VIEWED_KEYS.write_text(hashlib.sha256(b"x").hexdigest().upper() + "\n")
        refuses_to_start(realm, "line 1")
    finally:
        realm.server.shutdown()
        VIEWED_KEYS.unlink(missing_ok=True)
        if saved is not None:
            VIEWED_KEYS.write_bytes(saved)
            VIEWED_KEYS.chmod(0o600)
        # As it was, so that the check can be repeated.
        quietly(maintenance.restore, next((work / "start").iterdir()), ["core"], None)


def main():
    if PROJECT == "identivyr-admin":
        raise Failure("set IDV_LAB_PROJECT: this check restores a database of its project")
    with tempfile.TemporaryDirectory(prefix="idv-viewed-") as work:
        run(pathlib.Path(work), pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None)
    print("viewed keys check: passed")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, subprocess.SubprocessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
