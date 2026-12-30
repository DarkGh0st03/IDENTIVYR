#!/usr/bin/env python3
"""E-08: can midPoint govern accounts and groups of the lab's Samba? Lab only, no product code.

  e08.py run [OUTPUT]   a fresh domain, every question, the results as JSON, teardown
  e08.py up | study [OUTPUT] | down   the same in steps
  e08.py --only NAME... study         some questions only (setup is always run)

The criteria were written before the first run. The outcome is read from the directory by local root of the domain
controller (directory.py), never from what midPoint says. midPoint signs in with an account that has rights on two
subtrees only, through verified LDAPS. midPoint's API and its database speak TLS only, and whoever connects to them
verifies a certificate of an authority made for this run. Every password is random; those needed between steps are in
.lab-data with mode 600, and ``down`` deletes them. Needs Docker, OpenSSL, Python 3.11, Node with Playwright and
Chromium for the review (decide.js), and about 4 GB of free memory.

midPoint and PostgreSQL run from the images built in this repository (built-images.env), which pass the image gate; the
study of 27 December 2026 ran on the official ones. Where images cannot be built, prepare them first and
set IDV_LAB_PREBUILT_IMAGES=1. midPoint is under the EUPL 1.2; nothing of it is copied here.
"""
import base64
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
AD_LAB = REPOSITORY / "infra/active-directory-lab"
PROJECT = os.environ.get("IDV_LAB_PROJECT", "identivyr-e08")
WORK = REPOSITORY / ".lab-data" / PROJECT / "midpoint"
DC, AD_NETWORK, NETWORK = f"{PROJECT}-ad-dc-1", f"{PROJECT}-ad", f"{PROJECT}-midpoint"
DATABASE, MIDPOINT, HOME, DATA = f"{PROJECT}-db", f"{PROJECT}-midpoint", f"{PROJECT}-home", f"{PROJECT}-db"
TLS = f"{PROJECT}-tls"
BUILT = dict(line.split("=", 1) for line in (REPOSITORY / "infra/admin-plane/built-images.env").read_text().splitlines()
             if re.match(r"[A-Z_]+=", line))
IMAGE, POSTGRES = BUILT["MIDPOINT_IMAGE"], BUILT["POSTGRESQL_IMAGE"]
PORT = int(os.environ.get("IDV_LAB_MIDPOINT_PORT", "18080"))
ADMINISTRATOR = "administrator"


def docker(*arguments, given: str | bytes | None = None, check: bool = True) -> str:
    given = given.encode() if isinstance(given, str) else given
    done = subprocess.run(["docker", *arguments], input=given, capture_output=True, timeout=600)
    if check and done.returncode:
        raise RuntimeError(f"docker {arguments[0]}: {done.stderr.decode()[-1500:]}")
    return done.stdout.decode()


def directory(do: str, **request) -> dict:
    return json.loads(docker("exec", "-i", DC, "python3", "-c", (HERE / "directory.py").read_text(),
                             given=json.dumps({"do": do, **request})))


def secret(name: str) -> str:
    path = WORK / "secrets" / name
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("aZ7-" + secrets.token_hex(16))
    return path.read_text()


def image(name: str) -> None:
    if os.environ.get("IDV_LAB_PREBUILT_IMAGES") == "1":
        docker("image", "inspect", BUILT[f"{name}_IMAGE"])
    else:
        docker("build", "-q", "-t", BUILT[f"{name}_IMAGE"], str(REPOSITORY / BUILT[f"{name}_CONTEXT"]))


def certificates() -> None:
    """An authority for this run, and a certificate for each server."""
    folder = WORK / "tls"
    folder.mkdir(parents=True)

    def openssl(*arguments) -> None:
        subprocess.run(["openssl", *arguments], cwd=folder, check=True, capture_output=True, timeout=60)

    new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl("req", "-x509", *new, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=E-08 lab authority",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    for name, names in ((DATABASE, f"DNS:{DATABASE}"), (MIDPOINT, f"DNS:{MIDPOINT},IP:127.0.0.1")):
        (folder / "extensions").write_text(f"subjectAltName={names}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("req", *new, "-keyout", f"{name}.key", "-out", "request", "-subj", f"/CN={name}")
        openssl("x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
                "-extfile", "extensions", "-out", f"{name}.pem")
    (folder / "ca.key").unlink()  # nothing else is signed


# --- the lab ---------------------------------------------------------------------------------------------------------

GROUPS = ["E08-Sales", "E08-Finance", "E08-Outside", "E08-Review", "E08-Request"] + [f"E08-{c}" for c in "ABCDEFGHI"]


def up() -> dict:
    if WORK.exists():
        raise SystemExit("a lab is already there: e08.py down")
    image("MIDPOINT")
    image("POSTGRESQL")
    subprocess.run([AD_LAB / "ad-lab.sh", "bootstrap"], env={**os.environ, "IDV_LAB_PROJECT": PROJECT}, check=True,
                   stdout=subprocess.DEVNULL)
    directory("setup", password=secret("directory"), groups=GROUPS)

    docker("network", "create", NETWORK)
    for volume in (DATA, HOME, TLS):
        docker("volume", "create", volume)
    certificates()
    tls = WORK / "tls"
    hardened = ["--security-opt", "no-new-privileges", "--cap-drop", "ALL"]
    # The schema comes from midPoint's image, so nothing of midPoint is copied into the repository.
    schema = docker("run", "--rm", "--entrypoint", "sh", IMAGE, "-c",
                    "cd /opt/midpoint/doc/config/sql/native; cat postgres.sql postgres-audit.sql postgres-quartz.sql")
    secret("database")
    # PostgreSQL wants its key owned by its own user. Whoever connects from the network uses TLS and a password.
    docker("run", "--rm", "-i", "--network", "none", "--volume", f"{TLS}:/tls", "--entrypoint", "sh", POSTGRES, "-c",
           """set -e; umask 077; cd /tls; sed -n '/^-----BEGIN PRIVATE/,/^-----END PRIVATE/p;/^-----BEGIN CERT/,/^-----END CERT/p' > server.pem
           printf 'local all all trust\\nhostssl all all all scram-sha-256\\n' > pg_hba.conf; chown -R postgres:postgres .""",
           given=(tls / f"{DATABASE}.key").read_text() + (tls / f"{DATABASE}.pem").read_text())
    docker("run", "-d", "--name", DATABASE, "--network", NETWORK, "--memory", "1g", "--security-opt", "no-new-privileges",
           "--volume", f"{DATA}:/var/lib/postgresql", "--volume", f"{TLS}:/tls:ro",
           "--env", "POSTGRES_USER=midpoint", "--env", "POSTGRES_DB=midpoint",
           "--env", "POSTGRES_PASSWORD_FILE=/run/e08",
           "--mount", f"type=bind,source={WORK}/secrets/database,target=/run/e08,readonly", POSTGRES,
           "-c", "ssl=on", "-c", "ssl_cert_file=/tls/server.pem", "-c", "ssl_key_file=/tls/server.pem", "-c", "hba_file=/tls/pg_hba.conf")
    # Over TCP: while it prepares itself the server listens on its socket only.
    wait(lambda: "accepting" in docker("exec", DATABASE, "pg_isready", "-h", "127.0.0.1", "-U", "midpoint", check=False), 60)
    docker("exec", "-i", DATABASE, "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "midpoint", "midpoint", given=schema)

    ca = (AD_LAB / ".secrets/target/ca.pem").read_text()
    # The password of each key inside the key store is midPoint's own constant; the key store's is ours.
    files = {"database.pw": secret("database"), "administrator.pw": secret("administrator"), "keystore.pw": secret("keystore"),
             "ca.pem": ca, "lab.pem": (tls / "ca.pem").read_text(), "server.key": (tls / f"{MIDPOINT}.key").read_text(),
             "server.pem": (tls / f"{MIDPOINT}.pem").read_text(), "application.yml": """server:
  port: 8443
  ssl:
    enabled: true
    certificate: file:/opt/midpoint/var/server.pem
    certificate-private-key: file:/opt/midpoint/var/server.key
"""}
    docker("run", "--rm", "-i", "--network", "none", *hardened, "--volume", f"{HOME}:/opt/midpoint/var", "--entrypoint", "sh", IMAGE, "-c",
           """set -e; umask 077; cd /opt/midpoint/var; cat > all; mkdir hr
           for name in database.pw administrator.pw keystore.pw ca.pem lab.pem server.key server.pem application.yml; do sed -n "/^<<$name$/,/^>>$/p" all | sed '1d;$d' > $name; done; rm all
           for name in database.pw administrator.pw keystore.pw; do printf %s "$(cat $name)" > x; mv x $name; done
           sed 's|<keyStorePassword>changeit</keyStorePassword>|<keyStorePassword_FILE>${midpoint.home}/keystore.pw</keyStorePassword_FILE>|' \\
             /opt/midpoint/doc/config/config.xml > config.xml; grep -q keyStorePassword_FILE.*keystore.pw config.xml
           keytool -genseckey -alias default -keystore keystore.jceks -storetype jceks -keypass midpoint -storepass:file keystore.pw -keyalg AES -keysize 256 2>/dev/null
           keytool -importcert -noprompt -alias lab -file ca.pem -keystore keystore.jceks -storetype jceks -storepass:file keystore.pw 2>/dev/null""",
           given="".join(f"<<{n}\n{t.strip()}\n>>\n" for n, t in files.items()))
    began = time.monotonic()
    docker("run", "-d", "--name", MIDPOINT, "--network", NETWORK, "--publish", f"127.0.0.1:{PORT}:8443", *hardened,
           "--no-healthcheck", "--memory", "3g", "--volume", f"{HOME}:/opt/midpoint/var",
           "--env", f"MP_SET_midpoint_repository_jdbcUrl=jdbc:postgresql://{DATABASE}:5432/midpoint"
                    "?sslmode=verify-full&sslrootcert=/opt/midpoint/var/lab.pem",
           "--env", "MP_SET_midpoint_repository_jdbcUsername=midpoint",
           "--env", "MP_SET_midpoint_repository_jdbcPassword_FILE=/opt/midpoint/var/database.pw",
           "--env", "MP_SET_midpoint_administrator_initialPassword_FILE=/opt/midpoint/var/administrator.pw",
           IMAGE)
    docker("network", "connect", AD_NETWORK, MIDPOINT)
    wait(lambda: Rest().get("users/00000000-0000-0000-0000-000000000002") is not None, 400)
    return {"first_start_seconds": round(time.monotonic() - began, 1)}


def down() -> None:
    for name in (MIDPOINT, DATABASE):
        docker("rm", "-f", "-v", name, check=False)
    for name in (HOME, DATA, TLS):
        docker("volume", "rm", name, check=False)
    docker("network", "rm", NETWORK, check=False)
    subprocess.run([AD_LAB / "ad-lab.sh", "teardown"], env={**os.environ, "IDV_LAB_PROJECT": PROJECT}, stdout=subprocess.DEVNULL)
    shutil.rmtree(WORK, ignore_errors=True)


def wait(condition, seconds: float, pause: float = 1.0):
    end = time.monotonic() + seconds
    while True:
        try:
            value = condition()
            if value:
                return value
        except (OSError, Refused):
            pass
        if time.monotonic() > end:
            raise TimeoutError("the condition was not met in time")
        time.sleep(pause)


# --- midPoint's API --------------------------------------------------------------------------------------------------

class Refused(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:3000]}")
        self.status, self.body = status, body


class Rest:
    def __init__(self, name: str = ADMINISTRATOR, password: str | None = None):
        pair = f"{name}:{password or secret('administrator')}"
        self.authorization = "Basic " + base64.b64encode(pair.encode()).decode()

    def ask(self, method: str, path: str, body=None, xml: bool = False):
        data = body.encode() if xml else None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"https://127.0.0.1:{PORT}/midpoint/ws/rest/{path}", data, method=method, headers={
            "Authorization": self.authorization, "Accept": "application/json",
            "Content-Type": "application/xml" if xml else "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=WORK / "tls/ca.pem")))
        try:
            with opener.open(request, timeout=300) as answer:
                text = answer.read().decode()
                return json.loads(text) if text.strip().startswith("{") else {"location": answer.headers.get("Location"), "status": answer.status}
        except urllib.error.HTTPError as e:
            raise Refused(e.code, e.read().decode(errors="replace")) from None

    def get(self, path: str):
        return self.ask("GET", path)

    def put(self, file: str, /, **values) -> None:
        """Adds or replaces an object from objects/FILE.xml; {{key}} is filled from values."""
        text = (HERE / "objects" / f"{file}.xml").read_text()
        for key, value in values.items():
            text = text.replace("{{" + key + "}}", value)
        if left := re.findall(r"{{(\w+)}}", text):
            raise KeyError(left[0])
        kind, oid = re.search(r"<(\w+)[^>]*?\soid=\"([^\"]+)\"", text, re.S).groups()
        path = {"objectTemplate": "objectTemplates", "accessCertificationDefinition": "accessCertificationDefinitions"}.get(kind, kind + "s")
        self.ask("PUT", f"{path}/{oid}?options=overwrite", text, xml=True)

    def search(self, kind: str, text: str | None = None, options: str = "") -> list[dict]:
        query = {"query": {"filter": {"text": text}}} if text else {"query": {}}
        found = self.ask("POST", f"{kind}/search{options}", query)["object"].get("object", [])
        return found if isinstance(found, list) else [found]

    def modify(self, kind: str, oid: str, *deltas, options: str = "") -> dict:
        return self.ask("PATCH", f"{kind}/{oid}{options}", {"objectModification": {"itemDelta": [
            {"modificationType": m, "path": p, "value": v} for m, p, v in deltas]}})


if __name__ == "__main__":
    os.umask(0o077)
    arguments = sys.argv[1:]
    only = []
    if arguments[:1] == ["--only"]:
        only, arguments = arguments[1:arguments.index("study")], arguments[arguments.index("study"):]
    command = arguments[0] if arguments else ""
    if command == "up":
        print(json.dumps(up()))
    elif command == "down":
        down()
    elif command in ("run", "study"):
        output = Path(arguments[1]) if len(arguments) > 1 else WORK.parent / "results.json"
        try:
            started = up() if command == "run" else {}
            import study  # signs in with the password that up() made
            results = {**started, **study.study(only)}
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(results, indent=1) + "\n")
        finally:
            if command == "run":
                down()
    else:
        raise SystemExit(__doc__)
