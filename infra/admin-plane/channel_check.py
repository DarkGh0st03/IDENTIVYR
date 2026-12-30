#!/usr/bin/env python3
"""The channel between the applications and Keycloak on a real lab (SR-014, ADR-064).

  IDV_LAB_PROJECT=... channel_check.py      needs a lab that is up and migrated, with no application running, and the built
                                            jars. Makes accounts in the lab's Keycloak and restarts it: never on a lab in use.

Keycloak takes a new certificate while core and authority run. Then other servers take Keycloak's place on its port, one
for each thing that can be wrong: nobody gets in, nothing secret reaches them, halting and revoking go on working. Then a
false console shows what it gets from a person whose session at Keycloak is open, and a false database that Keycloak does not
sign in to it.
"""

import contextlib
import http.server
import json
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from keycloak_backup_check import CONSOLE, CONSOLE_PAGE, CORE_PORT, Authority, Lab, check, core_answers, decide, lab_person, running_core
from maintenance import HERE, PROJECT, SECRETS, Failure
from startup_check import unknown_token

from gate import hostile, pki  # noqa: E402
from gate.authority import Cases, clients  # noqa: E402
from gate.cluster import work  # noqa: E402
from gate.people import Browser, trust  # noqa: E402

TLS = SECRETS / "identity-tls"
REASONS = {
    "expired": "its certificate has expired", "not yet valid": "its certificate is not valid yet", "another name": "its certificate is for another name",
    "another authority": "its certificate is not from the configured certificate authority", "signed by itself": "its certificate is not from the configured certificate authority",
    "for clients": "its certificate is not acceptable", "without TLS": "it does not speak TLS as required"}


def openssl(*arguments):
    subprocess.run(["openssl", *map(str, arguments)], check=True, capture_output=True)


def false_certificate(kind, folder):
    """A pair as Keycloak's, with one thing wrong."""
    key, certificate, request, extensions = (folder / f"{kind.replace(' ', '-')}.{e}" for e in ("key", "pem", "csr", "ext"))
    name = "DNS:keycloak.localhost" if kind == "another name" else "DNS:localhost,IP:127.0.0.1"
    extensions.write_text(f"basicConstraints=critical,CA:FALSE\nextendedKeyUsage={'clientAuth' if kind == 'for clients' else 'serverAuth'}\nsubjectAltName={name}\n")
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=localhost", "-keyout", key, "-out", request)
    authority = TLS
    if kind == "another authority":     # with the same name as the real one
        authority = folder / "other"
        subprocess.run(["bash", str(HERE / "identity-tls.sh"), str(authority)], check=True, capture_output=True)
    signed = ["-selfsign", "-keyfile", key] if kind == "signed by itself" else ["-cert", authority / "ca.pem", "-keyfile", authority / "ca.key"]
    days = {"expired": (-10, -1), "not yet valid": (2, 10)}.get(kind, (-1, 2))
    start, end = (time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + d * 86400)) for d in days)
    # "openssl ca" and not "x509": only the newest versions of the latter take the two dates.
    settings, index = folder / "ca.cnf", folder / "index.txt"
    index.write_text("")
    settings.write_text(f"[ca]\ndefault_ca=c\n[c]\ndatabase={index}\nnew_certs_dir={folder}\nrand_serial=yes\ndefault_md=sha256\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n")
    openssl("ca", "-batch", "-notext", "-config", settings, *signed, "-in", request, "-startdate", start, "-enddate", end, "-extfile", extensions, "-out", certificate)
    return certificate, key


@contextlib.contextmanager
def impostor(port, pair):
    """A server in the place of Keycloak that answers everything with 200 and remembers what it was told."""
    heard = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            heard.append(f"{self.requestline}\n{self.headers}\n{body.decode(errors='replace')}")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"keys":[]}')

        do_POST = do_GET

        def log_message(self, *_):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, *_):
            """A client that refuses the certificate closes: that is what is wanted."""

    server = Server(("127.0.0.1", port), Handler)
    if pair:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*map(str, pair))
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield heard
    finally:
        server.shutdown()
        server.server_close()


def served(port):
    """The certificate that Keycloak shows now."""
    context = ssl.create_default_context(cafile=str(TLS / "ca.pem"))
    with socket.create_connection(("127.0.0.1", port), 5) as raw, context.wrap_socket(raw, server_hostname="localhost") as tls:
        return tls.getpeercert()["serialNumber"], tls.version()


def core(authorization):
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{CORE_PORT}/api/v1/admin/session", headers={"Authorization": authorization}), timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def new_certificate(lab):
    before = served(lab.port)[0]
    # As when the present one is near its end.
    (TLS / "server/tls.key").unlink()
    subprocess.run(["bash", str(HERE / "identity-tls.sh"), str(TLS)], check=True, capture_output=True)
    begun = time.monotonic()
    while served(lab.port)[0] == before:
        if time.monotonic() - begun > 150:
            raise Failure("Keycloak still shows the certificate of before")
        time.sleep(1)
    print(f"ok   Keycloak shows its new certificate {time.monotonic() - begun:.0f} s after the files changed, without a restart", flush=True)


def false_console(lab, subject):
    """Another program on the console's port, while the person's session at Keycloak is open."""
    browser = Browser(lab.issuer)
    signed_in = lab.sign_in(subject, browser)
    check(isinstance(signed_in, dict), "a person signs in to the console with password and second factor")
    for what, more in (("without asking the person anything", {"acr_values": "mfa", "prompt": "none"}), ("asking for the password only", {"acr_values": "pwd", "prompt": "none"}),
                       ("asking for nothing in particular", {}), ("asking for the password only, with a page", {"acr_values": "pwd"})):
        page = browser.request(f"{lab.issuer}/protocol/openid-connect/auth?" + urlencode({
            "response_type": "code", "client_id": CONSOLE, "redirect_uri": CONSOLE_PAGE, "scope": "openid", "state": "s", "nonce": "n",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256", **more}))
        answer = parse_qs(urlsplit(page.headers.get("Location") or "").query)
        if "prompt" in more:
            check("code" not in answer and answer.get("error") == ["login_required"], f"a false console, {what}: refused")
        else:
            check("code" not in answer and 'name="otp"' in page.body, f"a false console, {what}: Keycloak knows the person, and still asks for the second factor")
    tokens = lab.sign_in(subject, browser)
    check(core_answers(tokens) in (200, 403), "KNOWN: if the person then gives the code on Keycloak's own page, the false console has a token that the core accepts")


def answers(lab):
    try:
        return lab._send("GET", "/realms/identivyr-admin")[0] == 200
    except OSError:
        return False


def false_database(lab, folder):
    """The real database of Keycloak, that shows another certificate or no longer speaks TLS: Keycloak does not sign in to it."""
    def inside(script):
        lab.compose("exec", "-T", "--user", "postgres", "postgres", "sh", "-euc", f"cd $PGDATA; {script}; pg_ctl reload --silent")

    def logs(service, since):
        said = subprocess.run(["docker", "logs", "--since", since, f"{PROJECT}-{service}-1"], check=True, capture_output=True)
        return (said.stdout + said.stderr).decode(errors="replace")

    def signed_in(since):
        return "connection authorized: user=keycloak" in logs("postgres", since)

    inside("cp server.key right.key; cp server.crt right.crt; cp pg_hba.conf right.conf; echo \"log_connections = on\" >> postgresql.auto.conf")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=postgres",
            "-addext", "subjectAltName=DNS:postgres", "-keyout", folder / "database.key", "-out", folder / "database.pem")
    false_key, false_pem = ((folder / f"database.{e}").read_text() for e in ("key", "pem"))
    kinds = {
        "another certificate for the same name": (f"cat > server.key <<'E'\n{false_key}E\ncat > server.crt <<'E'\n{false_pem}E\ntrue", r"PKIX path|certificate"),
        "a database without TLS": ("echo \"ssl = off\" >> postgresql.auto.conf; sed -i s/^hostssl/host/ pg_hba.conf", r"does not support SSL"),
    }
    put_back = "cp right.key server.key; cp right.crt server.crt; cp right.conf pg_hba.conf; sed -i /^ssl/d postgresql.auto.conf"
    for kind, (script, reason) in kinds.items():
        lab.stop()
        inside(script)
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        lab.compose("up", "--detach", "keycloak")
        deadline = time.monotonic() + 120
        while not re.search(reason, logs("keycloak", since)) and time.monotonic() < deadline:
            time.sleep(1)
        said = re.search(f".*(?:{reason}).*", logs("keycloak", since))
        check(said and not signed_in(since), f"{kind}: Keycloak does not sign in to it, and its log says why")
        check(not answers(lab), f"{kind}: Keycloak serves nobody")
        lab.stop()
        inside(put_back)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    lab.start()
    check(signed_in(since) and answers(lab), "with its real database again, Keycloak signs in to it and serves")
    inside("rm right.*; sed -i /^log_connections/d postgresql.auto.conf")


def new_authority(lab):
    """As channels.md §3 says. The core is running with the authority of before."""
    before = (TLS / "ca.pem").read_text()
    (TLS / "ca.key").unlink()
    (TLS / "ca.pem").unlink()
    subprocess.run(["bash", str(HERE / "admin-plane.sh"), "bootstrap"], check=True, capture_output=True)
    check((TLS / "ca.pem").read_text() != before, "bootstrap makes another authority")
    trust(lab.ca)
    deadline = time.monotonic() + 150
    while True:
        with contextlib.suppress(ssl.SSLError):
            served(lab.port)
            break
        if time.monotonic() > deadline:
            raise Failure("Keycloak does not show a certificate of the new authority")
        time.sleep(1)
    check(core(unknown_token()) == 503, "with a new authority: the core that was not restarted lets nobody in")


def main():
    if PROJECT == "identivyr-admin":
        raise Failure("set IDV_LAB_PROJECT: this check makes accounts in the Keycloak of its project")
    folder = work() / "channel"
    folder.mkdir(mode=0o700)
    lab, keys, authority = Lab(), work() / "keys", None
    ca, foreign = pki.Authority(keys, "lab"), pki.Authority(keys, "foreign")
    pki.SigningKey(keys / "grant-signing.key")
    server = ca.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}")
    try:
        lab.lose_everything()
        lab.start()
        lab.first_people()
        third = lab_person(lab)
        authority = Authority(lab, server, ca.certificate, keys / "grant-signing.key", clients(ca, foreign))
        with running_core():
            requester, approver = lab.named("idv-admin"), lab.named("idv-approver")
            for subject in (requester, approver):
                authority.people[subject].sign_in()
            check(served(lab.port)[1] == "TLSv1.3", "Keycloak speaks TLS 1.3")
            decide(authority, lab, "before")
            new_certificate(lab)
            decide(authority, lab, "with the new certificate")
            tokens = lab.sign_in(requester)
            check(core_answers(tokens) == 200, "with the new certificate: the core, never restarted, accepts a new token")
            check(core(unknown_token()) == 401, "with the new certificate: the core reads the keys again")

            cases, log = Cases(authority), pathlib.Path(authority.directory / "authority.log")
            waiting = {kind: cases.pending(requester=requester) for kind in REASONS}
            authority.people[approver].sign_in()
            authority.people[requester].sign_in()
            lab.stop()
            told = set()
            for kind, reason in REASONS.items():
                pair = None if kind == "without TLS" else false_certificate(kind, folder)
                # The core reads the keys at most twice in ten seconds (SigningKeys): asked sooner, it would refuse without trying this server.
                time.sleep(5.5)
                with impostor(lab.port, pair) as heard:
                    check(core(unknown_token()) == 503, f"{kind}: the core lets nobody in: 503")
                    page = authority.people[approver].decide(waiting[kind], "approve")
                    check(page.status == 503 and authority.state(waiting[kind]) == "PENDING_APPROVAL", f"{kind}: the authority confirms no decision")
                    check(heard == [], f"{kind}: the false Keycloak was told nothing")
                    if reason in told:
                        continue        # the log says each reason once a minute
                    told.add(reason)
                    for name, text in (("core", (work() / "core.log").read_text()), ("authority", log.read_text())):
                        check(f"The identity provider is not trusted: {reason}" in text, f"{kind}: the {name}'s log says: {reason}")
            page = authority.people[requester].browser.open("/approval")
            page = authority.people[requester].browser.open("/approval/halt", page.form("/approval/halt"))
            check("Halted" in page.body, "without the real Keycloak the person who asked still halts")
            lab.start()
            page = authority.people[approver].browser.open("/approval")
            page = authority.people[approver].browser.open("/approval/resume", page.form("/approval/resume"))
            check("Active." in page.body, "with the real Keycloak back, the approver's session of before resumes, without a restart")
            check(core(unknown_token()) == 401, "with the real Keycloak back, the core reads the keys again, without a restart")
            false_console(lab, third)
            false_database(lab, folder)
            new_authority(lab)
        with running_core():
            check(core_answers(lab.sign_in(requester)) == 200, "with a new authority: the core, restarted, accepts the person")
    finally:
        if authority:
            authority.close()
        shutil.rmtree(work())
    print("channel check: passed")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, RuntimeError, AssertionError, subprocess.CalledProcessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
