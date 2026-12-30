#!/usr/bin/env python3
"""Reads the governance API (M3-C) of the lab's core as an administrator, for a check and as examples for the console.

  governance_api.py CORE_PORT STATE OUTPUT -- COMMAND...

It is a stand-in for the admin Keycloak realm, on 127.0.0.1 only: a new key, its key set, and one token of five minutes
that is never printed or stored. COMMAND starts a core that trusts it (environment IDENTIVYR_ADMIN_OIDC_ISSUER_URI) and is
ended afterwards. STATE is the dump that governance_check.py reads. The answers are written to OUTPUT, one file each.
Real sign-in is tested elsewhere (KeycloakAdminAuthenticationIT).
Exit status 0 only if the API shows exactly the findings of STATE, each with its detail.
"""

import base64
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REALM = "/realms/identivyr-admin"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(*arguments, data=None) -> bytes:
    return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout


def main() -> int:
    core, state, output = int(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    return served(core, output.with_suffix(".log"), sys.argv[sys.argv.index("--") + 1:],
                  lambda get: check(get, json.loads(state.read_text(encoding="utf-8")), output))


def served(core: int, log: Path, command: list, check) -> int:
    """Starts the core with a key of its own, gives CHECK a function that reads one path, and ends the core."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory() as private:
        key = str(Path(private) / "key.pem")
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
        modulus = bytes.fromhex(openssl("rsa", "-in", key, "-noout", "-modulus").decode().strip().split("=")[1])
        keys = json.dumps({"keys": [{"kty": "RSA", "kid": "lab", "use": "sig", "alg": "RS256", "n": b64(modulus), "e": "AQAB"}]}).encode()
        class Keys(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == REALM + "/protocol/openid-connect/certs" else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(keys)

            def log_message(self, *_):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Keys)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        issuer = f"http://127.0.0.1:{server.server_port}{REALM}"
        now = int(time.time())
        claims = {"iss": issuer, "sub": "lab-administrator", "aud": "identivyr-core-api", "azp": "identivyr-admin-web", "typ": "Bearer",
                  "acr": "mfa", "iat": now, "auth_time": now, "exp": now + 300, "jti": "lab", "sid": "lab",
                  "resource_access": {"identivyr-core-api": {"roles": ["platform-admin"]}}}
        signed = ".".join(b64(json.dumps(p).encode()) for p in ({"alg": "RS256", "typ": "JWT", "kid": "lab"}, claims))
        token = signed + "." + b64(openssl("dgst", "-sha256", "-sign", key, data=signed.encode()))

        with log.open("wb") as out:
            process = subprocess.Popen(command, env={**os.environ, "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": issuer,
                                                         "IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP": "loopback"}, stdout=out, stderr=out)
        try:
            def get(path: str):
                request = urllib.request.Request(f"http://127.0.0.1:{core}/{path}", headers={"Authorization": "Bearer " + token})
                with opener.open(request, timeout=30) as response:
                    return json.loads(response.read())

            for attempt in range(60):
                try:
                    opener.open(f"http://127.0.0.1:{core}/actuator/health/readiness", timeout=2).close()
                    break
                except (urllib.error.URLError, OSError):
                    if process.poll() is not None or attempt == 59:
                        print(f"the core did not become ready: {log}")
                        return 1
                    time.sleep(1)
            return check(get)
        finally:
            process.terminate()
            process.wait(timeout=60)
            server.shutdown()


def check(get, state: dict, output: Path) -> int:
    base = "api/v1/admin/governance/"
    output.mkdir(parents=True, exist_ok=True)

    def save(name: str, document) -> None:
        (output / f"{name}.json").write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    problems = []
    save("evaluations-latest", get(base + "evaluations/latest"))
    findings, cursor, first = [], None, None
    while True:
        page = get(base + "findings?state=all&limit=5" + (f"&cursor={cursor}" if cursor else ""))
        first = first or page
        findings += page["findings"]
        cursor = page["next"]
        if not cursor:
            break
    save("findings-first-page", first)
    save("findings-open", get(base + "findings?limit=200"))
    save("findings-closed", get(base + "findings?state=closed&limit=200"))
    shown = {f["id"]: (f["rule"], f["state"] == "OPEN", f["change"]) for f in findings}
    expected = {f["key"]: (f["rule"], f["open"], f["change"]) for f in state["findings"]}
    if len(findings) != len(shown) or shown != expected:
        problems.append(f"the API lists {len(findings)} findings, not the {len(expected)} of the history")
    if first["evaluation"]["sequence"] != state["evaluation"]["sequence"]:
        problems.append("the API shows another evaluation")
    details = {}
    for f in findings:
        document = get(base + "findings/" + f["id"])
        if any(document["finding"][k] != v for k, v in f.items()) or not document["history"] or "detail" not in document["finding"]["shown"]:
            problems.append(f"{f['id']}: the detail does not agree with the list")
        details.setdefault("-".join((f["rule"], f["change"], "reopened" if f["reopened"] else "")).rstrip("-"), document)
    for name, document in details.items():
        save("finding-" + name, document)
    print(f"API: {len(findings)} finding(s), {sum(f['state'] == 'OPEN' for f in findings)} open, {len(details)} kinds of detail saved in {output}")
    for problem in problems:
        print(f"DIFFERENCE {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
