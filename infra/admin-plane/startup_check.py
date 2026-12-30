#!/usr/bin/env python3
"""Starts the core and the authority in every order with what they depend on, and stops what they depend on (H-1).

  startup_check.py        needs a lab that is up and migrated, with no application running, and the built jars.
                          Stops and starts containers of the lab project; deletes nothing.

What it expects: without its database a program ends and opens no port; without Keycloak it starts and lets nobody in;
a database that stops makes it unready, not dead, and it recovers by itself. At the end the open ports are compared
with the table of docs/channels.md.
"""

import base64
import contextlib
import http.client
import ipaddress
import json
import os
import pathlib
import random
import re
import socket
import subprocess
import sys
import tempfile
import time

from channels import ports as documented
from maintenance import DATABASES, Failure, PROJECT, REPOSITORY, SECRETS
from recovery_check import PORTS, check, compose

KEYCLOAK = os.environ.get("IDV_LAB_KEYCLOAK_PORT", "8180")
CORE, APPROVAL, EXECUTOR = DATABASES


def free_port():
    """The check stops and starts a program on it for minutes, so not one that the system would give to somebody else
    meanwhile (from 32768 on), nor one of the validation's labs (20000 to 20999)."""
    for port in random.sample(range(22000, 32000), 100):
        with contextlib.suppress(OSError), socket.create_server(("127.0.0.1", port)):
            return port
    raise Failure("no free port between 22000 and 32000")


class App:
    def __init__(self, name, port, path, denied, environment):
        self.name, self.port, self.path, self.denied, self.environment = name, port, path, denied, environment
        self.log = pathlib.Path(tempfile.mkstemp(prefix="idv-start-")[1])
        self.process = None

    def start(self):
        jar = next((REPOSITORY / f"backend/apps/{self.name}/target").glob(f"{self.name}-*-exec.jar"))
        with self.log.open("ab") as out:
            self.process = subprocess.Popen(["java", "-jar", str(jar)], env={**os.environ, **self.environment}, stdout=out, stderr=out)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(30)

    def get(self, path, host="127.0.0.1", **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=12)
        try:
            connection.request("GET", path, headers={"Host": host, **headers})
            return connection.getresponse().status
        except OSError:
            return 0
        finally:
            connection.close()

    def health(self, kind):
        return self.get(f"/actuator/health/{kind}")

    def until(self, kind, status, seconds, text):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.health(kind) == status:
                print(f"ok   {self.name}: {text}")
                return
            if self.process.poll() is not None:
                raise Failure(f"{self.name} ended, status {self.process.returncode}: {self.log.read_text()[-600:]}")
            time.sleep(0.3)
        raise Failure(f"{self.name}: not so within {seconds} s: {text}")


def unknown_token():
    """A token as Keycloak would write it, signed by nobody: only Keycloak's keys tell."""
    now = int(time.time())
    parts = ({"alg": "RS256", "typ": "JWT", "kid": "nobody"},
             {"iss": f"https://localhost:{KEYCLOAK}/realms/identivyr-admin", "sub": "nobody", "iat": now, "exp": now + 300}, "signature")
    return "Bearer " + ".".join(base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") for p in parts)


def listening(pid):
    """From /proc: the addresses on which a process accepts connections."""
    held = set()
    for descriptor in pathlib.Path(f"/proc/{pid}/fd").iterdir():
        with contextlib.suppress(OSError):
            held.add(os.readlink(descriptor))
    found = []
    for table in ("tcp", "tcp6"):
        path = pathlib.Path(f"/proc/{pid}/net/{table}")
        for line in path.read_text().splitlines()[1:] if path.exists() else []:
            local, state, inode = (line.split()[i] for i in (1, 3, 9))
            if state == "0A" and f"socket:[{inode}]" in held:
                address, port = local.split(":")
                words = b"".join(int(address[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(address), 8))
                address = ipaddress.ip_address(words)
                found.append(f"{getattr(address, 'ipv4_mapped', None) or address}:{int(port, 16)}")
    return sorted(found)


def published():
    names = subprocess.run(["docker", "ps", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.Label \"com.docker.compose.service\"}} {{.Ports}}"],
                           check=True, capture_output=True, text=True).stdout.splitlines()
    return {line.split(" ", 1)[0]: sorted(re.findall(r"(\S+)->", line)) for line in names}


def main():
    core = App("core-app", free_port(), "/api/v1/admin/audit-events", 401,
               {"IDENTIVYR_CORE_SECRETS_DIR": str(SECRETS / "core-runtime"), "IDENTIVYR_PLATFORM_DB_PORT": PORTS["platform-db"],
                "IDENTIVYR_VIEWED_OBJECT_KEYS_FILE": str(SECRETS / "core-viewed-objects/viewed_object_keys")})
    pages = free_port()
    host = f"approval.localhost:{pages}"
    authority = App("approval-authority-app", pages, "/approval", 302,
                    {"IDENTIVYR_APPROVAL_SECRETS_DIR": str(SECRETS / "approval-runtime"), "IDENTIVYR_APPROVAL_DB_PORT": PORTS["approval-db"],
                     "IDENTIVYR_APPROVAL_SIGNING_KEY_FILE": str(SECRETS / "approval-signing/approval_signing_key.pem"),
                     "IDENTIVYR_APPROVAL_PUBLIC_ORIGIN": f"http://{host}"})
    for app, port in ((core, "IDENTIVYR_CORE_PORT"), (authority, "IDENTIVYR_APPROVAL_AUTHORITY_PORT")):
        app.environment.update({port: str(app.port), "IDENTIVYR_ADMIN_OIDC_ISSUER_URI": f"https://localhost:{KEYCLOAK}/realms/identivyr-admin"})
    apps = [(core, CORE.service, "127.0.0.1"), (authority, APPROVAL.service, host)]
    try:
        # --- The applications first
        compose("stop", "keycloak", *(service for _, service, _ in apps))
        for app, service, _ in apps:
            app.start()
        for app, service, _ in apps:
            check(app.process.wait(90) != 0 and app.health("liveness") == 0
                  and re.search(rf"Connection to \S+:{PORTS[service]} refused", app.log.read_text()), f"{app.name} without {service} ends for that reason and opens no port")

        # --- The databases, still without Keycloak
        compose("start", "--wait", *(service for _, service, _ in apps))
        for app, *_ in apps:
            app.start()
        for app, _, name in apps:
            app.until("readiness", 200, 90, "starts without Keycloak")
            check(app.get(app.path, name) == app.denied, f"{app.name} lets nobody in: {app.denied}")

        status = core.get(core.path, Authorization=unknown_token())
        check(status in (401, 500, 503), f"core-app cannot verify a token and refuses it: {status}")

        # --- A database that stops and comes back
        for app, service, name in apps:
            compose("stop", service)
            app.until("readiness", 503, 40, f"is not ready while {service} is stopped")
            check(app.health("liveness") == 200, f"{app.name} stays alive")
            check(app.get(app.path, name) == app.denied, f"{app.name} still lets nobody in")
            compose("start", "--wait", service)
            app.until("readiness", 200, 60, f"is ready again when {service} is back, without a restart")

        # --- Keycloak last
        compose("start", "--wait", "keycloak")
        for app, _, name in apps:
            check(app.health("readiness") == 200 and app.get(app.path, name) == app.denied, f"{app.name} is ready with everything started")

        check(core.get(core.path, Authorization=unknown_token()) == 401, "core-app reads Keycloak's keys without a restart and refuses the token: 401")

        # --- What listens
        address = {row["who"]: row["address"] for row in documented().values()}
        for app, who in ((core, "core"), (authority, "authority, approval pages")):
            ports = listening(app.process.pid)
            check(ports == [f"{address[who]}:{app.port}"], f"{app.name} listens on {', '.join(ports)} only, as the table of the channels says")
        # By their names in the table; the numbers can be those of a lab that has moved its ports.
        containers = {"Keycloak": ("keycloak", KEYCLOAK), **{f"database of the {who}": (d.service, PORTS[d.service])
                                                              for who, d in (("core", CORE), ("authority", APPROVAL), ("executor", EXECUTOR))}}
        expected = {"postgres": [], **{containers[who][0]: [f"{a}:{containers[who][1]}"] for who, a in address.items() if who in containers}}
        check(published() == expected, f"the containers publish {', '.join(p for v in expected.values() for p in v)} only")
    finally:
        for app, *_ in apps:
            app.stop()
            app.log.unlink()
        with contextlib.suppress(subprocess.CalledProcessError):
            compose("start", "keycloak", *(d.service for d in DATABASES))
    print("startup check: passed")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, subprocess.SubprocessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
