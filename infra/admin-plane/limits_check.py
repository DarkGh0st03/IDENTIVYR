#!/usr/bin/env python3
"""The limits on requests, on a real lab, while somebody asks without end (SR-033, ADR-064).

  IDV_LAB_PROJECT=... limits_check.py       needs a lab that is up and migrated, with no application running, and the built
                                            jars. Makes accounts in the lab's Keycloak: never on a lab in use.

Another process of this computer asks core and authority as fast as it can, without a sign-in, with invented tokens and
cookies, with bodies that never come and with more connections than an address may have. Meanwhile two people work: they sign
in, read, ask, approve, revoke, halt and resume. Then one who has no role insists, and the ledger is counted; then many
addresses, through an intermediary; then the core starts again.
"""

import contextlib
import http.client
import json
import multiprocessing
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter

from keycloak_backup_check import CORE_PORT, Authority, Lab, check, decide, running_core
from maintenance import DATABASES, PROJECT, Failure

from gate import hostile, pki  # noqa: E402
from gate.authority import Cases, clients  # noqa: E402
from keycloak_backup_check import work  # noqa: E402

SESSION = "/api/v1/admin/session"
CORE = ("127.0.0.1", int(CORE_PORT))
PAGES = ("127.0.0.1", 8083)
PAGES_HOST = "approval.localhost:8083"


def flood(stop, results):
    """In a process of its own, so that it does not take the time of the people."""
    counted, lock = Counter(), threading.Lock()

    def asks(address, path, headers):
        mine, connection = Counter(), http.client.HTTPConnection(*address, timeout=20)
        while not stop.is_set():
            try:
                connection.request("GET", path, headers=headers() if callable(headers) else headers)
                answer = connection.getresponse()
                answer.read()
                mine[f"{address[1]} {answer.status}"] += 1
            except (OSError, http.client.HTTPException):
                mine[f"{address[1]} closed"] += 1
                connection.close()
        with lock:
            counted.update(mine)

    def slowly(address):
        """More connections than one address may have: half say nothing, half begin a body and stop."""
        held = []
        while not stop.is_set():
            with contextlib.suppress(OSError):
                s = socket.create_connection(address, 5)
                if len(held) % 2:
                    s.sendall(f"POST /approval/halt HTTP/1.1\r\nHost: {PAGES_HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\nx".encode())
                held.append(s)
            if len(held) > 1500:
                held.pop(0).close()
            time.sleep(0.002)

    invented = {"Authorization": "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6Imludm VudGVkIn0.e30.AAAA".replace(" ", "")}
    threads = [threading.Thread(target=asks, args=a) for a in [(CORE, SESSION, {})] * 2 + [(CORE, SESSION, invented)] * 2 + [(CORE, "/actuator/health/readiness", {})]
               + [(PAGES, "/approval", {"Host": PAGES_HOST})] * 2 + [(PAGES, "/approval", {"Host": PAGES_HOST, "Cookie": "__Host-idv-approval=invented"})] * 2]
    threads += [threading.Thread(target=slowly, args=(a,)) for a in (CORE, PAGES)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    results.put(dict(counted))


@contextlib.contextmanager
def flooded(numbers):
    stop, results = multiprocessing.Event(), multiprocessing.Queue()
    process = multiprocessing.Process(target=flood, args=(stop, results))
    process.start()
    time.sleep(8)       # until every count is used up and the connections are open
    try:
        yield
    finally:
        stop.set()
        numbers.update(results.get(timeout=60))
        process.join()


def ask(path, tokens=None, **headers):
    if tokens:
        headers["Authorization"] = f"Bearer {tokens['access_token']}"
    connection = http.client.HTTPConnection(*CORE, timeout=20)
    try:
        connection.request("GET", path, headers=headers)
        answer = connection.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read()
    finally:
        connection.close()


def denied():
    return int(DATABASES[0].psql("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.access.denied'"))


def memory(jar):
    """Resident memory of the program, in MiB."""
    for pid in filter(str.isdigit, os.listdir("/proc")):
        with contextlib.suppress(OSError):
            command = open(f"/proc/{pid}/cmdline", "rb").read()
            if jar in command and command.split(b"\0")[0].endswith(b"java"):
                return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1]) // 1024
    raise Failure(f"no process of {jar}")


def people_at_work(lab, authority):
    requester, approver = lab.named("idv-admin"), lab.named("idv-approver")
    tokens = lab.sign_in(requester)
    check(isinstance(tokens, dict), "during the burst a person signs in at Keycloak")
    check({ask("/api/v1/sign-in")[0] for _ in range(30)} == {200}, "during the burst the console is told where to sign in, 30 times of 30")
    times = []
    for _ in range(200):
        begun = time.monotonic()
        status = ask(SESSION, tokens)[0]
        times.append(time.monotonic() - begun)
        if status != 200:
            raise Failure(f"the core answers {status} to the person")
    times.sort()
    check(times[189] < 1, f"during the burst the core answers the person 200 times of 200, 95% within {times[189] * 1000:.0f} ms")
    decide(authority, lab, "during the burst")
    cases = Cases(authority)
    operation = cases.pending(requester=requester)
    for decision, state in (("approve", "APPROVED"), ("revoke", "REVOKED")):
        begun = time.monotonic()
        authority.people[approver].decide(operation, decision)
        check(authority.state(operation) == state, f"during the burst: {decision}, in {time.monotonic() - begun:.1f} s")
    browser = authority.people[requester].browser
    begun = time.monotonic()
    page = browser.open("/approval/halt", browser.open("/approval").form("/approval/halt"))
    check("Halted" in page.body, f"during the burst: halt, in {time.monotonic() - begun:.1f} s")
    browser = authority.people[approver].browser
    page = browser.open("/approval/resume", browser.open("/approval").form("/approval/resume"))
    check("Active." in page.body, "during the burst: resume")


def main():
    if PROJECT == "identivyr-admin":
        raise Failure("set IDV_LAB_PROJECT: this check makes accounts in the Keycloak of its project")
    lab, keys, authority = Lab(), work() / "keys", None
    ca, foreign = pki.Authority(keys, "lab"), pki.Authority(keys, "foreign")
    pki.SigningKey(keys / "grant-signing.key")
    server = ca.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}")
    try:
        lab.lose_everything()
        lab.start()
        lab.first_people()
        authority = Authority(lab, server, ca.certificate, keys / "grant-signing.key", clients(ca, foreign))
        with running_core():
            for subject in (lab.named("idv-admin"), lab.named("idv-approver")):
                authority.people[subject].sign_in()
            decide(authority, lab, "before")
            before, rows, numbers = (memory(b"core-app"), memory(b"approval-authority-app")), denied(), Counter()
            written = (work() / "core.log").stat().st_size
            with flooded(numbers):
                people_at_work(lab, authority)
            after = memory(b"core-app"), memory(b"approval-authority-app")
            print(f"     the burst: {json.dumps(numbers, sort_keys=True)}; memory of core and authority {before} MiB before, {after} after")
            for port in (CORE[1], PAGES[1]):
                check(numbers[f"{port} 429"] > 20 * sum(n for k, n in numbers.items() if k.startswith(f"{port} ") and k[-3:] not in ("429", "sed")),
                      f"port {port}: nearly everything of the burst was refused")
            check(denied() == rows, "the burst left no row in the ledger")
            written = (work() / "core.log").stat().st_size - written
            check(written < 100_000, f"the burst wrote {written} bytes in the core's log")

            nobody = lab.sign_in(lab.named("idv-approver"))
            answers = [ask(SESSION, nobody)[0] for _ in range(300)]
            check(answers[:10] == [403] * 10 and set(answers[10:]) == {429} and denied() - rows == 10,
                  "a person without a role who asks 300 times: ten refusals, each with its row in the ledger, then 429 without rows")
            log = (work() / "core.log").read_text()
            lines = [line for line in log.splitlines() if "Requests refused for being too many" in line]
            check(0 < len(lines) < 10 and "X-Forwarded" not in log, f"the core's log has {len(lines)} lines about it")

        os.environ["IDENTIVYR_TRUSTED_INTERMEDIARY"] = "127.0.0.1"
        try:
            with running_core():
                tokens, begun, statuses = lab.sign_in(lab.named("idv-admin")), time.monotonic(), Counter()
                check(ask(SESSION, tokens)[0] == 200, "the core started again, and accepts the person")
                connection = http.client.HTTPConnection(*CORE, timeout=20)
                small = memory(b"core-app")
                for i in range(30_000):
                    connection.request("GET", SESSION, headers={"X-Forwarded-For": f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}"})
                    answer = connection.getresponse()
                    answer.read()
                    statuses[answer.status] += 1
                grown = memory(b"core-app") - small
                check(set(statuses) <= {401, 429} and grown < 200 and ask(SESSION, tokens)[0] == 200,
                      f"KNOWN: whoever writes the intermediary's header invents addresses, each with its count: {dict(statuses)} in {time.monotonic() - begun:.0f} s."
                      f" The memory grows by {grown} MiB, and the person goes on")
        finally:
            del os.environ["IDENTIVYR_TRUSTED_INTERMEDIARY"]
    finally:
        if authority:
            authority.close()
        shutil.rmtree(work())
    print("limits check: passed")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, RuntimeError, AssertionError, subprocess.CalledProcessError) as e:
        print(f"FAIL: {e} {(getattr(e, 'stderr', b'') or b'')[-400:]}", file=sys.stderr)
        sys.exit(1)
