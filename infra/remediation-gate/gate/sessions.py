"""A server that is asked by nobody who signed in keeps nothing for the asker (A30, C06).

Every session that a refused request leaves behind stays in memory until it ends: enough of them fill it. They are
counted in the server's own memory, not by its answers, so that a session without a cookie would be seen too.
"""

import http.client
import os
import subprocess
from pathlib import Path

ROUNDS = 20
METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
# Anywhere, and the paths that answer to somebody.
ANYWHERE = ("/", "/no-such", "/index.html", "/actuator/health", "/actuator/no-such", "/error", "/login", "/logout")


def alive(pid: int) -> int:
    """The sessions in the memory of the server, after it has been cleaned."""
    lines = subprocess.run([str(Path(os.environ["JAVA_HOME"]) / "bin/jcmd"), str(pid), "GC.class_histogram"],
                           check=True, capture_output=True, text=True, timeout=60).stdout.splitlines()
    if not any("java.lang.String " in f"{line} " for line in lines):
        raise RuntimeError("the memory of the server cannot be read")
    return sum(int(f[1]) for f in map(str.split, lines) if len(f) > 3 and f[3] == "org.apache.catalina.session.StandardSession")


# As a browser sends them, with names of sessions that never existed.
INVENTED = "__Host-idv-approval=0123456789ABCDEF0123456789ABCDEF; JSESSIONID=0123456789ABCDEF0123456789ABCDEF"


def ask(port: int, method: str, path: str, host: str, form: bool, cookie: bool) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request(method, path, "a=b" if form else None,
                           {"Host": host, **({"Content-Type": "application/x-www-form-urlencoded"} if form else {}),
                            **({"Cookie": INVENTED} if cookie else {})})
        answer = connection.getresponse()
        answer.read()
        return answer.status
    finally:
        connection.close()


def left_behind(pid: int, port: int, hosts: tuple, paths: tuple) -> list[str]:
    """What is wrong. Every request comes from nobody: no token, and no cookie or an invented one."""
    problems, before, asked = [], alive(pid), 0
    for method in METHODS:
        for form in ((False, True) if method == "POST" else (False,)):
            count = alive(pid)
            for host in hosts:
                for path in (*ANYWHERE, *paths):
                    for number in range(ROUNDS):
                        asked += 1
                        # 429 would come before everything that could open a session, and prove nothing: the limits are raised for this case.
                        if (status := ask(port, method, path, host, form, number % 2 == 1)) >= 500 or status == 429:
                            problems.append(f"{method} {path}: {status}")
                            break
            if (more := alive(pid) - count) > 0:
                problems.append(f"{method}{' of a form' if form else ''}: {more} sessions left by {len(hosts) * (len(paths) + len(ANYWHERE)) * ROUNDS} requests")
    print(f"     {asked} requests from nobody: {before} sessions before, {alive(pid)} after")
    return problems
