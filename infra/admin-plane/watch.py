#!/usr/bin/env python3
"""Watches a running IDENTIVYR and says what is wrong (NFR-024, OR-009). It runs outside the product and only reads.

  watch.py PLAN              a round every interval, until SIGTERM or SIGINT
  watch.py PLAN --once       one round, for cron or a systemd timer that starts it every interval
  watch.py PLAN --status     what the last round found; it observes nothing

PLAN is a JSON object. Every key is required: null, or an empty list, says that something is not watched, and every
answer repeats it.

  schema            "idv-watch/1"
  interval_seconds  from the start of a round to the start of the next, at least 15
  work              a directory of its own: the lock, status.json and alerts.jsonl
  services          [{"name", "kind", "port", "ca_file", "metrics_port", "database_port", "pool"}]; kind is core,
                    authority or keycloak. ca_file is for Keycloak, which is asked over TLS: the certificate authority
                    that the core accepts from it. The last three are for the core and the authority: metrics_port is
                    their IDENTIVYR_METRICS_PORT, pool the most connections they keep open to their database (5 as delivered)
  databases         [{"name", "port"}]
  periodic          the path of the plan of periodic.py: the state of the sources is read from its journal
  commands          [{"name", "log", "max_age_seconds", "run_seconds"}]; name is executor or verifier, log the file that
                    collects its standard error, max_age_seconds how long it may go without a run, run_seconds how long
                    a run may take
  disks             [directory...]
  jstat             the path of the JDK's jstat: without it nobody watches the Java memory
  docker            the path of docker. Who may use docker is in practice an administrator of the machine
  containers        [name...], only with docker
  limits            {name: number}, to change a limit within its bounds: see LIMITS

Services and databases are asked on 127.0.0.1 only. No credential is needed, and the plan must hold none.

A check is ok, problem or unobserved. What could not be observed is never ok, never closes an alert, and has an alert of
its own (not-observed). An alert is written once when it opens and once when it closes, to alerts.jsonl and to standard
output, with its limit, why it matters and what to do. This program sends nothing: delivery belongs to the installation.
What it writes holds its own codes, numbers and the names in the plan, never text taken from an answer or a log.

Exit status of --once and --status: 0 all observed and well; 1 a problem; 3 no problem, but something not observed; 2 the
plan is not valid, or another copy is running; 4 the last answer is missing or too old, or could not be written.
"""

import argparse
import contextlib
import fcntl
import json
import os
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import periodic

MINIMUM_INTERVAL = 15
ANSWER_SECONDS = 10     # The whole of an answer, however slowly it comes.
ANSWER_BYTES = 1 << 20
TAIL_BYTES = 1 << 20
MARGIN = 120            # Seconds that a journal or a clock may be late.
MIB = 1 << 20

OK, PROBLEM, UNOBSERVED = "ok", "problem", "unobserved"

# name: (as delivered, least, most)
LIMITS = {
    "slow_milliseconds": (2000, 100, 9000),
    "age_intervals": (3, 2, 100),
    "publication_seconds": (900, 60, 86400),
    "heap_mib": (512, 320, 1 << 20),            # 512 and 320 hold Medium; with 256 it runs out of memory.
    "collector_percent": (35, 20, 90),
    "memory_percent": (90, 50, 99),
    "cpu_percent": (90, 50, 100),
    "cpu_seconds": (900, 60, 86400),
    "disk_percent": (10, 1, 50),
    "disk_gib": (5, 1, 10000),
    "inode_percent": (5, 1, 50),
}


@dataclass(frozen=True)
class Rule:
    """``opens``, ``closes``: how many rounds in a row. ``hold``: the limit that says for how many seconds as well."""
    why: str
    do: str
    opens: int = 3
    closes: int = 2
    hold: str | None = None


RULES = {
    "service-down": Rule("the service does not answer, or not as it should",
                         "look at its process and its log; one that is up but does not answer has to be restarted"),
    "service-not-ready": Rule("the service is up but cannot work, usually because its database is not reachable",
                              "look at database-down, then at the log of the service"),
    "service-slow": Rule("the service answers its own health check late, so everybody waits",
                         "look at cpu-high and memory-pressure, and at what is being published"),
    "database-down": Rule("nothing works without its database", "look at the container or the service of PostgreSQL, and at disk-low"),
    "source-failing": Rule("the last two discoveries failed or have no known outcome: what is shown is getting old",
                           "read the last output of the source in the work directory of periodic.py", 1, 1),
    "source-partial": Rule("the last two discoveries left something out: nothing can be concluded about what is missing",
                           "look at the coverage of the source in the console: often a right was taken away", 1, 1),
    "source-old": Rule("no complete discovery for too long: findings become not verifiable",
                       "look at source-failing, source-partial and collection-stuck", 1, 1),
    "collection-stuck": Rule("a cycle began and has said nothing for longer than its commands may take",
                             "look for the command that is still running: it holds the lock, and every later cycle is skipped", 1, 1),
    "collection-stopped": Rule("no cycle began when it was due", "start periodic.py again", 1, 1),
    "publication-stuck": Rule("collections wait to be published and none is being concluded",
                              "look at the log of the core and at its database", 3, 1, "publication_seconds"),
    "evaluation-failing": Rule("the last two evaluations were refused or failed: findings are not updated",
                               "read evaluate.log in the work directory of periodic.py", 1, 1),
    "evaluation-incomplete": Rule("the last two evaluations left a source out, because it exceeds a limit: what is new there is not found",
                                  "read evaluate.log in the work directory of periodic.py: it names the source and the limit", 1, 1),
    "evaluation-old": Rule("no evaluation was recorded for too long", "look at evaluation-failing and collection-stuck", 1, 1),
    "command-failing": Rule("the last run did not end well", "the exit status is in value; read the log of the command", 1, 1),
    "command-old": Rule("the command has not run for longer than the plan allows", "look at what should start it", 1, 1),
    "corrections-halted": Rule("the authority lets no correction be carried out",
                               "find out who halted them and why before anybody resumes them", 1, 1),
    "heap-limit-low": Rule("less than the declared minimum: with half of it a medium installation runs out of memory",
                           "start the service with at least -Xmx512m", 1, 1),
    "memory-pressure": Rule("Java stops the service for too much of the time to free memory: it is about to run out",
                            "give the service more memory (-Xmx) and restart it"),
    "memory-high": Rule("the system may kill a process to free memory", "free memory or raise the limit"),
    "cpu-high": Rule("everything is slower, and collections last longer", "look at what is running; more than one source at a time?",
                     3, 2, "cpu_seconds"),
    "disk-low": Rule("a database that cannot write stops", "free space or enlarge the disk; do not delete files of PostgreSQL", 2, 2),
    "connections-high": Rule("the service has more connections to its database than its pool may open, or none while it says it is ready",
                             "look at the log of the service and at what else uses its role"),
    "container-not-healthy": Rule("the container does not run, or its own check fails", "read docker logs of the container"),
    "not-observed": Rule("nobody knows how this is: it is not well until it is seen", "the checks and the reasons are in status.json"),
}

SERVICE_CHECKS = ("service-down", "service-slow")
JAVA_CHECKS = ("service-not-ready", "memory-high", "cpu-high")
HEAP_CHECKS = ("heap-limit-low", "memory-pressure")
METRIC_CHECKS = {"core": "publication-stuck", "authority": "corrections-halted"}
SOURCE_CHECKS = ("source-failing", "source-partial", "source-old")
CYCLE_CHECKS = ("collection-stuck", "collection-stopped", "evaluation-failing", "evaluation-incomplete", "evaluation-old")
COMMAND_CHECKS = ("command-failing", "command-old")
CONTAINER_CHECKS = ("container-not-healthy", "memory-high", "cpu-high")

# The commands: the name of their logs, and the exit statuses that are a problem only so many times in a row.
# Executor: 3 the outcome is not settled, 5 another one is running. Verifier: 1 something is left for the next run.
COMMANDS = {"executor": ("identivyr-executor", {3: 2, 5: 2}), "verifier": ("identivyr-access-verifier", {1: 3})}
INTERRUPTED = "interrupted"


class InvalidPlan(ValueError):
    pass


class Unseen(Exception):
    """Something could not be observed; the reason is a code of this program."""


@dataclass(frozen=True)
class Seen:
    """``known``: another check already says why this could not be observed, so it is no reason for an alert."""
    status: str
    value: object = None
    limit: object = None
    reason: str | None = None
    known: bool = False


def missing(reason: str, known: bool = False) -> Seen:
    return Seen(UNOBSERVED, reason=reason, known=known)


def judged(bad: bool, value=None, limit=None, reason: str | None = None) -> Seen:
    return Seen(PROBLEM, value, limit, reason) if bad else Seen(OK, value, limit)


# --- The plan ---------------------------------------------------------------------------------------

def read_plan(path: Path) -> dict:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise InvalidPlan(f"the plan cannot be read: {type(e).__name__}") from None

    def need(condition: bool, message: str) -> None:
        if not condition:
            raise InvalidPlan(message)

    def whole(value, least: int, most: int) -> bool:
        return type(value) is int and least <= value <= most

    def port(value) -> bool:
        return whole(value, 1, 65535)

    def absolute(value) -> bool:
        return isinstance(value, str) and value.startswith("/") and value.isprintable()

    def entries(key: str, keys: set, valid) -> None:
        need(isinstance(plan[key], list), f"{key} must be a list")
        for entry in plan[key]:
            need(isinstance(entry, dict) and set(entry) == keys and valid(entry), f"an entry of {key} is not valid")

    def name(value) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value) is not None

    def service(s: dict) -> bool:
        java = s["kind"] in METRIC_CHECKS
        own = (s["metrics_port"], s["database_port"], s["pool"])
        keycloak = s["kind"] == "keycloak" and own == (None, None, None) and absolute(s["ca_file"])
        return name(s["name"]) and port(s["port"]) and (java and s["ca_file"] is None or keycloak) \
            and all(p is None or port(p) for p in own[:2]) and (s["database_port"] is None) == (s["pool"] is None) \
            and (s["pool"] is None or whole(s["pool"], 1, 1000))

    need(isinstance(plan, dict) and plan.get("schema") == "idv-watch/1" and set(plan) == {
        "schema", "interval_seconds", "work", "services", "databases", "periodic", "commands", "disks", "jstat", "docker",
        "containers", "limits"}, "not an idv-watch/1 plan")
    need(whole(plan["interval_seconds"], MINIMUM_INTERVAL, 3600), f"interval_seconds must be a whole number, {MINIMUM_INTERVAL} to 3600")
    need(absolute(plan["work"]), "work must be an absolute path")
    for key in ("periodic", "jstat", "docker"):
        need(plan[key] is None or absolute(plan[key]), f"{key} must be an absolute path, or null")
    entries("services", {"name", "kind", "port", "ca_file", "metrics_port", "database_port", "pool"}, service)
    entries("databases", {"name", "port"}, lambda d: name(d["name"]) and port(d["port"]))
    entries("commands", {"name", "log", "max_age_seconds", "run_seconds"}, lambda c: c["name"] in COMMANDS and absolute(c["log"])
            and whole(c["max_age_seconds"], 60, 366 * 86400) and whole(c["run_seconds"], 1, 86400))
    for key, valid in (("disks", absolute), ("containers", name)):
        need(isinstance(plan[key], list) and all(map(valid, plan[key])), f"an entry of {key} is not valid")
    need(plan["docker"] is not None or not plan["containers"], "containers need docker")
    need(isinstance(plan["limits"], dict) and set(plan["limits"]) <= set(LIMITS), "a limit has no such name")
    for key, value in plan["limits"].items():
        need(whole(value, *LIMITS[key][1:]), f"{key} must be a whole number, {LIMITS[key][1]} to {LIMITS[key][2]}")

    plan["limits"] = {key: plan["limits"].get(key, bounds[0]) for key, bounds in LIMITS.items()}
    plan["cycle"] = None
    if plan["periodic"] is not None:
        try:
            plan["cycle"] = periodic.read_plan(Path(plan["periodic"]))
        except periodic.InvalidPlan as e:
            raise InvalidPlan(f"periodic: {e}") from None
    targets = ["machine", *targets_of(plan)]
    need(len(set(targets)) == len(targets), "two things have the same name")
    return plan


def targets_of(plan: dict) -> list[str]:
    return [x["name"] for key in ("services", "databases", "commands") for x in plan[key]] + plan["disks"] \
        + [f"container {c}" for c in plan["containers"]] \
        + ([] if plan["cycle"] is None else ["periodic", *(f"source {s['name']}" for s in plan["cycle"]["sources"])])


def expected(plan: dict) -> tuple[list[tuple[str, str]], list[dict]]:
    """Every check of the plan as (code, target), and what is not watched."""
    checks, left = [("memory-high", "machine")], []

    def add(codes, target: str) -> None:
        checks.extend((code, target) for code in codes)

    def leave(codes, target: str, key: str) -> None:
        left.extend({"code": code, "target": target, "plan": key} for code in codes)

    for s in plan["services"]:
        add(SERVICE_CHECKS, s["name"])
        if s["kind"] not in METRIC_CHECKS:
            continue
        add(JAVA_CHECKS, s["name"])
        for key, codes, there in (("jstat", HEAP_CHECKS, plan["jstat"]), ("metrics_port", (METRIC_CHECKS[s["kind"]],), s["metrics_port"]),
                                  ("database_port", ("connections-high",), s["database_port"])):
            (leave(codes, s["name"], key) if there is None else add(codes, s["name"]))
    for kind in ("core", "authority"):
        if all(s["kind"] != kind for s in plan["services"]):
            leave(("service-down",), kind, "services")
    for d in plan["databases"]:
        add(("database-down",), d["name"])
    for d in plan["disks"]:
        add(("disk-low",), d)
    for c in plan["containers"]:
        add(CONTAINER_CHECKS, f"container {c}")
    for c in plan["commands"]:
        add(COMMAND_CHECKS, c["name"])
    for c in COMMANDS:
        if all(x["name"] != c for x in plan["commands"]):
            leave(COMMAND_CHECKS, c, "commands")
    if plan["cycle"] is None:
        leave((*SOURCE_CHECKS, *CYCLE_CHECKS), "periodic", "periodic")
    else:
        add(CYCLE_CHECKS, "periodic")
        for s in plan["cycle"]["sources"]:
            add(SOURCE_CHECKS, f"source {s['name']}")
    for key, code in (("databases", "database-down"), ("disks", "disk-low")):
        if not plan[key]:
            leave((code,), key, key)
    return checks, left


# --- Reading, each time with a limit of size and of time ----------------------------------------------

def trusting(ca_file: str) -> ssl.SSLContext:
    """As the core reaches Keycloak: this certificate authority only, TLS 1.3, and the name in the certificate."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(ca_file)
        return context
    except (OSError, ValueError):
        raise Unseen("ca-file-not-readable") from None


def ask(port: int, path: str, context: ssl.SSLContext | None = None) -> tuple[int, bytes, float]:
    """
    The status, the body and the seconds of one GET. HTTP/1.0: the answer ends with the connection. With a context, over
    TLS: the address is still 127.0.0.1, and the certificate must be for "localhost".
    """
    began = time.monotonic()
    end = began + ANSWER_SECONDS
    try:
        with contextlib.ExitStack() as opened:
            s = opened.enter_context(socket.create_connection(("127.0.0.1", port), ANSWER_SECONDS))
            if context is not None:
                s = opened.enter_context(context.wrap_socket(s, server_hostname="localhost"))
            host = "127.0.0.1" if context is None else "localhost"
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nAccept: */*\r\n\r\n".encode("ascii"))
            answer = bytearray()
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    raise Unseen("timeout")
                s.settimeout(left)
                part = s.recv(65536)
                if not part:
                    break
                answer += part
                if len(answer) > ANSWER_BYTES:
                    raise Unseen("answer-too-large")
    except TimeoutError:
        raise Unseen("timeout") from None
    except ConnectionRefusedError:
        raise Unseen("refused") from None
    except ssl.SSLError:
        raise Unseen("tls-failed") from None
    except OSError:
        raise Unseen("connection-lost") from None
    head, _, body = bytes(answer).partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: |\r|$)", head)
    length = re.search(rb"(?im)^content-length:[ \t]*([0-9]{1,9})[ \t]*\r?$", head)
    if status is None or length is not None and int(length[1]) != len(body):
        raise Unseen("unexpected-answer")
    return int(status[1]), body, time.monotonic() - began


def health(port: int, path: str, key: str, value: str, context: ssl.SSLContext | None = None) -> float:
    """The seconds it took to say that it is well."""
    status, body, seconds = ask(port, path, context)
    if status != 200:
        raise Unseen(f"status-{status}")
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        raise Unseen("unexpected-answer") from None
    if not isinstance(document, dict) or document.get(key) != value:
        raise Unseen("unexpected-answer")
    return seconds


def metrics(port: int) -> dict[str, float]:
    status, body, _ = ask(port, "/metrics")
    if status != 200:
        raise Unseen("metrics-not-readable")
    found = {}
    for line in body.decode("utf-8", "replace").splitlines():
        m = re.fullmatch(r"(identivyr_[a-z_]+(?:\{[^{}]*\})?) ([0-9.eE+-]{1,32})", line)
        if m:
            try:
                found[m[1]] = float(m[2])
            except ValueError:
                pass
    return found


def database(port: int) -> None:
    """
    The start of a PostgreSQL connection, as far as TLS: no name is said and nobody is authenticated. The handshake is
    completed because PostgreSQL logs one that is not. The certificate is not verified: nothing is entrusted to it.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), ANSWER_SECONDS) as s:
            s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")  # SSLRequest
            answer = s.recv(1)
            if answer != b"S":
                raise Unseen("no-tls" if answer == b"N" else "unexpected-answer")
            with context.wrap_socket(s) as secured, contextlib.suppress(OSError):
                secured.unwrap()  # A goodbye: a connection cut short is one more line in the log of the database.
    except TimeoutError:
        raise Unseen("timeout") from None
    except ConnectionRefusedError:
        raise Unseen("refused") from None
    except ssl.SSLError:
        raise Unseen("tls-failed") from None
    except OSError:
        raise Unseen("connection-lost") from None


def tail(path: Path) -> list[bytes]:
    """The last whole lines of a file; the last one may still be being written, and then it is left out."""
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise Unseen("not-a-file")
            size = f.seek(0, os.SEEK_END)
            f.seek(max(0, size - TAIL_BYTES))
            data = f.read(TAIL_BYTES)
    except FileNotFoundError:
        raise Unseen("no-file") from None
    except OSError:
        raise Unseen("file-not-readable") from None
    lines = data.split(b"\n")[:-1]
    return lines[1:] if size > TAIL_BYTES else lines


def objects(lines: list[bytes]) -> list[dict | None]:
    """One for each line; None where there is no JSON object."""
    out = []
    for line in lines:
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            value = None
        out.append(value if isinstance(value, dict) else None)
    return out


def moment(text) -> float | None:
    try:
        at = datetime.fromisoformat(text)
        return at.timestamp() if at.tzinfo else None
    except (TypeError, ValueError, OverflowError):
        return None


def tool(command: list[str]) -> str:
    """What a program prints. It gets no environment of ours, and its errors are not read."""
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, start_new_session=True)
    except OSError:
        raise Unseen("tool-not-found") from None
    end, out = time.monotonic() + ANSWER_SECONDS, bytearray()
    try:
        while True:
            left = end - time.monotonic()
            if left <= 0 or not select.select([process.stdout], [], [], left)[0]:
                raise Unseen("tool-timeout")
            part = os.read(process.stdout.fileno(), 65536)
            if not part:
                break
            out += part
            if len(out) > ANSWER_BYTES:
                raise Unseen("answer-too-large")
        if process.wait(max(0.1, end - time.monotonic())) != 0:
            raise Unseen("tool-failed")
    except subprocess.TimeoutExpired:
        raise Unseen("tool-timeout") from None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
    return out.decode("utf-8", "replace")


# --- Processes, from /proc: never their environment or their arguments ---------------------------------

@dataclass(frozen=True)
class Process:
    pid: int
    started: int            # In ticks since the machine started: with the pid, one process only.
    cpu_seconds: float
    resident: int
    processors: float       # How many it may use.
    memory: int             # How much it may use.
    sockets: frozenset


class System:
    """What /proc and /sys say."""

    def __init__(self, proc: Path = Path("/proc"), cgroup: Path = Path("/sys/fs/cgroup")):
        self.proc, self.cgroup = proc, cgroup

    def memory(self) -> tuple[int, int]:
        """Total and available, in bytes."""
        try:
            fields = dict(re.findall(r"(?m)^(MemTotal|MemAvailable): +([0-9]+) kB$", (self.proc / "meminfo").read_text()))
            return int(fields["MemTotal"]) * 1024, int(fields["MemAvailable"]) * 1024
        except (OSError, KeyError):
            raise Unseen("not-on-this-system") from None

    def connections(self, base: Path) -> list[tuple[int, int, str, int, str]]:
        """Local port, remote port, state, user and inode of every TCP socket."""
        out = []
        for name in ("tcp", "tcp6"):
            try:
                lines = (base / "net" / name).read_text().splitlines()[1:]
            except FileNotFoundError:
                continue
            for f in map(str.split, lines):
                out.append((int(f[1].rsplit(":", 1)[1], 16), int(f[2].rsplit(":", 1)[1], 16), f[3], int(f[7]), f[9]))
        return out

    def sockets(self, pid: str) -> frozenset:
        found = set()
        for fd in os.listdir(self.proc / pid / "fd"):
            try:
                link = os.readlink(self.proc / pid / "fd" / fd)
            except FileNotFoundError:
                continue
            if link.startswith("socket:["):
                found.add(link[8:-1])
        return frozenset(found)

    def listening(self, port: int) -> Process:
        """The Java process that listens on the port."""
        try:
            listeners = {inode: user for local, _, state, user, inode in self.connections(self.proc) if state == "0A" and local == port}
            if not listeners:
                raise Unseen("not-listening")
            hidden = False
            for pid in filter(str.isdigit, os.listdir(self.proc)):
                try:
                    sockets = self.sockets(pid)
                    if listeners.keys() & sockets:
                        return self.process(pid, sockets)
                except PermissionError:
                    hidden = True
                except (FileNotFoundError, ProcessLookupError):
                    continue
            raise Unseen("of-another-user" if hidden else "process-not-found")
        except (OSError, ValueError, IndexError):
            raise Unseen("not-on-this-system") from None

    def process(self, pid: str, sockets: frozenset) -> Process:
        base = self.proc / pid
        if (base / "comm").read_text().strip() != "java":
            raise Unseen("not-java")  # For example the proxy of docker, in front of a container.
        fields = (base / "stat").read_text().rpartition(")")[2].split()
        status = (base / "status").read_text()
        resident = re.search(r"(?m)^VmRSS:\s+([0-9]+) kB$", status)
        allowed = re.search(r"(?m)^Cpus_allowed_list:\s+([0-9,-]+)$", status)
        if resident is None or allowed is None:
            raise Unseen("process-not-found")
        ranges = [r.split("-") for r in allowed[1].split(",")]
        processors, memory = self.bounds(base)
        return Process(int(pid), int(fields[19]), (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), int(resident[1]) * 1024,
                       min(processors, sum(int(r[-1]) - int(r[0]) + 1 for r in ranges)), min(memory, self.memory()[0]), sockets)

    def bounds(self, base: Path) -> tuple[float, float]:
        """The processors and the memory that the control groups of the process allow (cgroup v2)."""
        processors = memory = float("inf")
        group = re.search(r"(?m)^0::(/.*)$", (base / "cgroup").read_text())
        path = (group[1] if group else "/").strip("/")
        while True:
            try:
                quota, period = (self.cgroup / path / "cpu.max").read_text().split()
                if quota != "max":
                    processors = min(processors, int(quota) / int(period))
            except (OSError, ValueError):
                pass
            try:
                memory = min(memory, int((self.cgroup / path / "memory.max").read_text()))
            except (OSError, ValueError):
                pass
            if not path:
                return processors, memory
            path = path.rpartition("/")[0]


def columns(text: str) -> dict[str, float]:
    """The one line of numbers that jstat prints under its names."""
    lines = text.split("\n")
    try:
        names, values = lines[0].split(), lines[1].split()
        if len(names) != len(values):
            raise ValueError
        return {n: float(v) for n, v in zip(names, values) if v != "-"}
    except (IndexError, ValueError):
        raise Unseen("unexpected-answer") from None


# --- The checks -------------------------------------------------------------------------------------

class Watch:
    """One round: what each check of the plan sees. ``memory`` is what it must still know in the next round; ``ticks`` a clock that nobody sets."""

    def __init__(self, plan: dict, memory: dict, opened: set, now: float, ticks, system: System):
        self.plan, self.limits, self.memory, self.opened = plan, plan["limits"], memory, opened
        self.now, self.ticks, self.system = now, ticks, system
        self.seen: dict[tuple[str, str], Seen] = {}

    def round(self) -> dict[tuple[str, str], Seen]:
        steps = [("machine",)]
        for step, key in (("service", "services"), ("database", "databases"), ("disk", "disks"), ("command", "commands"), ("container", "containers")):
            steps += [(step, entry) for entry in self.plan[key]]
        if self.plan["cycle"] is not None:
            steps.append(("cycle",))
        start, began = self.now, time.monotonic()
        for step, *entry in steps:
            # A round may take minutes: what a journal or a log got meanwhile does not come from the future.
            self.now = start + time.monotonic() - began
            try:
                getattr(self, step)(*entry)
            except Exception as e:  # One check that breaks must not blind the others: what it leaves out is unobserved.
                print(f"watch: {step}: {type(e).__name__}", file=sys.stderr)
        return {key: self.seen.get(key, missing("internal-error")) for key in expected(self.plan)[0]}

    def say(self, target: str, code: str, seen: Seen) -> None:
        self.seen[code, target] = seen

    def over(self, code: str, target: str, value: float, limit: float, back: float, reason: str | None = None) -> Seen:
        """Above the limit; an alert that is open needs less than ``back`` to close."""
        return judged(value > (back if (code, target) in self.opened else limit), value, limit, reason)

    def machine(self) -> None:
        try:
            total, available = self.system.memory()
        except Unseen as e:
            return self.say("machine", "memory-high", missing(str(e)))
        self.share("machine", total - available, total)

    def share(self, target: str, used: float, most: float) -> None:
        limit = self.limits["memory_percent"]
        self.say(target, "memory-high", self.over("memory-high", target, round(100 * used / most, 1), limit, limit - 5))

    def service(self, s: dict) -> None:
        name, java = s["name"], s["kind"] in METRIC_CHECKS
        path, key, value = ("/actuator/health/liveness", "status", "UP") if java else ("/realms/master", "realm", "master")
        try:
            context = None if java else trusting(s["ca_file"])
        except Unseen as e:
            # Nobody looked at Keycloak: that is not to say that it is down.
            for code in ("service-down", "service-slow"):
                self.say(name, code, missing(str(e)))
            return
        try:
            seconds = health(s["port"], path, key, value, context)
            self.say(name, "service-down", judged(False))
            limit = self.limits["slow_milliseconds"]
            self.say(name, "service-slow", self.over("service-slow", name, round(1000 * seconds), limit, limit / 2))
        except Unseen as e:
            # No answer, or a wrong one, is what this check looks for: not something that it could not see.
            self.say(name, "service-down", Seen(PROBLEM, reason=str(e)))
            for code, target in expected(self.plan)[0]:
                if target == name and code != "service-down":
                    self.say(name, code, missing("service-down", known=True))
            return
        if java:
            ready = self.ready(s)
            self.metric(s, ready)
            self.process(s, ready)

    def ready(self, s: dict) -> bool:
        try:
            health(s["port"], "/actuator/health/readiness", "status", "UP")
        except Unseen as e:
            self.say(s["name"], "service-not-ready", Seen(PROBLEM, reason=str(e)))
            return False
        self.say(s["name"], "service-not-ready", judged(False))
        return True

    def metric(self, s: dict, ready: bool) -> None:
        if s["metrics_port"] is None:
            return
        name, code = s["name"], METRIC_CHECKS[s["kind"]]
        before = self.memory.pop(f"published {name}", None)
        try:
            found = metrics(s["metrics_port"])
            gauge = 'identivyr_halted{scope="all"}' if s["kind"] == "authority" else 'identivyr_observation_runs{status="COMPLETING"}'
        except Unseen:
            return self.say(name, code, missing("metrics-not-readable"))
        if gauge not in found:  # The service leaves out what it could not read, as when its database is not there.
            return self.say(name, code, missing("measure-missing", known=not ready))
        if s["kind"] == "authority":
            return self.say(name, code, judged(found[gauge] != 0))
        # A queue is normal, with one source published at a time: what is not is a queue where nothing is concluded.
        # An attempt that failed concludes nothing: the core tries again, and the count of the failed ones goes on.
        concluded = sum(found.get(f'identivyr_publication_seconds_count{{result="{r}"}}', 0) for r in ("published", "rejected"))
        self.memory[f"published {name}"] = concluded
        waiting = int(found[gauge])
        if waiting and before is None:
            return self.say(name, code, missing("first-measure"))
        self.say(name, code, judged(waiting > 0 and concluded == before, waiting, self.limits["publication_seconds"]))

    def process(self, s: dict, ready: bool) -> None:
        name = s["name"]
        before = self.memory.pop(f"process {name}", None)
        try:
            p = self.system.listening(s["port"])
        except Unseen as e:
            for code in ("memory-high", "cpu-high", "connections-high", *HEAP_CHECKS):
                self.say(name, code, missing(str(e)))
            return
        now = {"pid": p.pid, "started": p.started, "cpu": p.cpu_seconds, "at": self.ticks()}
        self.memory[f"process {name}"] = now
        # After a restart, of the service or of the machine, the old measures belong to another process.
        if before is None or (before["pid"], before["started"]) != (p.pid, p.started) or before["at"] >= now["at"]:
            before = None
        self.share(name, p.resident, p.memory)
        if before is None:
            self.say(name, "cpu-high", missing("first-measure"))
        else:
            self.busy(name, 100 * (p.cpu_seconds - before["cpu"]) / (now["at"] - before["at"]) / p.processors)
        if s["database_port"] is not None:
            held = sum(1 for _, remote, state, _, inode in self.system.connections(self.system.proc)
                       if state == "01" and remote == s["database_port"] and inode in p.sockets)
            none = held == 0 and ready
            self.say(name, "connections-high", judged(none or held > s["pool"], held, s["pool"], "none-while-ready" if none else None))
        if self.plan["jstat"] is not None:
            self.heap(name, p, before, now)

    def busy(self, target: str, percent: float) -> None:
        limit = self.limits["cpu_percent"]
        self.say(target, "cpu-high", self.over("cpu-high", target, round(max(0.0, percent), 1), limit, limit - 10))

    def heap(self, name: str, p: Process, before: dict | None, now: dict) -> None:
        try:
            if before is None or "heap" not in before:
                c = columns(tool([self.plan["jstat"], "-gccapacity", str(p.pid)]))
                # G1 can give either part the whole heap; with the other collectors the two parts share it.
                now["heap"] = (c["NGCMX"] if c["NGCMX"] == c["OGCMX"] else c["NGCMX"] + c["OGCMX"]) / 1024
            else:
                now["heap"] = before["heap"]
            c = columns(tool([self.plan["jstat"], "-gc", str(p.pid)]))
            # Only what stops the service, not what is done beside it. When it was read: a slow service makes the round longer.
            now["stopped"], now["stopped_at"] = c["YGCT"] + c["FGCT"], self.ticks()
        except (Unseen, KeyError) as e:
            for code in HEAP_CHECKS:
                self.say(name, code, missing(str(e) if isinstance(e, Unseen) else "unexpected-answer"))
            return
        self.say(name, "heap-limit-low", judged(now["heap"] < self.limits["heap_mib"], round(now["heap"]), self.limits["heap_mib"]))
        if before is None or "stopped" not in before:
            return self.say(name, "memory-pressure", missing("first-measure"))
        limit = self.limits["collector_percent"]
        percent = 100 * (now["stopped"] - before["stopped"]) / (now["stopped_at"] - before["stopped_at"])
        self.say(name, "memory-pressure", self.over("memory-pressure", name, round(percent, 1), limit, limit - 5))

    def database(self, d: dict) -> None:
        try:
            database(d["port"])
            self.say(d["name"], "database-down", judged(False))
        except Unseen as e:
            self.say(d["name"], "database-down", Seen(PROBLEM, reason=str(e)))

    def disk(self, path: str) -> None:
        try:
            v = os.statvfs(path)
        except OSError:
            return self.say(path, "disk-low", missing("directory-not-readable"))
        if not v.f_blocks:
            return self.say(path, "disk-low", missing("size-not-known"))
        # An alert that is open needs a fifth more than the limit to close.
        factor = 1.2 if ("disk-low", path) in self.opened else 1
        free, percent = v.f_bavail * v.f_frsize / (1 << 30), 100 * v.f_bavail / v.f_blocks
        value = {"free_gib": round(free, 2), "free_percent": round(percent, 1)}
        limit = {"free_gib": self.limits["disk_gib"], "free_percent": self.limits["disk_percent"]}
        reason = "space" if free < factor * limit["free_gib"] or percent < factor * limit["free_percent"] else None
        if v.f_files:  # Some file systems have no fixed number of files.
            files = 100 * v.f_favail / v.f_files
            value["free_files_percent"], limit["free_files_percent"] = round(files, 1), self.limits["inode_percent"]
            reason = reason or ("files" if files < factor * limit["free_files_percent"] else None)
        self.say(path, "disk-low", judged(reason is not None, value, limit, reason))

    def command(self, c: dict) -> None:
        name = c["name"]
        service, tolerated = COMMANDS[name]
        path = Path(c["log"])
        try:
            documents = objects(tail(path))
            written = path.stat().st_mtime
        except (Unseen, OSError) as e:
            for code in COMMAND_CHECKS:
                self.say(name, code, missing(str(e) if isinstance(e, Unseen) else "file-not-readable"))
            return
        runs, last = [], -1
        for i, document in enumerate(documents):
            run = self.run(document, service)
            if run is not None:
                runs.append(run)
                last = i
        # What another process wrote after the last event is a run that has not ended, or was killed before it could say so.
        unfinished = any(self.writer(d) is None or not runs or self.writer(d) != runs[-1][2] for d in documents[last + 1:])
        if unfinished and self.now - written > c["run_seconds"]:
            self.say(name, "command-failing", Seen(PROBLEM, reason="ended-without-a-word"))
        elif not runs:
            self.say(name, "command-failing", missing("no-run-recorded"))
        else:
            status = runs[-1][1]
            times = 2 if status == INTERRUPTED else tolerated.get(status, 1)
            bad = len(runs) >= times and all(r[1] != 0 for r in runs[-times:])
            self.say(name, "command-failing", judged(bad, status))
        if not runs:
            return self.say(name, "command-old", missing("no-run-recorded"))
        age = round(self.now - runs[-1][0])
        self.say(name, "command-old", missing("clock") if age < -MARGIN else judged(age > c["max_age_seconds"], max(0, age), c["max_age_seconds"]))

    @staticmethod
    def writer(document: dict | None) -> object:
        """The pid in a line of a log, if it has one."""
        process = (document or {}).get("process")
        return process.get("pid") if isinstance(process, dict) else None

    @staticmethod
    def run(document: dict | None, service: str) -> tuple[float, object, object] | None:
        """When a run ended, its exit status and its pid, if the line is the event of one (NFR-021)."""
        try:
            if document["service"]["name"] != service or document["log"]["logger"] != "io.identivyr.command":
                return None
            end, status = moment(document["event"]["end"]), document["process"].get("exit_code", INTERRUPTED)
        except (KeyError, TypeError, AttributeError):
            return None
        return None if end is None or status != INTERRUPTED and type(status) is not int else (end, status, Watch.writer(document))

    def container(self, name: str) -> None:
        target = f"container {name}"
        try:
            # The whole state: a template that names Health fails for a container that has no check of its own.
            shown = tool([self.plan["docker"], "inspect", "--type", "container", "--format", "[{{json .State}}, {{.HostConfig.NanoCpus}}]", name])
            try:
                state, limit = json.loads(shown)
                running, health = state["Status"] == "running", state.get("Health", {"Status": "none"})["Status"]
                processors = int(limit) / 1e9 or os.cpu_count() or 1
            except (ValueError, KeyError, TypeError, AttributeError):
                raise Unseen("unexpected-answer") from None
        except Unseen as e:
            for code in CONTAINER_CHECKS:
                self.say(target, code, missing(str(e)))
            return
        well = running and health in ("healthy", "starting", "none")
        self.say(target, "container-not-healthy", judged(not well, reason=None if well else "unhealthy" if running else "not-running"))
        if not running:
            for code in ("memory-high", "cpu-high"):
                self.say(target, code, missing("not-running", known=True))
            return
        try:
            used = re.fullmatch(r"([0-9.]+)% ([0-9.]+)%\n?", tool([self.plan["docker"], "stats", "--no-stream", "--format",
                                                                     "{{.CPUPerc}} {{.MemPerc}}", name]))
            if used is None:
                raise Unseen("unexpected-answer")
        except Unseen as e:
            for code in ("memory-high", "cpu-high"):
                self.say(target, code, missing(str(e)))
            return
        self.share(target, float(used[2]), 100)
        self.busy(target, float(used[1]) / processors)

    # --- The journal of periodic.py ---------------------------------------------------------------

    def cycle(self) -> None:
        plan = self.plan["cycle"]
        try:
            entries = [(moment(e.get("at")), e) for e in objects(tail(Path(plan["work"]) / "journal.jsonl")) if e is not None]
            entries = [(at, e) for at, e in entries if at is not None and at <= self.now + MARGIN]
            # A cycle that was skipped says nothing about the one that runs.
            steps = [(at, e) for at, e in entries if e.get("event") in ("cycle-started", "discovery", "evaluation", "stopped")]
            if not steps:
                raise Unseen("journal-empty")
        except Unseen as e:
            for code, target in expected(self.plan)[0]:
                if code in SOURCE_CHECKS or code in CYCLE_CHECKS:
                    self.say(target, code, missing(str(e)))
            return
        at, last = steps[-1]
        silent, interval = max(0, round(self.now - at)), plan["interval_seconds"]
        starts = [t for t, e in steps if e["event"] == "cycle-started"]
        began = starts[-1] if starts else at
        running = last["event"] in ("cycle-started", "discovery")
        # Between two lines there can be a discovery, the wait for its outcome, and one last question about it.
        most = 2 * plan["timeout_seconds"] + plan["settle_seconds"] + MARGIN
        self.say("periodic", "collection-stuck", judged(running and silent > most, silent if running else None, most))
        late = max(0, round(self.now - max(at, began + interval)))
        self.say("periodic", "collection-stopped", judged(not running and late > MARGIN, None if running else late, MARGIN))

        # A cycle that takes longer than the interval delays the next one: that is slow, not old.
        lasted = [t - max((s for s in starts if s <= t), default=t) for t, e in steps if e["event"] == "evaluation"]
        oldest = self.limits["age_intervals"] * max(interval, round(lasted[-1]) if lasted else 0)
        for s in plan["sources"]:
            results = [(t, e.get("result")) for t, e in steps if e["event"] == "discovery" and e.get("source") == s["name"]]
            # "settled" only says that the outcome is known to somebody, and it may be a refusal: no news, good or bad.
            known = [r for _, r in results if r in ("complete", "partial", "failed", "unknown")]
            self.say(f"source {s['name']}", "source-failing", self.twice(results, known, ("failed", "unknown")))
            self.say(f"source {s['name']}", "source-partial",
                     self.twice(results, [r for r in known if r in ("complete", "partial")], ("partial",), known=bool(known)))
            self.age(f"source {s['name']}", "source-old", results, "complete", oldest)
        results = [(t, e.get("result")) for t, e in steps if e["event"] == "evaluation"]
        known = [r for _, r in results if r in ("recorded", "incomplete", "refused", "failed")]
        self.say("periodic", "evaluation-failing", self.twice(results, known, ("refused", "failed")))
        self.say("periodic", "evaluation-incomplete",
                 self.twice(results, [r for r in known if r in ("recorded", "incomplete")], ("incomplete",), known=bool(known)))
        # An incomplete one is recorded too, and judged every other source.
        self.age("periodic", "evaluation-old", [(t, "recorded" if r == "incomplete" else r) for t, r in results], "recorded", oldest)

    @staticmethod
    def twice(results: list, outcomes: list[str], bad: tuple, known: bool = False) -> Seen:
        if not outcomes:
            return missing("outcome-not-recorded", known) if results else missing("no-run-recorded", known=True)
        return judged(len(outcomes) > 1 and all(r in bad for r in outcomes[-2:]), outcomes[-1])

    def age(self, target: str, code: str, results: list, good: str, limit: int) -> None:
        """How old the last good one is. It is remembered, because the journal may be cut; without one, since when it is awaited."""
        key, first = f"last {target}", f"first {target}"
        found = [t for t, r in results if r == good] + ([self.memory[key]] if key in self.memory else [])
        self.memory[first] = min([self.memory.get(first, self.now), *(t for t, _ in results)])
        if found:
            self.memory[key] = max(found)
        age = round(self.now - (max(found) if found else self.memory[first]))
        if age < -MARGIN:
            seen = missing("clock")
        elif not found and age <= limit:
            seen = missing("none-yet", known=True)
        else:
            seen = judged(age > limit, max(0, age), limit, None if found else "never")
        self.say(target, code, seen)


# --- Alerts -----------------------------------------------------------------------------------------

def written(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds")


class Book:
    """The state of every check and alert, kept in status.json: one that is open stays open across a restart."""

    def __init__(self, plan: dict):
        self.plan = plan
        self.work = Path(plan["work"])
        self.forget()

    def forget(self) -> None:
        self.checks: dict[str, dict] = {}
        self.memory: dict = {}
        self.pending: list[str] = []
        self.at: float | None = None
        self.lasted = 0.0

    def load(self) -> None:
        try:
            document = json.loads((self.work / "status.json").read_text(encoding="utf-8"))
            kept = document["state"]
            if document["schema"] != "idv-watch-status/1" or not isinstance(kept["memory"], dict) \
                    or not all({"code", "target", "status", "bad", "good", "alert"} <= set(c) for c in kept["checks"].values()):
                raise ValueError
            self.checks, self.memory, self.at, self.pending = kept["checks"], kept["memory"], float(kept["at"]), list(kept["pending"])
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.forget()
            print("watch: status.json is not readable: starting without it, and open alerts are said again", file=sys.stderr)
            return
        # Said, and perhaps not written, when the program was stopped.
        if self.pending:
            try:
                there = {line.decode("utf-8", "replace") for line in tail(self.work / "alerts.jsonl")}
            except Unseen:
                there = set()
            self.pending = [line for line in self.pending if line not in there]

    def opened(self) -> set:
        return {(c["code"], c["target"]) for c in self.checks.values() if c["alert"]}

    def update(self, now: float, seen: dict[tuple[str, str], Seen], lasted: float = 0.0) -> None:
        """A round that ended ``now`` and took ``lasted`` seconds, measured by a clock that nobody sets."""
        # After a pause nobody knows what happened in between: nothing is "in a row" any more. The round itself is no
        # pause: when everything is silent it takes minutes, and that is when the alerts are needed.
        if self.at is not None and (now < self.at or now - self.at - lasted > 3 * self.plan["interval_seconds"] + 60):
            for c in self.checks.values():
                c.update(bad=0, good=0)
        self.at, self.lasted = now, lasted
        unseen: dict[str, dict] = {target: {} for _, target in seen}
        for (code, target), s in seen.items():
            if s.status == UNOBSERVED and not s.known:
                unseen[target][code] = s.reason
        seen = seen | {("not-observed", target): judged(bool(codes), codes or None) for target, codes in unseen.items()}
        for key in [k for k, c in self.checks.items() if (c["code"], c["target"]) not in seen]:
            gone = self.checks.pop(key)
            if gone["alert"]:
                self.alert("closed", now, gone, "no-longer-watched")
        for (code, target), s in seen.items():
            self.check(now, code, target, s)

    def check(self, now: float, code: str, target: str, s: Seen) -> None:
        c = self.checks.setdefault(f"{code} {target}", {"code": code, "target": target, "status": None, "bad": 0, "good": 0, "alert": None})
        if c["status"] != s.status:
            c["since"] = written(now)
        c.update(status=s.status, value=s.value, limit=s.limit, reason=s.reason)
        rule = RULES[code]
        if s.status == PROBLEM:
            if c["bad"] == 0:
                c["first_bad"] = now
            c["bad"], c["good"] = c["bad"] + 1, 0
            held = now - c["first_bad"] >= (self.plan["limits"][rule.hold] if rule.hold else 0)
            if not c["alert"] and c["bad"] >= rule.opens and held:
                c["alert"] = {"since": written(c["first_bad"]), "opened": written(now)}
                self.alert("opened", now, c, s.reason)
        elif s.status == OK:
            c["bad"], c["good"] = 0, c["good"] + 1
            if c["alert"] and c["good"] >= rule.closes:
                self.alert("closed", now, c, None)
                c["alert"] = None
        else:
            c["good"] = 0  # What is not seen closes nothing, and does not make a problem go away.

    def alert(self, event: str, now: float, c: dict, reason: str | None) -> None:
        rule = RULES[c["code"]]
        line = json.dumps({"at": written(now), "event": event, "code": c["code"], "target": c["target"], "since": c["alert"]["since"],
                           "value": c["value"], "limit": c["limit"], "reason": reason, "why": rule.why, "do": rule.do})
        self.pending.append(line)
        try:
            print(line, flush=True)
        except OSError:
            pass  # Nobody reads the output: alerts.jsonl has the line.

    def outcome(self) -> str:
        checks = [c for c in self.checks.values() if c["code"] != "not-observed"]
        if any(c["status"] == PROBLEM or c["alert"] for c in checks):
            return PROBLEM
        return UNOBSERVED if any(c["status"] == UNOBSERVED for c in checks) else OK

    def save(self) -> bool:
        """
        First the state with the lines still to write, then the lines: a stop in between loses none and writes none twice.
        On a full disk both stay in memory for the next round.
        """
        try:
            self.replace()
            if self.pending:
                self.append(("\n".join(self.pending) + "\n").encode("utf-8"))
                self.pending = []
            return True
        except OSError as e:
            print(f"watch: the outcome could not be written: {type(e).__name__} {e.errno}", file=sys.stderr)
            return False

    def replace(self) -> None:
        checks = [{k: c.get(k) for k in ("code", "target", "status", "since", "value", "limit", "reason")} for c in self.checks.values()]
        document = {"schema": "idv-watch-status/1", "at": written(self.at), "next_by": written(self.at + 2 * (self.plan["interval_seconds"] + self.lasted) + 60),
                    "outcome": self.outcome(),
                    "alerts": [{"code": c["code"], "target": c["target"], **c["alert"], "do": RULES[c["code"]].do}
                               for c in self.checks.values() if c["alert"]],
                    "checks": checks, "not_watched": expected(self.plan)[1],
                    "state": {"at": self.at, "checks": self.checks, "memory": self.memory, "pending": self.pending}}
        new = self.work / "status.json.new"
        with open(new, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(new, self.work / "status.json")

    def append(self, data: bytes) -> None:
        with open(self.work / "alerts.jsonl", "ab", buffering=0) as f:
            size = f.seek(0, os.SEEK_END)
            try:
                if f.write(data) != len(data):
                    raise OSError(28, "short write")
                os.fsync(f.fileno())
            except OSError:
                f.truncate(size)  # Half a line would be read as a broken one.
                raise


EXIT = {OK: 0, PROBLEM: 1, UNOBSERVED: 3}


def status(plan: dict) -> int:
    """What the last round found, if it is recent."""
    try:
        document = json.loads((Path(plan["work"]) / "status.json").read_text(encoding="utf-8"))
        del document["state"]
        recent = moment(document["at"]) - MARGIN <= time.time() <= moment(document["next_by"])
        code = EXIT[document["outcome"]]
    except (OSError, ValueError, KeyError, TypeError):
        print("watch: there is no outcome to read", file=sys.stderr)
        return 4
    print(json.dumps(document, indent=1))
    if not recent:
        print("watch: the outcome is old: nobody is watching, or a round takes much longer than the one before", file=sys.stderr)
        return 4
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("plan", type=Path)
    how = parser.add_mutually_exclusive_group()
    how.add_argument("--once", action="store_true", help="one round")
    how.add_argument("--status", action="store_true", help="read the last outcome")
    args = parser.parse_args()
    try:
        plan = read_plan(args.plan)
    except InvalidPlan as e:
        print(f"watch: {e}", file=sys.stderr)
        return 2
    if args.status:
        return status(plan)
    os.umask(0o077)
    work = Path(plan["work"])
    try:
        work.mkdir(parents=True, exist_ok=True)
        lock = os.open(work / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("watch: another copy is running", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"watch: the work directory cannot be used: {type(e).__name__}", file=sys.stderr)
        return 4
    stopping = threading.Event()
    periodic.stop_on_signals(stopping)
    book, system = Book(plan), System()
    book.load()
    while True:
        began = time.monotonic()
        # The second clock goes on across a restart of this program, and nobody sets it.
        seen = Watch(plan, book.memory, book.opened(), time.time(), lambda: time.clock_gettime(time.CLOCK_BOOTTIME), system).round()
        book.update(time.time(), seen, time.monotonic() - began)
        saved = book.save()
        if args.once:
            return EXIT[book.outcome()] if saved else 4
        if stopping.wait(max(0.0, began + plan["interval_seconds"] - time.monotonic())):
            return 0


if __name__ == "__main__":
    sys.exit(main())
