"""The watch over a running installation (NFR-024, OR-009), with services, databases and logs made for each test.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import contextlib
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "watch.py"
sys.path.insert(0, str(SCRIPT.parent))
import watch  # noqa: E402
from watch import OK, PROBLEM, UNOBSERVED, InvalidPlan, Seen, Unseen  # noqa: E402

SENTINEL = "s3ntinel-hunter2"
UP = b'{"status":"UP"}'
# A service in a process called java: it answers on a port and keeps connections to another.
JAVA = """
import http.server, socket, sys
held = [socket.create_connection(("127.0.0.1", int(sys.argv[1]))) for _ in range(int(sys.argv[2]))]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"status":"UP"}')
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
print(s.server_port, flush=True)
s.serve_forever()
"""


def answer(body=UP, status="200 OK", length=None):
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body) if length is None else length}\r\n\r\n".encode() + body


def at(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


class Base(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.now = 1_800_000_000.0
        self.memory, self.opened = {}, set()

    def serve(self, reply, tls=None):
        """A port on loopback; ``reply(path, connection)`` answers each request, or is the answer itself. ``tls``: a server's context."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def one(c):
            with contextlib.suppress(OSError), c if tls is None else tls.wrap_socket(c, server_side=True) as c:
                path = (c.recv(4096).split(b" ") + [b""])[1].decode("latin-1")
                out = reply(path, c) if callable(reply) else reply
                if out is not None:
                    c.sendall(out)

        def loop():
            with contextlib.suppress(OSError):
                while True:
                    threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    @staticmethod
    def closed():
        with socket.create_server(("127.0.0.1", 0)) as s:
            return s.getsockname()[1]

    def core(self, port, **changes):
        return {"name": "core", "kind": "core", "port": port, "ca_file": None, "metrics_port": None, "database_port": None, "pool": None} | changes

    def raw(self, **changes):
        return {"schema": "idv-watch/1", "interval_seconds": 30, "work": str(self.base / "work"), "services": [], "databases": [],
                "periodic": None, "commands": [], "disks": [], "jstat": None, "docker": None, "containers": [], "limits": {}} | changes

    def file(self, plan):
        path = self.base / "plan.json"
        path.write_text(json.dumps(plan), encoding="utf-8")
        return path

    def plan(self, **changes):
        return watch.read_plan(self.file(self.raw(**changes)))

    def round(self, plan, ticks=1000.0, system=None):
        return watch.Watch(plan, self.memory, self.opened, self.now, ticks if callable(ticks) else lambda: ticks, system or watch.System()).round()


class PlanTest(Base):

    def refused(self, plan):
        with self.assertRaises(InvalidPlan):
            watch.read_plan(self.file(plan))

    def test_a_plan_with_a_key_that_is_not_known_or_is_missing_is_refused(self):
        self.plan()
        self.refused(self.raw(password=SENTINEL))
        self.refused({k: v for k, v in self.raw().items() if k != "disks"})
        self.refused(self.raw(services=[self.core(80, host="10.0.0.1")]))
        self.refused([])

    def test_values_that_are_not_valid_are_refused(self):
        log = {"name": "executor", "log": "/x", "max_age_seconds": 60, "run_seconds": 60}
        self.plan(commands=[log], limits={"disk_percent": 50})
        for changes in ({"interval_seconds": 14}, {"interval_seconds": True}, {"work": "relative"}, {"containers": ["db"]},
                        {"limits": {"disk_percent": 51}}, {"limits": {"cpu": 90}}, {"limits": {"heap_mib": 319}}, {"disks": ["tmp"]},
                        {"services": [self.core(0)]}, {"services": [self.core(80, kind="other")]}, {"services": [self.core(80, pool=5)]},
                        {"services": [self.core(80, kind="keycloak", ca_file="/ca.pem", metrics_port=81)]},
                        {"services": [self.core(80, kind="keycloak")]}, {"services": [self.core(80, kind="keycloak", ca_file="ca.pem")]},
                        {"services": [self.core(80, ca_file="/ca.pem")]}, {"services": [self.core(80, name="a b")]},
                        {"commands": [log | {"name": "discover"}]}, {"commands": [log | {"max_age_seconds": None}]},
                        {"docker": "/docker", "containers": ["--all"]}, {"databases": [{"name": "core", "port": "5432"}]},
                        {"periodic": "/nonexistent"}):
            with self.subTest(changes):
                self.refused(self.raw(**changes))

    def test_two_things_with_one_name_are_refused(self):
        self.refused(self.raw(services=[self.core(80)], databases=[{"name": "core", "port": 81}]))
        self.refused(self.raw(disks=["/tmp", "/tmp"]))

    def test_what_is_not_watched_is_said(self):
        checks, left = watch.expected(self.plan(services=[self.core(80)]))
        self.assertIn(("service-down", "core"), checks)
        said = {(x["code"], x["target"], x["plan"]) for x in left}
        for one in (("heap-limit-low", "core", "jstat"), ("publication-stuck", "core", "metrics_port"), ("connections-high", "core", "database_port"),
                    ("service-down", "authority", "services"), ("command-failing", "verifier", "commands"), ("source-old", "periodic", "periodic"),
                    ("disk-low", "disks", "disks"), ("database-down", "databases", "databases")):
            self.assertIn(one, said)
        self.assertFalse({(x["code"], x["target"]) for x in left} & set(checks))

    def test_every_check_has_a_rule_and_every_rule_a_check(self):
        periodic = self.file({"schema": "idv-periodic/1", "interval_seconds": 60, "settle_seconds": 0, "timeout_seconds": 1, "work": "/w",
                              "sources": [{"name": "hr", "discover": ["x"]}], "evaluate": ["x"]}).rename(self.base / "periodic.json")
        plan = self.plan(services=[self.core(80, metrics_port=81, database_port=82, pool=5), self.core(90, name="a", kind="authority", metrics_port=91),
                                   self.core(99, name="k", kind="keycloak", ca_file="/ca.pem")],
                         databases=[{"name": "db", "port": 82}], periodic=str(periodic), disks=["/"], jstat="/j", docker="/d", containers=["c"],
                         commands=[{"name": "verifier", "log": "/x", "max_age_seconds": 60, "run_seconds": 60}])
        self.assertEqual(set(watch.RULES), {code for code, _ in watch.expected(plan)[0]} | {"not-observed"})
        self.assertEqual(len(watch.expected(plan)[0]), len(set(watch.expected(plan)[0])))


class ServiceTest(Base):

    def seen(self, reply, **changes):
        return self.round(self.plan(services=[self.core(self.serve(reply) if not isinstance(reply, int) else reply, **changes)]))

    def test_a_service_that_answers_is_well(self):
        seen = self.seen(answer())
        for code in ("service-down", "service-not-ready", "service-slow"):
            self.assertEqual(OK, seen[code, "core"].status, code)

    def test_a_service_that_does_not_answer_as_it_should_is_down_and_nothing_else_is_said_of_it(self):
        redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n"
        for reply, reason in ((self.closed(), "refused"), (answer(status="503 X"), "status-503"), (answer(b'{"status":"DOWN"}'), "unexpected-answer"),
                              (answer(SENTINEL.encode()), "unexpected-answer"), (answer(b"[]"), "unexpected-answer"), (redirect, "status-302"),
                              (answer(length=99), "unexpected-answer"), (b"\0\1\2", "unexpected-answer"), (b"", "unexpected-answer"),
                              (answer(b"[" * 100_000), "unexpected-answer"), (answer(b" " * (watch.ANSWER_BYTES + 1)), "answer-too-large")):
            with self.subTest(reason):
                seen = self.seen(reply)
                self.assertEqual(Seen(PROBLEM, reason=reason), seen["service-down", "core"])
                for code in ("service-slow", "service-not-ready", "cpu-high"):
                    self.assertEqual((UNOBSERVED, True), (seen[code, "core"].status, seen[code, "core"].known))

    def test_a_service_that_is_silent_or_answers_a_byte_at_a_time_is_left_at_the_limit(self):
        def drip(_, c):
            while True:
                c.sendall(b"H")
                time.sleep(0.05)

        for reply in (lambda _, c: time.sleep(3), drip):
            with mock.patch.object(watch, "ANSWER_SECONDS", 0.5):
                began = time.monotonic()
                self.assertEqual("timeout", self.seen(reply)["service-down", "core"].reason)
                self.assertLess(time.monotonic() - began, 1.5)

    def test_a_service_that_is_up_and_not_ready(self):
        seen = self.seen(lambda path, _: answer(status="503 X") if path.endswith("readiness") else answer())
        self.assertEqual(OK, seen["service-down", "core"].status)
        self.assertEqual(Seen(PROBLEM, reason="status-503"), seen["service-not-ready", "core"])

    def test_slow_and_back_only_when_well_under_the_limit(self):
        plan = self.plan(services=[self.core(1)], limits={"slow_milliseconds": 1000})
        for seconds, already, expected in ((1.0, False, OK), (1.002, False, PROBLEM), (0.6, True, PROBLEM), (0.6, False, OK), (0.5, True, OK)):
            self.opened = {("service-slow", "core")} if already else set()
            with mock.patch.object(watch, "health", return_value=seconds):
                self.assertEqual(expected, self.round(plan)["service-slow", "core"].status, (seconds, already))

    def identity(self, name="localhost", least=ssl.TLSVersion.TLSv1_3):
        """A certificate for that name that signs itself, and the context of a server that shows it."""
        key, ca = self.base / f"{name}.key", self.base / f"{name}.pem"
        if not ca.exists():
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=ca",
                            "-addext", f"subjectAltName=DNS:{name}", "-keyout", str(key), "-out", str(ca)], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.maximum_version = least
        context.load_cert_chain(ca, key)
        return str(ca), context

    def keycloak(self, port, ca):
        return self.round(self.plan(services=[self.core(port, name="keycloak", kind="keycloak", ca_file=ca)]))

    def test_keycloak_is_asked_for_its_public_page_over_tls(self):
        ca, tls = self.identity()
        good = self.serve(lambda path, _: answer(b'{"realm":"master"}') if path == "/realms/master" else answer(status="404 X"), tls)
        seen = self.keycloak(good, ca)
        self.assertEqual((OK, OK), (seen["service-down", "keycloak"].status, seen["service-slow", "keycloak"].status))
        self.assertNotIn(("service-not-ready", "keycloak"), seen)
        self.assertEqual(Seen(PROBLEM, reason="unexpected-answer"), self.keycloak(self.serve(answer(), tls), ca)["service-down", "keycloak"])
        self.assertEqual(Seen(PROBLEM, reason="refused"), self.keycloak(self.closed(), ca)["service-down", "keycloak"])

    def test_a_keycloak_that_the_core_would_not_accept_is_down(self):
        page = answer(b'{"realm":"master"}')
        ca, tls = self.identity()
        other, _ = self.identity("other")
        _, old = self.identity(least=ssl.TLSVersion.TLSv1_2)
        named, elsewhere = self.identity("elsewhere")
        for what, port, trusted in (("no TLS", self.serve(page), ca), ("another authority", self.serve(page, tls), other),
                                    ("another name", self.serve(page, elsewhere), named), ("TLS 1.2", self.serve(page, old), ca)):
            with self.subTest(what):
                seen = self.keycloak(port, trusted)
                self.assertEqual(Seen(PROBLEM, reason="tls-failed"), seen["service-down", "keycloak"])
                self.assertTrue(seen["service-slow", "keycloak"].known)

    def test_without_its_certificate_authority_nobody_looked_at_keycloak(self):
        (self.base / "text.pem").write_text(SENTINEL)
        for ca in ("/nonexistent/ca.pem", str(self.base / "text.pem")):
            seen = self.keycloak(self.closed(), ca)
            for code in ("service-down", "service-slow"):
                self.assertEqual(Seen(UNOBSERVED, reason="ca-file-not-readable"), seen[code, "keycloak"])

    def test_only_the_address_of_this_machine_is_asked_and_not_a_name(self):
        asked, connect = [], socket.create_connection
        with mock.patch.object(socket, "create_connection", side_effect=lambda to, *a, **k: asked.append(to[0]) or connect(to, *a, **k)):
            self.round(self.plan(services=[self.core(self.serve(lambda path, c: None))], databases=[{"name": "db", "port": self.closed()}]))
        self.assertEqual(["127.0.0.1"] * 2, asked)

    def test_no_proxy_of_the_environment_is_used(self):
        with mock.patch.dict(os.environ, {"http_proxy": f"http://127.0.0.1:{self.closed()}", "HTTP_PROXY": "http://127.0.0.1:1"}):
            self.assertEqual(OK, self.seen(answer())["service-down", "core"].status)


class MetricTest(Base):

    def runs(self, waiting, concluded, kind="core"):
        text = "# HELP x\n" + "".join(f'identivyr_publication_seconds_count{{result="{r}"}} {n}\n' for r, n in concluded.items())
        text += "" if waiting is None else f'identivyr_observation_runs{{status="OPEN"}} 4\nidentivyr_observation_runs{{status="COMPLETING"}} {waiting}\n'
        return self.metrics(text, "core", "publication-stuck")

    def metrics(self, text, kind, code):
        port = self.serve(lambda path, _: answer(text.encode()) if path == "/metrics" else answer(status="404 X"))
        plan = self.plan(services=[self.core(self.serve(answer()), kind=kind, metrics_port=port)])
        return self.round(plan)[code, "core"]

    def test_a_queue_is_a_problem_only_if_nothing_is_concluded(self):
        self.assertEqual("first-measure", self.runs(2, {"published": 5, "rejected": 1}).reason)
        self.assertEqual(PROBLEM, self.runs(2, {"published": 5, "rejected": 1}).status)
        self.assertEqual(OK, self.runs(8, {"published": 6, "rejected": 1}).status)
        self.assertEqual(OK, self.runs(8, {"published": 6, "rejected": 2}).status)
        self.assertEqual(PROBLEM, self.runs(1, {"published": 6, "rejected": 2}).status)
        self.assertEqual(OK, self.runs(0, {"published": 6, "rejected": 2}).status)
        self.assertEqual(OK, self.runs(3, {"published": 0, "rejected": 0}).status, "the core was started again")

    def test_an_attempt_that_failed_concludes_nothing(self):
        self.runs(1, {"published": 5, "failed": 1, "superseded": 0})
        self.assertEqual(PROBLEM, self.runs(1, {"published": 5, "failed": 9, "superseded": 1}).status)

    def test_a_measure_that_the_core_left_out_is_not_zero(self):
        self.assertEqual(Seen(UNOBSERVED, reason="measure-missing"), self.runs(None, {"published": 1}))
        with mock.patch.object(watch.Watch, "ready", return_value=False):
            self.assertEqual(Seen(UNOBSERVED, reason="measure-missing", known=True), self.runs(None, {"published": 1}), "service-not-ready says why")

    def test_corrections_that_are_halted(self):
        for text, expected in (('identivyr_halted{scope="all"} 1\n', PROBLEM), ('identivyr_halted{scope="all"} 0\n', OK), ("", UNOBSERVED),
                               (f'identivyr_halted{{scope="all"}} {SENTINEL}\n', UNOBSERVED), ('identivyr_halted{scope="all"} +-\n', UNOBSERVED)):
            self.assertEqual(expected, self.metrics(text, "authority", "corrections-halted").status, text)

    def test_metrics_that_cannot_be_read(self):
        for port in (self.closed(), self.serve(answer(status="404 X"))):
            plan = self.plan(services=[self.core(self.serve(answer()), metrics_port=port)])
            self.assertEqual(Seen(UNOBSERVED, reason="metrics-not-readable"), self.round(plan)["publication-stuck", "core"])


class ProcessTest(Base):

    def java(self, connections=0, name="java"):
        """A process with that name, the port it answers on, and the port of its database."""
        database = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(database.close)
        (self.base / name).unlink(missing_ok=True)
        (self.base / name).symlink_to(os.path.realpath(sys.executable))
        port = database.getsockname()[1]
        p = subprocess.Popen([str(self.base / name), "-c", JAVA, str(port), str(connections)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p, int(p.stdout.readline()), port

    def watched(self, port, database, **changes):
        return self.plan(services=[self.core(port, database_port=database, pool=2)], **changes)

    def test_connections_over_the_pool_and_none_while_ready(self):
        for held, expected in ((2, Seen(OK, 2, 2)), (3, Seen(PROBLEM, 3, 2)), (0, Seen(PROBLEM, 0, 2, "none-while-ready"))):
            _, port, database = self.java(held)
            self.addCleanup(socket.create_connection(("127.0.0.1", database)).close)  # Of another process: it does not count.
            self.assertEqual(expected, self.round(self.watched(port, database))["connections-high", "core"])

    def test_none_while_not_ready_is_not_said_twice(self):
        _, port, database = self.java(0)
        plan = self.watched(port, database)
        with mock.patch.object(watch.Watch, "ready", return_value=False):
            self.assertEqual(Seen(OK, 0, 2), self.round(plan)["connections-high", "core"])

    def test_memory_is_measured_and_the_processor_from_the_second_round(self):
        _, port, database = self.java(1)
        plan = self.watched(port, database)
        first = self.round(plan, 1000)
        self.assertEqual("first-measure", first["cpu-high", "core"].reason)
        self.assertGreater(first["memory-high", "core"].value, 0)
        self.assertEqual(OK, self.round(plan, 1030)["cpu-high", "core"].status)

    def test_a_service_that_was_started_again_is_measured_from_the_beginning(self):
        _, port, database = self.java(1)
        plan = self.watched(port, database)
        self.round(plan, 1000)
        for change in ({"pid": 1}, {"started": 1}, {"at": 5000}):
            self.memory["process core"].update(change | {"cpu": 1e9})
            self.assertEqual("first-measure", self.round(plan, 1030)["cpu-high", "core"].reason, change)

    def test_the_processor_is_measured_against_what_the_process_may_use(self):
        process = watch.Process(7, 1, 100.0, 1, 2, 10, frozenset())
        plan = self.plan(services=[self.core(self.serve(answer()))])
        for used, already, expected in ((54.0, False, Seen(OK, 90.0, 90)), (54.6, False, Seen(PROBLEM, 91.0, 90)), (51.0, True, Seen(PROBLEM, 85.0, 90)),
                                        (48.0, True, Seen(OK, 80.0, 90))):
            self.memory["process core"] = {"pid": 7, "started": 1, "cpu": 100.0 - used, "at": 970}
            self.opened = {("cpu-high", "core")} if already else set()
            with mock.patch.object(watch.System, "listening", return_value=process):
                self.assertEqual(expected, self.round(plan, 1000)["cpu-high", "core"])

    def test_a_process_that_is_not_the_service_is_not_measured(self):
        _, port, database = self.java(1, "docker-proxy")
        seen = self.round(self.watched(port, database))
        for code in ("memory-high", "cpu-high", "connections-high"):
            self.assertEqual(Seen(UNOBSERVED, reason="not-java"), seen[code, "core"])

    def test_a_process_of_another_user_is_not_a_service_without_connections(self):
        _, port, database = self.java(1)
        with mock.patch.object(watch.System, "sockets", side_effect=PermissionError):
            seen = self.round(self.watched(port, database))
        self.assertEqual(Seen(UNOBSERVED, reason="of-another-user"), seen["connections-high", "core"])

    def test_the_limits_of_the_control_group_count(self):
        group = self.base / "cgroup/a.slice/b.service"
        group.mkdir(parents=True)
        (group / "cpu.max").write_text("max 100000\n")
        (group / "memory.max").write_text("1000\n")
        (group.parent / "cpu.max").write_text("150000 100000\n")
        (group.parent / "memory.max").write_text("max\n")
        (self.base / "p").mkdir()
        (self.base / "p/cgroup").write_text("0::/a.slice/b.service\n")
        self.assertEqual((1.5, 1000), watch.System(cgroup=self.base / "cgroup").bounds(self.base / "p"))
        (self.base / "p/cgroup").write_text("0::/\n")
        self.assertEqual((float("inf"), float("inf")), watch.System(cgroup=self.base / "cgroup").bounds(self.base / "p"))

    def test_the_processors_that_the_process_may_use_count(self):
        base = self.base / "7"
        base.mkdir()
        (self.base / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 90 kB\n")
        for name, text in (("comm", "java\n"), ("stat", "7 (a) b) " + " ".join(map(str, range(3, 53)))), ("cgroup", "0::/\n")):
            (base / name).write_text(text)
        for allowed, expected in (("0-3", 4), ("1", 1), ("0-1,4,6-7", 5)):
            (base / "status").write_text(f"VmRSS:\t   500 kB\nCpus_allowed_list:\t{allowed}\n")
            self.assertEqual(expected, watch.System(self.base, self.base / "none").process("7", frozenset()).processors)

    def test_the_memory_of_the_machine(self):
        (self.base / "meminfo").write_text("MemTotal:       1000 kB\nMemFree: 1 kB\nMemAvailable:    90 kB\n")
        seen = self.round(self.plan(), system=watch.System(self.base))
        self.assertEqual(Seen(PROBLEM, 91.0, 90), seen["memory-high", "machine"])
        self.assertEqual("not-on-this-system", self.round(self.plan(), system=watch.System(self.base / "none"))["memory-high", "machine"].reason)


class HeapTest(Base):
    CAPACITY = "NGCMN NGCMX NGC OGCMN OGCMX\n0.0 {} 1.0 0.0 {}\n"
    TIMES = "YGC YGCT FGC FGCT CGC CGCT GCT\n9 {} 1 {} 4 {} -\n"

    def heap(self, young, old, before, times, ticks=1000.0):
        """A round after one with ``before`` seconds stopped, 30 seconds earlier."""
        process = watch.Process(7, 1, 1.0, 1, 1, 10, frozenset())
        plan = self.plan(services=[self.core(self.serve(answer()))], jstat="/jstat")
        if before is not None:
            self.memory["process core"] = {"pid": 7, "started": 1, "cpu": 0.0, "at": 970, "stopped": before, "stopped_at": 970}
        with mock.patch.object(watch.System, "listening", return_value=process), \
                mock.patch.object(watch, "tool", side_effect=lambda c: self.CAPACITY.format(young, old) if "-gccapacity" in c else self.TIMES.format(*times)):
            seen = self.round(plan, ticks)
        return seen["heap-limit-low", "core"], seen["memory-pressure", "core"]

    def test_the_most_memory_that_java_may_use(self):
        self.assertEqual(Seen(OK, 512, 512), self.heap(524288.0, 524288.0, None, (0, 0, 0))[0])
        self.assertEqual(Seen(PROBLEM, 320, 512), self.heap(327680.0, 327680.0, None, (0, 0, 0))[0])
        self.assertEqual(Seen(OK, 512, 512), self.heap(174080.0, 350208.0, None, (0, 0, 0))[0], "two parts that are not the same add up")

    def test_the_time_spent_stopped(self):
        full = (524288.0, 524288.0)
        self.assertEqual("first-measure", self.heap(*full, None, (5, 5, 0))[1].reason)
        self.assertEqual(Seen(OK, 35.0, 35), self.heap(*full, 10, (15.5, 5.0, 0))[1])
        self.assertEqual(Seen(PROBLEM, 36.7, 35), self.heap(*full, 10, (15.5, 5.5, 0))[1])
        self.assertEqual(Seen(OK, 0.0, 35), self.heap(*full, 10, (5, 5, 900))[1], "what is done beside the service does not stop it")
        clock = iter((1000.0, 1010.0))
        self.assertEqual(Seen(OK, 30.0, 35), self.heap(*full, 10, (17, 5, 0), lambda: next(clock))[1], "against the time when it was read")
        self.opened = {("memory-pressure", "core")}
        self.assertEqual(PROBLEM, self.heap(*full, 10, (14.6, 5, 0))[1].status)
        self.assertEqual(OK, self.heap(*full, 10, (14.0, 5, 0))[1].status)

    def test_jstat_that_does_not_help_leaves_it_unobserved(self):
        process = watch.Process(7, 1, 1.0, 1, 1, 10, frozenset())
        plan = self.plan(services=[self.core(self.serve(answer()))], jstat="/jstat")
        for outcome, reason in ((Unseen("tool-failed"), "tool-failed"), (["A B\n1\n"] * 2, "unexpected-answer"), (["A\n1\n"] * 2, "unexpected-answer"),
                                (["", ""], "unexpected-answer")):
            with mock.patch.object(watch.System, "listening", return_value=process), mock.patch.object(watch, "tool", side_effect=outcome):
                self.assertEqual(Seen(UNOBSERVED, reason=reason), self.round(plan)["memory-pressure", "core"])


class ToolTest(Base):

    def script(self, text):
        path = self.base / "tool"
        path.write_text("#!/bin/sh\n" + text)
        path.chmod(0o700)
        return [str(path)]

    def test_a_tool_gets_nothing_of_our_environment(self):
        with mock.patch.dict(os.environ, {"SECRET": SENTINEL}):
            self.assertNotIn(SENTINEL, watch.tool(self.script("env")))

    def test_a_tool_that_fails_hangs_or_says_too_much(self):
        for text, reason in (("echo x; exit 1", "tool-failed"), ("exec sleep 20", "tool-timeout"), ("exec >&-; exec sleep 20", "tool-timeout"),
                             ("exec yes", "answer-too-large")):
            with mock.patch.object(watch, "ANSWER_SECONDS", 0.5 if "sleep" in text else 10), self.assertRaises(Unseen) as e:
                watch.tool(self.script(text))
            self.assertEqual(reason, str(e.exception))
        with self.assertRaises(Unseen):
            watch.tool(["/nonexistent"])

    def test_containers(self):
        for state, use, expected in (("running healthy 0", "20.0% 50.00%", (OK, OK, OK)), ("running none 0", "20.0% 50.00%", (OK, OK, OK)),
                                     ("running starting 0", "20.0% 50.00%", (OK, OK, OK)),
                                     ("running unhealthy 0", "0.0% 90.10%", (PROBLEM, PROBLEM, OK)),
                                     ("exited none 0", "", (PROBLEM, UNOBSERVED, UNOBSERVED)), (SENTINEL, "", (UNOBSERVED,) * 3),
                                     ("running healthy 500000000", "46.0% 1.0%", (OK, OK, PROBLEM)), ("running healthy 0", "-- --", (OK, UNOBSERVED, UNOBSERVED))):
            if state != SENTINEL:
                now, health, nanos = state.split()
                shown = {"Status": now, "Error": SENTINEL} | ({} if health == "none" else {"Health": {"Status": health, "Log": [{"Output": SENTINEL}]}})
                state = f"[{json.dumps(shown)}, {nanos}]"
            docker = self.script(f"[ $1 = inspect ] && echo '{state}' || echo '{use}'")[0]
            seen = self.round(self.plan(docker=docker, containers=["db"]))
            self.assertEqual(expected, tuple(seen[c, "container db"].status for c in watch.CONTAINER_CHECKS), state)


class DatabaseTest(Base):

    def postgres(self, first):
        """What a PostgreSQL does until TLS: the handshake is real if ``first`` is S."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        self.asked = []
        self.ended = threading.Event()

        def run():
            c = listener.accept()[0]
            self.asked.append(c.recv(8))
            c.sendall(first)
            if first == b"S":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(self.base / "cert.pem", self.base / "key.pem")
                with contextlib.suppress(OSError):
                    with context.wrap_socket(c, server_side=True, suppress_ragged_eofs=True) as t:
                        self.asked.append(t.recv(100))
            c.close()
            self.ended.set()
        threading.Thread(target=run, daemon=True).start()
        return listener.getsockname()[1]

    def seen(self, port):
        return self.round(self.plan(databases=[{"name": "core-db", "port": port}]))["database-down", "core-db"]

    def test_a_database_that_offers_tls_is_up_and_is_told_nothing(self):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=x", "-days", "1",
                        "-keyout", self.base / "key.pem", "-out", self.base / "cert.pem"], check=True, capture_output=True)
        self.assertEqual(OK, self.seen(self.postgres(b"S")).status)
        self.assertTrue(self.ended.wait(5))
        self.assertEqual([b"\0\0\0\x08\x04\xd2\x16\x2f", b""], self.asked)

    def test_a_database_that_is_down_silent_or_without_tls(self):
        self.assertEqual("refused", self.seen(self.closed()).reason)
        self.assertEqual("no-tls", self.seen(self.postgres(b"N")).reason)
        self.assertEqual("unexpected-answer", self.seen(self.postgres(b"")).reason)
        self.assertEqual("unexpected-answer", self.seen(self.postgres(b"H")).reason)
        with mock.patch.object(watch, "ANSWER_SECONDS", 0.3):
            self.assertEqual("timeout", self.seen(self.serve(lambda *_: time.sleep(2))).reason)


class DiskTest(Base):

    def disk(self, free, blocks=1000, files=1000, free_files=500):
        """Blocks of 0.1 GiB."""
        v = mock.Mock(f_blocks=blocks, f_bavail=free, f_frsize=(1 << 30) // 10, f_files=files, f_favail=free_files)
        with mock.patch.object(os, "statvfs", return_value=v):
            return self.round(self.plan(disks=["/data"]))["disk-low", "/data"]

    def test_space(self):
        self.assertEqual(OK, self.disk(100).status)
        self.assertEqual("space", self.disk(99).reason, "under ten percent")
        self.assertEqual(OK, self.disk(51, blocks=200).status)
        self.assertEqual("space", self.disk(49, blocks=200).reason, "under five GiB")
        self.assertEqual(4.9, self.disk(49, blocks=200).value["free_gib"])

    def test_files(self):
        self.assertEqual(OK, self.disk(500, free_files=50).status)
        self.assertEqual("files", self.disk(500, free_files=49).reason)
        self.assertEqual(OK, self.disk(500, files=0, free_files=0).status, "a file system without a fixed number")

    def test_an_alert_closes_only_well_over_the_limit(self):
        self.opened = {("disk-low", "/data")}
        self.assertEqual(PROBLEM, self.disk(119).status)
        self.assertEqual(OK, self.disk(121).status)

    def test_a_directory_that_cannot_be_read(self):
        self.assertEqual("directory-not-readable", self.round(self.plan(disks=["/nonexistent"]))["disk-low", "/nonexistent"].reason)
        self.assertEqual("size-not-known", self.disk(0, blocks=0).reason)


class CommandTest(Base):

    def event(self, status, ago=60, pid=1, service="identivyr-executor"):
        process = {"pid": pid} | ({} if status is None else {"exit_code": status})
        return json.dumps({"log": {"logger": "io.identivyr.command"}, "process": process, "service": {"name": service},
                           "event": {"action": "execute", "end": at(self.now - ago), "reason": SENTINEL}})

    def seen(self, *lines, name="executor", written_ago=0, end="\n"):
        log = self.base / "command.log"
        log.write_text("\n".join(lines) + (end if lines else ""), encoding="utf-8")
        os.utime(log, (self.now - written_ago,) * 2)
        seen = self.round(self.plan(commands=[{"name": name, "log": str(log), "max_age_seconds": 600, "run_seconds": 100}]))
        return seen["command-failing", name], seen["command-old", name]

    def test_the_last_run_counts(self):
        self.assertEqual((Seen(OK, 0), Seen(OK, 60, 600)), self.seen("text", self.event(4), self.event(0)))
        self.assertEqual(Seen(PROBLEM, 4), self.seen(self.event(0), self.event(4))[0])

    def test_a_status_that_may_pass_is_a_problem_only_when_it_lasts(self):
        for status in (3, 5, None):
            self.assertEqual(OK, self.seen(self.event(0), self.event(status))[0].status, status)
            self.assertEqual(PROBLEM, self.seen(self.event(status), self.event(status))[0].status, status)
        one = self.event(1, service="identivyr-access-verifier")
        self.assertEqual(OK, self.seen(one, one, name="verifier")[0].status)
        self.assertEqual(PROBLEM, self.seen(one, one, one, name="verifier")[0].status)
        self.assertEqual(PROBLEM, self.seen(self.event(1))[0].status, "for the executor it is a failure")

    def test_a_run_that_was_killed_does_not_hide_behind_the_one_before(self):
        line = json.dumps({"process": {"pid": 2}, "message": SENTINEL})
        for later in (line, "Killed"):
            self.assertEqual(Seen(PROBLEM, reason="ended-without-a-word"), self.seen(self.event(0), later, written_ago=101)[0])
            self.assertEqual(OK, self.seen(self.event(0), later, written_ago=99)[0].status, "it may still be running")
        same = json.dumps({"process": {"pid": 1}, "message": "bye"})
        self.assertEqual(OK, self.seen(self.event(0), same, written_ago=101)[0].status, "the last words of the same run")
        self.assertEqual(PROBLEM, self.seen(line, written_ago=101)[0].status)

    def test_a_run_that_ended_during_a_long_round_is_not_from_the_future(self):
        clock = iter((0.0,))
        with mock.patch.object(watch.time, "monotonic", side_effect=lambda: next(clock, 400.0)):
            self.assertEqual(Seen(OK, 10, 600), self.seen(self.event(0, ago=-390))[1])
        self.assertEqual("clock", self.seen(self.event(0, ago=-390))[1].reason)

    def test_a_command_that_no_longer_runs(self):
        self.assertEqual(OK, self.seen(self.event(0, ago=600))[1].status)
        self.assertEqual(Seen(PROBLEM, 601, 600), self.seen(self.event(0, ago=601))[1])
        self.assertEqual("clock", self.seen(self.event(0, ago=-1000))[1].reason)

    def test_events_of_others_and_broken_lines_are_not_runs(self):
        for lines in ((), (self.event(0, service="identivyr-core"),), ('{"service": 1}', "[1]", '{"log": null, "service": {"name": "identivyr-executor"}}')):
            self.assertEqual(UNOBSERVED, self.seen(*lines)[0].status)
            self.assertEqual("no-run-recorded", self.seen(*lines)[1].reason)

    def test_a_line_that_is_still_being_written_is_not_read(self):
        self.assertEqual(Seen(OK, 0), self.seen(self.event(0), self.event(4)[:-9], end="")[0])

    def test_a_log_that_is_not_there(self):
        for path, reason in ((self.base / "none", "no-file"), (self.base, "file-not-readable")):
            seen = self.round(self.plan(commands=[{"name": "executor", "log": str(path), "max_age_seconds": 600, "run_seconds": 100}]))
            self.assertEqual(Seen(UNOBSERVED, reason=reason), seen["command-old", "executor"])
        os.mkfifo(self.base / "pipe")
        with self.assertRaises(Unseen) as e:
            watch.tail(self.base / "pipe")
        self.assertEqual("not-a-file", str(e.exception))

    def test_only_the_end_of_a_long_file_is_read(self):
        with mock.patch.object(watch, "TAIL_BYTES", 10):
            (self.base / "long").write_bytes(b"12345678\nabc\ndef\n")
            self.assertEqual([b"abc", b"def"], watch.tail(self.base / "long"))


class CycleTest(Base):
    """interval 100, settle 50, timeout 200: silence is long after 2 x 200 + 50 + 120 = 570 seconds."""

    def seen(self, *steps, target="source hr", fresh=True):
        """Steps as (seconds ago, event, result); an event that is not of the cycle is a source."""
        self.memory = {} if fresh else self.memory
        work = self.base / "periodic"
        work.mkdir(exist_ok=True)
        lines = [s if isinstance(s, str) else json.dumps({"at": at(self.now - s[0])} | (
            {"event": s[1]} if s[1] in ("cycle-started", "stopped", "skipped") else {"event": "evaluation", "result": s[2]} if s[1] == "evaluation"
            else {"event": "discovery", "source": s[1], "result": s[2]})) for s in steps]
        (work / "journal.jsonl").write_text("".join(x + "\n" for x in lines))
        path = self.base / "periodic.json"
        path.write_text(json.dumps({"schema": "idv-periodic/1", "interval_seconds": 100, "settle_seconds": 50, "timeout_seconds": 200, "work": str(work),
                                    "sources": [{"name": n, "discover": ["x", SENTINEL]} for n in ("hr", "ad")], "evaluate": ["x"]}))
        seen = self.round(self.plan(periodic=str(path)))
        return {code: s for (code, t), s in seen.items() if t == target}

    def results(self, *results, code):
        n = len(results)
        return self.seen(*((10 * (n - i), "hr", r) for i, r in enumerate(results)))[code].status

    def test_two_failures_in_a_row(self):
        for results, expected in ((("complete",), OK), (("complete", "failed"), OK), (("failed", "unknown"), PROBLEM), (("failed", "failed", "partial"), OK),
                                  (("failed", "complete", "failed"), OK)):
            self.assertEqual(expected, self.results(*results, code="source-failing"), results)

    def test_a_settled_outcome_is_no_news(self):
        self.assertEqual(PROBLEM, self.results("failed", "failed", "settled", code="source-failing"))
        self.assertEqual(PROBLEM, self.results("failed", "settled", "failed", code="source-failing"))
        self.assertEqual(UNOBSERVED, self.results("settled", "settled", code="source-failing"))
        self.assertEqual(Seen(PROBLEM, 301, 300), self.seen((301, "hr", "complete"), (50, "hr", "settled"))["source-old"])

    def test_two_partial_ones_in_a_row(self):
        for results, expected in ((("partial",), OK), (("partial", "partial"), PROBLEM), (("partial", "partial", "failed"), PROBLEM),
                                  (("partial", "partial", "complete"), OK), (("failed", "failed"), UNOBSERVED)):
            self.assertEqual(expected, self.results(*results, code="source-partial"), results)

    def test_the_age_of_the_last_complete_one(self):
        self.assertEqual(Seen(OK, 300, 300), self.seen((300, "hr", "complete"))["source-old"])
        self.assertEqual(Seen(PROBLEM, 301, 300), self.seen((301, "hr", "complete"), (5, "hr", "partial"))["source-old"])

    def test_a_cycle_longer_than_the_interval_is_not_an_old_source(self):
        long = ((900, "cycle-started"), (700, "hr", "complete"), (500, "evaluation", "recorded"), (490, "cycle-started"))
        self.assertEqual(Seen(OK, 700, 1200), self.seen(*long)["source-old"])
        self.assertEqual(300, self.seen((900, "cycle-started"), (890, "hr", "complete"), (880, "evaluation", "recorded"))["source-old"].limit)

    def test_the_age_is_remembered_when_the_journal_is_cut(self):
        self.seen((200, "hr", "complete"))
        self.now += 50
        self.assertEqual(Seen(OK, 250, 300), self.seen((5, "ad", "complete"), fresh=False)["source-old"])

    def test_a_date_in_the_future_is_not_a_recent_one(self):
        for ahead, expected in ((watch.MARGIN, Seen(OK, 0, 300)), (watch.MARGIN + 1, Seen(UNOBSERVED, reason="clock"))):
            for target, code in (("source hr", "source-old"), ("periodic", "evaluation-old")):
                self.memory = {f"last {target}": self.now + ahead}
                self.assertEqual(expected, self.seen((5, "ad", "complete"), target=target, fresh=False)[code])

    def test_a_source_that_was_never_complete(self):
        seen = self.seen((5, "ad", "complete"))
        self.assertEqual(Seen(UNOBSERVED, reason="none-yet", known=True), seen["source-old"])
        self.assertEqual("no-run-recorded", seen["source-failing"].reason)
        self.now += 301
        self.assertEqual(Seen(PROBLEM, 301, 300, "never"), self.seen((5, "ad", "complete"), fresh=False)["source-old"])

    def test_a_cycle_that_says_nothing(self):
        for steps, expected in ((((570, "cycle-started"),), OK), (((571, "cycle-started"),), PROBLEM), (((900, "cycle-started"), (571, "hr", "complete")), PROBLEM),
                                (((900, "cycle-started"), (570, "hr", "complete")), OK), (((900, "cycle-started"), (571, "hr", "complete"), (3, "skipped")), PROBLEM),
                                (((900, "cycle-started"), (571, "evaluation", "recorded")), OK)):
            seen = self.seen(*steps, target="periodic")
            self.assertEqual(expected, seen["collection-stuck"].status, steps)
            self.assertNotEqual((PROBLEM, PROBLEM), (seen["collection-stuck"].status, seen["collection-stopped"].status))

    def test_a_cycle_that_does_not_begin(self):
        for steps, expected in ((((230, "cycle-started"), (220, "evaluation", "recorded")), OK), (((221, "cycle-started"), (215, "evaluation", "recorded")), PROBLEM),
                                (((400, "cycle-started"), (120, "evaluation", "recorded")), OK), (((400, "cycle-started"), (121, "evaluation", "recorded")), PROBLEM),
                                (((400, "cycle-started"), (300, "stopped")), PROBLEM), (((400, "cycle-started"),), OK)):
            if steps[0][0] == 230:
                steps = ((220, "cycle-started"), (210, "evaluation", "recorded"))
            self.assertEqual(expected, self.seen(*steps, target="periodic")["collection-stopped"].status, steps)

    def test_the_evaluation(self):
        def codes(*steps):
            seen = self.seen(*steps, target="periodic")
            return seen["evaluation-failing"].status, seen["evaluation-old"].status
        self.assertEqual((OK, OK), codes((300, "evaluation", "recorded")))
        self.assertEqual((OK, OK), codes((200, "evaluation", "recorded"), (100, "evaluation", "refused")))
        self.assertEqual((PROBLEM, PROBLEM), codes((301, "evaluation", "recorded"), (200, "evaluation", "refused"), (100, "evaluation", "failed")))

    def test_an_evaluation_that_left_a_source_out(self):
        def codes(*results):
            seen = self.seen(*((300 - 50 * i, "evaluation", r) for i, r in enumerate(results)), target="periodic")
            return [seen["evaluation-" + c].status for c in ("failing", "incomplete", "old")]
        self.assertEqual([OK, OK, OK], codes("recorded", "incomplete"))
        self.assertEqual([OK, PROBLEM, OK], codes("incomplete", "incomplete"))
        self.assertEqual([OK, PROBLEM, OK], codes("incomplete", "incomplete", "failed"))
        self.assertEqual([OK, OK, OK], codes("incomplete", "incomplete", "recorded"))
        self.assertEqual([PROBLEM, UNOBSERVED, UNOBSERVED], codes("refused", "failed"))

    def test_a_journal_that_is_empty_broken_or_from_the_future(self):
        for steps in ((), ("{", "[]", SENTINEL), ((-1000, "hr", "complete"),), ('{"event": "evaluation"}', '{"at": 5, "event": "evaluation"}')):
            self.assertEqual(Seen(UNOBSERVED, reason="journal-empty"), self.seen(*steps)["source-failing"])
        self.assertEqual(OK, self.seen("{", (5, "hr", "complete"), '{"at": "2020-01-01T00:00:00", "event": "discovery"}')["source-failing"].status)


class BookTest(Base):

    def setUp(self):
        super().setUp()
        self.book = watch.Book(self.plan(limits={"publication_seconds": 60}))
        self.book.work.mkdir()

    def step(self, status, code="service-down", target="core", after=30, lasted=0.0, **values):
        self.now += after
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.book.update(self.now, {(code, target): Seen(status, **values)}, lasted)
        return [(x["event"], x["code"]) for x in map(json.loads, out.getvalue().splitlines())]

    def test_one_alert_while_it_lasts_and_one_when_it_ends(self):
        self.assertEqual([[], [], [("opened", "service-down")], [], []], [self.step(PROBLEM) for _ in range(5)])
        self.assertEqual([[], [("closed", "service-down")], []], [self.step(OK) for _ in range(3)])

    def test_a_good_moment_neither_closes_nor_opens(self):
        self.assertEqual([[]] * 5, [self.step(s) for s in (PROBLEM, PROBLEM, OK, PROBLEM, PROBLEM)])
        self.assertEqual([[("opened", "service-down")], [], [], []], [self.step(s) for s in (PROBLEM, OK, PROBLEM, OK)])

    def test_what_is_not_seen_closes_nothing_and_has_an_alert_of_its_own(self):
        for _ in range(3):
            self.step(PROBLEM)
        self.assertEqual([[], [], [("opened", "not-observed")], []], [self.step(UNOBSERVED, reason="timeout") for _ in range(4)])
        self.assertEqual((2, PROBLEM), (len(self.book.opened()), self.book.outcome()))
        self.assertEqual([[], [("closed", "service-down"), ("closed", "not-observed")]], [self.step(OK) for _ in range(2)])

    def test_something_not_observed_is_not_well_and_not_a_problem(self):
        for _ in range(4):
            self.step(UNOBSERVED, reason="timeout")
        self.assertEqual(({("not-observed", "core")}, UNOBSERVED), (self.book.opened(), self.book.outcome()))

    def test_what_another_check_explains_is_no_second_alert(self):
        self.assertEqual([[]] * 4, [self.step(UNOBSERVED, reason="service-down", known=True) for _ in range(4)])
        self.assertEqual(UNOBSERVED, self.book.outcome())

    def test_a_condition_that_must_last(self):
        steps = [self.step(PROBLEM, "publication-stuck") for _ in range(4)]
        self.assertEqual([[], [], [("opened", "publication-stuck")], []], steps)
        self.book = watch.Book(self.plan(limits={"publication_seconds": 61}))
        self.assertEqual([[], [], [], [("opened", "publication-stuck")]], [self.step(PROBLEM, "publication-stuck") for _ in range(4)])

    def test_after_a_pause_or_a_clock_put_back_nothing_is_in_a_row(self):
        for pause in (151, -100, -10):
            self.step(PROBLEM), self.step(PROBLEM)
            self.assertEqual([], self.step(PROBLEM, after=pause))
            self.assertEqual([], self.step(PROBLEM))
            self.step(OK)
        self.step(PROBLEM), self.step(PROBLEM)
        self.assertEqual([("opened", "service-down")], self.step(PROBLEM, after=150))

    def test_a_round_that_takes_long_is_not_a_pause(self):
        """Interval 30: the limit is 150 seconds between the end of a round and the start of the next."""
        self.assertEqual([[], [], [("opened", "service-down")]], [self.step(PROBLEM, after=400, lasted=400.01) for _ in range(3)])
        self.assertEqual([[], [("closed", "service-down")]], [self.step(OK, after=400, lasted=250) for _ in range(2)])
        self.assertEqual([[]] * 4, [self.step(PROBLEM, after=400, lasted=249) for _ in range(4)])

    def test_the_next_outcome_is_awaited_for_as_long_as_the_rounds_take(self):
        for lasted, expected in ((0, 120), (200, 520)):
            self.step(PROBLEM, after=400, lasted=lasted)
            self.assertTrue(self.book.save())
            document = json.loads((self.book.work / "status.json").read_text())
            self.assertEqual(expected, watch.moment(document["next_by"]) - watch.moment(document["at"]))

    def test_a_restart_repeats_nothing(self):
        for _ in range(3):
            self.step(PROBLEM)
        self.assertTrue(self.book.save())
        self.book = watch.Book(self.book.plan)
        self.book.load()
        self.assertEqual([], self.step(PROBLEM))
        self.assertEqual([[], [("closed", "service-down")]], [self.step(OK) for _ in range(2)])

    def alerts(self):
        return [json.loads(x)["event"] for x in (self.book.work / "alerts.jsonl").read_text().splitlines()]

    def test_a_stop_between_the_state_and_the_alert_loses_none_and_repeats_none(self):
        for _ in range(3):
            self.step(PROBLEM)
        with mock.patch.object(self.book, "append", side_effect=OSError(28, "full")), contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(self.book.save())
        for _ in range(2):  # The second time the line is there, and the state still says that it is to write.
            stopped = (self.book.work / "status.json").read_bytes()
            self.book = watch.Book(self.book.plan)
            self.book.load()
            self.book.save()
            self.assertEqual(["opened"], self.alerts())
            (self.book.work / "status.json").write_bytes(stopped)

    def test_a_full_disk_keeps_the_alert_for_later_and_leaves_no_half_line(self):
        for _ in range(3):
            self.step(PROBLEM)
        self.book.save()
        self.step(OK), self.step(OK)

        class Full(io.FileIO):
            def write(self, data):
                return super().write(data[:5])
        with mock.patch("builtins.open", lambda p, m, **k: Full(p, m) if "b" in m else io.open(p, m, **k)), contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(self.book.save())
        self.assertEqual(["opened"], self.alerts())
        self.assertTrue(self.book.save())
        self.assertEqual(["opened", "closed"], self.alerts())

    def test_a_check_that_is_no_longer_in_the_plan_does_not_stay_open(self):
        for _ in range(3):
            self.step(PROBLEM)
        self.assertEqual([("closed", "service-down")], self.step(OK, "database-down", "db"))
        self.assertEqual(set(), self.book.opened())

    def test_a_state_that_cannot_be_read_is_left(self):
        for text in ("{", "{}", '{"schema": "idv-watch-status/1", "state": {"at": 1, "memory": {}, "pending": [], "checks": {"a": {}}}}', "[]"):
            (self.book.work / "status.json").write_text(text)
            with contextlib.redirect_stderr(io.StringIO()):
                self.book.load()
            self.assertEqual({}, self.book.checks)

    def test_every_alert_says_why_and_what_to_do(self):
        for _ in range(3):
            self.step(PROBLEM, value=7, limit=5)
        self.book.save()
        line = json.loads((self.book.work / "alerts.jsonl").read_text())
        self.assertEqual((7, 5, watch.RULES["service-down"].why, watch.RULES["service-down"].do), (line["value"], line["limit"], line["why"], line["do"]))
        self.assertEqual(at(self.now - 60), line["since"])


class ProgramTest(Base):

    def run_it(self, plan, *arguments):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.file(plan)), *arguments], capture_output=True, text=True, timeout=60)

    def easy(self, **changes):
        return self.raw(limits={"disk_percent": 1, "disk_gib": 1, "inode_percent": 1, "memory_percent": 99}, **changes)

    def test_the_exit_status_says_how_it_is(self):
        good, bad = {"name": "db", "log": str(self.base / "none"), "max_age_seconds": 60, "run_seconds": 1}, self.closed()
        self.assertEqual(4, self.run_it(self.easy(), "--status").returncode)
        for plan, expected in ((self.easy(), 0), (self.easy(commands=[good | {"name": "executor"}]), 3),
                               (self.easy(commands=[good | {"name": "executor"}], databases=[{"name": "db", "port": bad}]), 1), ({}, 2)):
            self.assertEqual(expected, self.run_it(plan, "--once").returncode)
            self.assertEqual(expected, self.run_it(plan, "--status").returncode)

    def test_an_old_answer_is_no_answer(self):
        self.run_it(self.easy(), "--once")
        path = self.base / "work/status.json"
        document = json.loads(path.read_text())
        self.assertNotIn("state", json.loads(self.run_it(self.easy(), "--status").stdout))
        now = time.time()
        for changes in ({"next_by": at(now - 1)}, {"at": at(now + 600), "next_by": at(now + 900)}):
            path.write_text(json.dumps(document | changes))
            self.assertEqual(4, self.run_it(self.easy(), "--status").returncode)

    def test_it_repeats_until_it_is_stopped_and_one_copy_at_a_time(self):
        plan = self.easy(interval_seconds=15)
        p = subprocess.Popen([sys.executable, str(SCRIPT), str(self.file(plan))], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(p.kill)
        status = self.base / "work/status.json"
        end = time.monotonic() + 20
        while not status.exists() and time.monotonic() < end:
            time.sleep(0.05)
        self.assertEqual(2, self.run_it(plan, "--once").returncode)
        self.assertEqual(0, self.run_it(plan, "--status").returncode)
        p.terminate()
        p.communicate(timeout=10)
        self.assertEqual(0, p.returncode)
        for name in ("status.json", "lock"):
            self.assertEqual(0o600, (self.base / "work" / name).stat().st_mode & 0o777)

    def test_the_program_says_how_long_a_round_took(self):
        clock = [1000.0]

        def slow(_):
            clock[0] += 400
            return {}
        arguments = ["watch.py", str(self.file(self.easy())), "--once"]
        with mock.patch.object(sys, "argv", arguments), mock.patch.object(watch.Watch, "round", slow), \
                mock.patch.object(watch.time, "monotonic", lambda: clock[0]), mock.patch.object(watch.periodic, "stop_on_signals"), \
                mock.patch.object(watch.Book, "update", autospec=True, side_effect=watch.Book.update) as update:
            watch.main()
        self.assertEqual(400.0, update.call_args.args[3])

    def test_nothing_that_was_read_is_repeated(self):
        port = self.serve(answer(SENTINEL.encode()))
        log = self.base / "log"
        log.write_text(SENTINEL + "\n")
        plan = self.easy(services=[self.core(port)], commands=[{"name": "executor", "log": str(log), "max_age_seconds": 60, "run_seconds": 1}])
        done = self.run_it(plan, "--once")
        self.assertEqual(1, done.returncode)
        for text in (done.stdout, done.stderr, (self.base / "work/status.json").read_text()):
            self.assertNotIn(SENTINEL, text)

    def test_a_check_that_breaks_does_not_blind_the_others(self):
        plan = self.plan(databases=[{"name": "db", "port": self.closed()}], disks=["/"])
        with mock.patch.object(watch.Watch, "disk", side_effect=RuntimeError(SENTINEL)), contextlib.redirect_stderr(io.StringIO()) as err:
            seen = self.round(plan)
        self.assertEqual(Seen(UNOBSERVED, reason="internal-error"), seen["disk-low", "/"])
        self.assertEqual(PROBLEM, seen["database-down", "db"].status)
        self.assertNotIn(SENTINEL, err.getvalue())


if __name__ == "__main__":
    unittest.main()
