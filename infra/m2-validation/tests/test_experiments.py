"""Tests of experiments.py with measurements that are not real: what failed, stopped, changed or is missing never looks complete."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("experiments", HERE / "experiments.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

CODE = {"commit": "a" * 40, "tree": "b" * 40, "modified": False}
GOOD = "import pathlib, sys; pathlib.Path(sys.argv[1], 'x.md').write_text('# X\\n\\n| Size | ms |\\n| --- | --- |\\n| ' + sys.argv[2] + ' | 7 |\\n')"


def fake(name="one", program=GOOD, **options):
    return e.Measure(name, f"Measure {name}", lambda p, raw, work: [sys.executable, "-I", "-c", program, str(raw), p["size"], str(work)], e.read_markdown,
                     {"size": "Medium"}, {"size": "Small"}, **options)


class Experiments(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = pathlib.Path(directory.name) / "out"
        self.source = dict(CODE)
        for name, new in (("code", lambda: dict(self.source)), ("EXCLUDED", (("something", "a reason"),)), ("WORK", pathlib.Path(directory.name) / "work")):
            old = getattr(e, name)
            setattr(e, name, new)
            self.addCleanup(setattr, e, name, old)
        # The lock is one for the machine: a test must not meet a real run, nor another test.
        old = tempfile.tempdir
        tempfile.tempdir = directory.name
        self.addCleanup(setattr, tempfile, "tempdir", old)

    def run_(self, *measures, scale="full", only=()):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            status = e.run(self.out, scale, list(only), list(measures))
        self.said = said.getvalue()
        return status

    def report(self, *measures):
        with contextlib.redirect_stdout(io.StringIO()):
            status = e.report(self.out, list(measures))
        return status, json.loads((self.out / "results.json").read_text()), (self.out / "report.md").read_text()

    def record(self, name="one", number=1):
        return json.loads((self.out / name / str(number) / "run.json").read_text())

    def test_success(self):
        self.assertEqual(0, self.run_(fake(), fake("two")))
        r = self.record()
        self.assertEqual(("succeeded", 0, "full", {"size": "Medium"}, CODE), tuple(r[k] for k in ("status", "exit", "scale", "parameters", "code")))
        self.assertEqual({"log.txt", "raw/x.md"}, set(r["files"]))
        self.assertTrue(all(len(d) == 64 for d in r["files"].values()))
        self.assertTrue(r["started"] <= r["ended"])
        self.assertGreater(r["machine"]["memoryMiB"], 0)
        self.assertNotIn(str(self.out), json.dumps(r["command"]))
        status, results, text = self.report(fake(), fake("two"))
        self.assertEqual((0, True, []), (status, results["complete"], results["problems"]))
        self.assertIn("| Medium | 7 |", text)
        self.assertNotIn("NOT COMPLETE", text)
        self.assertIn("a reason", text)

    def test_the_same_files_give_the_same_report(self):
        self.run_(fake(), fake("two", "raise SystemExit(3)"))
        first = [(self.out / f).read_bytes() for f in ("results.json", "report.md")]
        self.report(fake(), fake("two"))
        self.assertEqual(first, [(self.out / f).read_bytes() for f in ("results.json", "report.md")])

    def test_a_failure_is_visible_and_the_others_are_measured(self):
        broken = fake("broken", GOOD + "; raise SystemExit(3)")  # it left a result, which does not count
        self.assertEqual(1, self.run_(broken, fake()))
        self.assertEqual(("failed", 3, "exit code 3"), tuple(self.record("broken")[k] for k in ("status", "exit", "why")))
        _, results, text = self.report(broken, fake())
        self.assertFalse(results["complete"])
        self.assertEqual([], results["measures"][0]["tables"])
        self.assertIn("NOT COMPLETE: 1 of 2", text)
        self.assertIn("broken: failed: exit code 3", text)

    def test_success_without_a_result_is_a_failure(self):
        for program in ("pass", "import pathlib, sys; pathlib.Path(sys.argv[1], 'x.md').write_text('# X\\n\\n| Size | ms |\\n| --- | --- |\\n')"):
            m = fake("empty", program)
            self.assertEqual(1, self.run_(m))
            self.assertEqual(("failed", "no result"), e.state(self.out, m)[:2])

    def test_a_result_that_cannot_be_read_is_a_failure(self):
        m = fake()
        m.read = e.read_latency
        self.assertEqual(1, self.run_(m))
        self.assertIn("no readable result: FileNotFoundError", self.record()["why"])

    def test_what_is_not_chosen_is_not_run(self):
        self.assertEqual(1, self.run_(fake(), fake("two"), only=["two"]))
        self.assertIn("!!  one: not run", self.said)
        self.assertEqual(["not run", "succeeded"], [m["status"] for m in self.report(fake(), fake("two"))[1]["measures"]])
        with self.assertRaisesRegex(SystemExit, "unknown: thre"):
            self.run_(fake(), only=["thre"])

    def test_resumes_with_what_is_missing(self):
        self.run_(fake(), fake("two", "raise SystemExit(1)"))
        self.assertEqual(0, self.run_(fake(), fake("two")))
        self.assertIn("one: there already", self.said)
        self.assertEqual([1, 2], [len(e.attempts(self.out, n)) for n in ("one", "two")])
        self.assertEqual("failed", self.record("two", 1)["status"])  # it stays
        self.assertIn("| `two` | Measure two | succeeded | 2 |", self.report(fake(), fake("two"))[2])

    def test_an_altered_file_does_not_count_and_is_measured_again(self):
        for change in (lambda raw: (raw / "x.md").write_text((raw / "x.md").read_text().replace("7", "6")), lambda raw: (raw / "x.md").unlink(),
                       lambda raw: (raw / "more.md").write_text("")):
            self.assertEqual(0, self.run_(fake()))
            last = e.attempts(self.out, "one")[-1]
            change(last / "raw")
            status, results, text = self.report(fake())
            self.assertEqual((1, "altered", []), (status, results["measures"][0]["status"], results["measures"][0]["tables"]))
            self.assertNotIn("| Medium | 6 |", text)
        self.assertEqual(0, self.run_(fake()))
        self.assertEqual(4, len(e.attempts(self.out, "one")))

    def test_a_record_that_cannot_be_read(self):
        self.run_(fake())
        for text in ("{", "[]", "{}", json.dumps({**self.record(), "measure": "two"})):
            (self.out / "one/1/run.json").write_text(text)
            self.assertEqual("altered", self.report(fake())[1]["measures"][0]["status"])

    def test_different_commits_are_said(self):
        self.run_(fake(), fake("two"), only=["one"])
        self.source["commit"], self.source["tree"] = "c" * 40, "d" * 40
        self.assertEqual(1, self.run_(fake(), fake("two"), only=["two"]))
        self.assertIn("from different code", self.said)
        self.assertIn("aaaaaaaaaaaa, cccccccccccc", self.report(fake(), fake("two"))[2])
        self.assertEqual(0, self.run_(fake(), fake("two")))  # what is of the other commit is measured again

    def test_a_changed_tree_is_said(self):
        self.source["modified"] = True
        self.assertEqual(1, self.run_(fake()))
        self.assertIn("in no commit", self.said)

    def test_code_that_changes_during_the_measurement(self):
        codes = iter([CODE, {**CODE, "tree": "c" * 40}])
        e.code = lambda: next(codes)
        self.assertEqual(1, self.run_(fake()))
        self.assertEqual("the code changed during the measurement", self.record()["why"])

    def test_scales_are_not_mixed(self):
        self.assertEqual(0, self.run_(fake(), fake("two"), scale="reduced"))
        self.assertIn("not the results of v1.0", self.report(fake(), fake("two"))[2])
        self.assertEqual(1, self.run_(fake(), fake("two"), only=["two"]))
        self.assertIn("different scales", self.said)

    def test_another_machine_is_said(self):
        self.run_(fake(), fake("two"))
        path = self.out / "two/1/run.json"
        r = json.loads(path.read_text())
        r["machine"]["processors"] += 1
        path.write_text(json.dumps(r))
        self.assertIn("different machines", self.report(fake(), fake("two"))[2])
        self.assertEqual(0, self.run_(fake(), fake("two")))  # and measured again, only that one
        self.assertEqual([1, 2], [len(e.attempts(self.out, n)) for n in ("one", "two")])

    def test_other_parameters_are_another_measurement(self):
        self.run_(fake())
        m = fake()
        m.parameters["full"] = {"size": "Large"}
        self.assertEqual(1, self.report(m)[0])
        self.assertEqual(0, self.run_(m))
        self.assertEqual(2, len(e.attempts(self.out, "one")))

    def test_time_limit(self):
        m = fake(program="import time; time.sleep(60)", limit=1)
        self.assertEqual(1, self.run_(m))
        self.assertEqual(("failed", "stopped after 1 s"), tuple(self.record()[k] for k in ("status", "why")))

    def test_an_interruption_stays_visible_and_leaves_no_process(self):
        # The measurement starts another process, as the scripts do, and that one goes on writing for as long as it lives.
        child = "import pathlib,sys,time\nwhile True: pathlib.Path(sys.argv[1], 'alive').write_text(str(time.time())); time.sleep(0.05)"
        program = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-I', '-c', {child!r}, sys.argv[1]]); time.sleep(60)"
        main = (f"import importlib.util, pathlib, signal, sys\nspec = importlib.util.spec_from_file_location('test', {str(pathlib.Path(__file__))!r})\n"
                f"t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)\nt.e.code = lambda: t.CODE\n"
                f"signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))\n"
                f"t.e.run(pathlib.Path({str(self.out)!r}), 'full', [], [t.fake('slow', {program!r}), t.fake()])")
        for sign, expected in ((signal.SIGTERM, "interrupted"), (signal.SIGKILL, "running")):
            p = subprocess.Popen([sys.executable, "-I", "-c", main], env={**os.environ, "TMPDIR": tempfile.tempdir}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            alive = None
            until = time.monotonic() + 30
            while time.monotonic() < until and not (alive and alive.exists()):
                last = e.attempts(self.out, "slow")
                alive = last[-1] / "raw/alive" if last and (expected == "interrupted" or len(last) == 2) else None
                time.sleep(0.05)
            p.send_signal(sign)
            p.wait(30)
            self.assertEqual(expected, json.loads((alive.parents[1] / "run.json").read_text())["status"])
            if sign == signal.SIGTERM:
                written = alive.read_text()
                time.sleep(0.3)
                self.assertEqual(written, alive.read_text(), "a process of the measurement is still there")
            else:
                # Nobody could end it: it goes on, and nothing may be measured beside it.
                with self.assertRaisesRegex(SystemExit, "another run"):
                    self.run_(fake())
                subprocess.run(["pkill", "-f", str(alive.parent)])
                until = time.monotonic() + 10
                while time.monotonic() < until:
                    with contextlib.suppress(SystemExit):
                        self.run_(fake("after"))
                        break
                    time.sleep(0.05)
                self.assertEqual("succeeded", self.record("after")["status"])
            status, why, _, tables = e.state(self.out, fake("slow"))
            self.assertEqual(("interrupted", []), (status, tables))
            self.assertFalse((self.out / "one").exists())
        self.assertEqual(1, self.report(fake("slow"), fake())[0])

    def test_one_run_at_a_time(self):
        held = self.out.parent / "identivyr-experiments.lock"
        with held.open("a") as f:
            e.fcntl.flock(f, e.fcntl.LOCK_EX)
            with self.assertRaisesRegex(SystemExit, "another run"):
                self.run_(fake())

    def test_the_program_starts_as_the_guide_says(self):
        self.assertEqual(0, subprocess.run([str(HERE / "experiments.py"), "list"], stdout=subprocess.DEVNULL).returncode)

    def test_the_environment_cannot_change_a_measurement(self):
        os.environ.update(IDV_M2_K8S_SAMPLES="1", IDV_M2_CLASSES="/elsewhere", IDV_LAB_PROJECT="mine")
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in ("IDV_M2_K8S_SAMPLES", "IDV_M2_CLASSES", "IDV_LAB_PROJECT")])
        m = next(m for m in e.measures() if m.name == "m2-kubernetes-1.37")
        env = e.environment(m, m.parameters["full"])
        self.assertEqual(("1000", str(e.SEED), "mine"), (env["IDV_M2_K8S_SAMPLES"], env["IDV_M2_SEED"], env["IDV_LAB_PROJECT"]))
        self.assertNotIn("IDV_M2_CLASSES", env)
        self.run_(fake())
        self.assertEqual({"IDV_LAB_PROJECT": "mine"}, {k: v for k, v in self.record()["laboratory"].items() if k == "IDV_LAB_PROJECT"})

    def test_java_options(self):
        self.addCleanup(os.environ.update, {k: v for k, v in os.environ.items() if k.endswith("JAVA_OPTIONS")})
        self.addCleanup(os.environ.pop, "_JAVA_OPTIONS", None)
        os.environ["_JAVA_OPTIONS"] = "-Dhttps.proxyPassword=hidden -XX:+UseSerialGC"
        self.assertEqual(0, self.run_(fake()))
        self.assertIn("-XX:+UseSerialGC", self.record()["versions"]["java options of the environment"])
        self.assertNotIn("hidden", (self.out / "one/1/run.json").read_text())
        for option in ("-Xmx1g", "-XX:MaxHeapSize=1g", "-XX:MaxRAMPercentage=80"):
            os.environ["_JAVA_OPTIONS"] = option
            with self.assertRaisesRegex(SystemExit, "sets the heap"):
                self.run_(fake())

    def campaign(self, name, asked=60_000, wrong=0, answers="b"):
        r = {"format": e.m2.FORMAT, "domain": "kubernetes", "target": "k", "commit": "a" * 40, "seed": 1, "asked": asked, "not_requests": 0, "refused": 0,
             "counted_for_the_threshold": asked, "answers": {"CONFIRMED": 0, "DENIED": asked, "POTENTIAL": 0, "UNKNOWN": 0}, "unknown": {},
             "compared": {"agree": asked - wrong, "false_confirmed": 0, "false_denied": wrong, "other": 0}, "digests": {"questions": "a" * 64, "answers": answers * 64},
             "way": {"samples": 1, "questions": 1}, "also": {}}
        m = fake(name, f"import pathlib, sys; pathlib.Path(sys.argv[1], 'kubernetes.json').write_text({json.dumps(r)!r})")
        m.read = e.read_campaign
        return m

    def test_gates(self):
        """What the campaigns left goes to m2_report.py as a person would copy it: results, repetitions and faults."""
        both = self.campaign("m2-kubernetes"), self.campaign("m2-kubernetes-again")
        self.assertEqual(1, self.run_(*both))
        _, results, _ = self.report(*both)
        gates = {g["gate"]: g["met"] for g in results["gates"]}
        self.assertTrue(gates["1. Kubernetes: no wrong answer, 50,000 decided"])
        self.assertTrue(gates["5. Kubernetes: the same seed gives the same questions and answers"])
        self.assertFalse(gates["2. Kubernetes: a fault in the evaluator is noticed"])
        self.assertIn("gate not met: 2. Kubernetes", self.said)
        self.assertFalse(results["complete"])

    def test_gates_at_the_reduced_scale(self):
        """Only the thresholds and what is not tried are no reason there."""
        self.addCleanup(setattr, e.m2, "NAMES", e.m2.NAMES)
        e.m2.NAMES = {"kubernetes": "Kubernetes"}
        good = self.campaign("m2-kubernetes", 100), self.campaign("m2-kubernetes-again", 100)
        self.assertEqual(0, self.run_(*good, scale="reduced"))
        gates = {g["gate"]: g["met"] for g in self.report(*good)[1]["gates"]}
        self.assertFalse(gates["1. Kubernetes: no wrong answer, 50,000 decided"])  # shown as it is
        control = lambda fault, wrong, expected: {"domain": "kubernetes", "part": "evaluator", "fault": fault, "wrong": wrong, "detected": wrong > 0, "expected": expected}
        def faults(*controls):
            m = fake("m2-faults", f"import pathlib, sys; pathlib.Path(sys.argv[1], 'controls-kubernetes.json').write_text({json.dumps(controls)!r})")
            m.read = e.read_faults
            return m
        for case, measures, expected in (
                ("other answers", (good[0], self.campaign("m2-kubernetes-again", 100, answers="c")), "gate not met: 5. Kubernetes"),
                ("a wrong answer", (self.campaign("m2-kubernetes", 100, 1), good[1]), "gate not met: 1. Kubernetes"),
                ("a fault not noticed", (*good, faults(control("nothing", 0, False), control("x", 0, True))), "gate not met: 2. Kubernetes"),
                ("a finding without a fault", (*good, faults(control("nothing", 1, False))), "gate not met: 2. Kubernetes"),
                ("a fault noticed", (*good, faults(control("nothing", 0, False), control("x", 1, True))), None)):
            with self.subTest(case):
                self.out = self.out.parent / case
                self.assertEqual(1 if expected else 0, self.run_(*measures, scale="reduced"))
                self.assertIn(expected or "complete", self.said)

    def test_publications_from_the_log_of_the_core(self):
        """Each belongs to the operation in which it was received, also when it ends during a later one."""
        said = lambda at, ms: json.dumps({"@timestamp": f"2026-12-24T10:{at}.123456789Z", "message": f"Observation run r PUBLISHED by attempt 1 in 1 ms, {ms} ms after its receipt (x)"}, separators=(",", ":"))
        log = self.out.parent / "core.txt"
        log.write_text("\n".join(("SCALE cluster: first collection 2026-12-24T10:00:00.5Z", said("00:05", 2000), "SCALE cluster: later collections 2026-12-24T10:01:00Z", said("01:30", 7000),
                                  "SCALE employees: first collection 2026-12-24T10:12:00.000000001Z", said("12:02", 640000), said("12:20", 3000), "not a line of either")))
        self.assertEqual({"cluster: first collection": [2.0], "cluster: later collections": [7.0, 640.0], "employees: first collection": [3.0]}, e.publications(log))
        self.assertEqual([2, 4, 4], e.nearest([4, 1, 3, 2]))

    def test_the_list(self):
        listed = e.measures()
        self.assertEqual(len(listed), len({m.name for m in listed}))
        for m in listed:
            self.assertRegex(m.name, r"^[a-z0-9.-]+$")
            self.assertEqual(m.parameters["full"].keys(), m.parameters["reduced"].keys())
            command = m.command(m.parameters["full"], pathlib.Path("/raw"), pathlib.Path("/work"))
            script = next(c for c in command if c.startswith(str(HERE)))
            self.assertTrue(pathlib.Path(script).is_file(), script)
        tests = HERE.parents[1] / "backend/apps/core-app/src/test/java/io/identivyr/app/core/projection"
        for m in listed:
            command = m.command(m.parameters["full"], pathlib.Path("/raw"), pathlib.Path("/work"))
            if "java" in command:
                name = command[command.index("java") + 1]
                self.assertTrue(((HERE / "load") if "--own" in command else tests).joinpath(name + ".java").is_file(), name)


class Code(unittest.TestCase):

    def test_a_changed_tree_has_another_identity(self):
        with tempfile.TemporaryDirectory() as d:
            git = lambda *a: subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True, capture_output=True)
            git("init", "-q")
            (pathlib.Path(d) / "f").write_text("1")
            git("add", "f")
            git("commit", "-qm", "x")
            clean = e.code(d)
            self.assertFalse(clean["modified"])
            seen = {clean["tree"]}
            for name, text in (("f", "2"), ("f", "3"), ("new", "4")):
                (pathlib.Path(d) / name).write_text(text)
                changed = e.code(d)
                self.assertTrue(changed["modified"])
                self.assertEqual(clean["commit"], changed["commit"])
                seen.add(changed["tree"])
            self.assertEqual(4, len(seen))
            self.assertEqual(b" M f\n?? new\n", subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True).stdout)  # nothing was added


class Scale(unittest.TestCase):
    """The optional measurements: a threshold that is missed, a refusal and nothing at all are never read as a success."""

    def read(self, *operations, wrong=(), log=""):
        with tempfile.TemporaryDirectory() as d:
            raw = pathlib.Path(d, "raw")
            raw.mkdir()
            pathlib.Path(d, "log.txt").write_text(log)
            left = {"namespaces": 1, "accounts": 2, "employees": 0, "users": 0, "operations": list(operations), "residentMostMiB": 1, "maxHeapMiB": 1, "databaseMiB": 1,
                    "databaseErrors": {}, "wrong": list(wrong)}
            (raw / "scale.json").write_text(json.dumps(left))
            return e.read_scale(raw)

    def operation(self, seconds=1.0, outcomes=None, what="one question"):
        return {"operation": "access: one forward question", "outcomes": outcomes or {"answered": 40}, "times": {what: {"n": 40, "p50": seconds, "p95": seconds, "max": seconds}},
                "heapPeakMiB": 1, "heapMostAfterCollectionMiB": 1, "databaseMemoryMiB": 1}

    def reached(self, *operations):
        return [r[-1] for r in self.read(*operations)[1]["rows"]]

    def test_the_threshold(self):
        self.assertEqual(["yes: 2 s"], self.reached(self.operation(2.0)))
        self.assertEqual(["NO: 2 s"], self.reached(self.operation(2.001)))
        self.assertEqual(["NO: 2 s"], self.reached(self.operation(1.0, {"answered": 39, "refused: 422 x": 1})))
        self.assertEqual(["-", "NO: none finished, 2 s"], self.reached(self.operation(0.1, {"refused: 422 x": 40}, "one question, refused")))

    def test_a_publication_counts_until_its_commit(self):
        """The database's own time ends before the commit: it never decides whether the threshold is reached."""
        one = {**self.operation(400, {"published": 1}, "publication"), "operation": "cluster: first collection"}
        log = 'SCALE cluster: first collection 2026-12-24T10:00:00Z\n{"@timestamp":"2026-12-24T10:20:00Z","message":"PUBLISHED by attempt 1 in 1 ms, %d ms after its receipt"}'
        rows = lambda ms: [(*r[1:3], *r[5:]) for r in self.read(one, log=log % ms)[1]["rows"]]
        self.assertEqual([("publication without its commit", 40, 400, "-"), ("publication", 1, 600.0, "yes: 600 s")], rows(600000))
        self.assertEqual("NO: 600 s", rows(600001)[1][-1])
        self.assertEqual("NO: none finished, 600 s", self.read(one)[1]["rows"][-1][-1])

    def test_nothing_measured_is_no_result(self):
        self.assertEqual([], self.read())
        with self.assertRaisesRegex(ValueError, "without an outcome"):
            self.read({**self.operation(), "outcomes": {}})

    def test_a_wrong_answer_is_no_result(self):
        with self.assertRaisesRegex(ValueError, "a page is missing"):
            self.read(self.operation(), wrong=["a page is missing"])

    def test_the_measurements_of_v1_0_stay_as_they_are(self):
        self.assertEqual(34, len(e.measures()))
        self.assertFalse({m.name for m in e.measures()} & {m.name for m in e.scale()})


if __name__ == "__main__":
    unittest.main()
