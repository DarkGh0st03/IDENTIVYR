"""Tests of the runner's own promises: a failure is never a pass, and nothing is left out in silence.

Run: python3 -m unittest discover -s tools/validation/tests
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "validate.py"
spec = importlib.util.spec_from_file_location("validate", SOURCE)
validate = importlib.util.module_from_spec(spec)
sys.modules["validate"] = validate
spec.loader.exec_module(validate)

PASS = (".", (sys.executable, "-c", ""))
FAIL = (".", (sys.executable, "-c", "raise SystemExit(3)"))


class RunnerTest(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(directory.cleanup)
        self.repository = Path(directory.name) / "repository"
        self.repository.mkdir()
        for name, value in (("REPOSITORY", self.repository), ("STATE", Path(directory.name) / "state")):
            self.addCleanup(setattr, validate, name, getattr(validate, name))
            setattr(validate, name, value)
        (validate.STATE / "running").mkdir(parents=True)
        self.git("init", "-q")
        self.commit("one")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repository), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
                       check=True, capture_output=True)

    def commit(self, text):
        (self.repository / "file").write_text(text)
        self.git("add", "file")
        self.git("commit", "-q", "-m", text or "empty")

    def new_run(self):
        commit = validate.git("rev-parse", "HEAD")
        return validate.Run(validate.tree_of(commit), commit, SimpleNamespace())

    def schedule(self, run, *stages, parallel=4):
        return validate.schedule(run, [s.name for s in stages], stages, parallel)

    def test_a_failed_stage_fails_the_run_and_is_run_again(self):
        run = self.new_run()
        self.assertFalse(self.schedule(run, validate.Stage("good", (PASS,)), validate.Stage("bad", (FAIL, PASS))))
        self.assertTrue(run.passed("good"))
        self.assertFalse(run.passed("bad"))
        self.assertEqual(3, run.record("bad")["exit"])
        self.assertTrue(self.schedule(run, validate.Stage("bad", (PASS,))))

    def test_commands_that_do_not_depend_on_each_other_are_all_run(self):
        run = self.new_run()
        slow = (".", (sys.executable, "-c", "import time; time.sleep(60)"))
        last = (".", (sys.executable, "-c", "print('the last ' + 'one')"))
        for name, commands, every, expected in (
                ("stops", (FAIL, last), False, 3), ("goes on", (FAIL, last), True, 3), ("time first", (slow, FAIL, last), True, 3),
                ("time last", (FAIL, slow, last), True, 3), ("only time", (slow, last), True, "timed out after 1 s")):
            with self.subTest(name):
                self.assertFalse(self.schedule(run, validate.Stage(name, commands, every=every, timeout=1)))
                self.assertEqual(expected, run.record(name)["exit"])
                self.assertEqual(every, "\nthe last one\n" in (run.results / f"{name}.log").read_text())

    def test_no_command_is_started_after_an_interruption(self):
        run = self.new_run()

        def interrupted(_):
            run.stopping = True
            return PASS
        self.schedule(run, validate.Stage("interrupted", (interrupted, (".", (sys.executable, "-c", "print('the last ' + 'one')"))), every=True))
        self.assertNotIn("\nthe last one\n", (run.results / "interrupted.log").read_text())
        self.assertIsNone(run.record("interrupted"))

    def test_a_stage_that_does_not_write_its_files_fails(self):
        (self.repository / ".gitignore").write_text("sbom\n")
        self.git("add", ".gitignore")
        self.commit("ignored")
        run = self.new_run()
        write = (".", (sys.executable, "-c", "open('sbom', 'w')"))
        self.assertTrue(self.schedule(run, validate.Stage("sbom", (write,), leaves=("sbom",))))
        self.assertFalse(self.schedule(run, validate.Stage("later", (PASS,), leaves=("sbom",))))  # not the file of an earlier run
        self.assertEqual("did not write sbom", run.record("later")["exit"])

    def test_a_stage_whose_need_failed_is_not_run_and_the_run_fails(self):
        run = self.new_run()
        self.assertFalse(self.schedule(run, validate.Stage("jars", (FAIL,)), validate.Stage("lab", (PASS,), needs=("jars",))))
        self.assertIsNone(run.record("lab"))

    def test_an_error_of_the_runner_fails_the_stage(self):
        def broken(_):
            raise RuntimeError("deliberate")
        run = self.new_run()
        self.assertFalse(self.schedule(run, validate.Stage("broken", (broken,))))
        self.assertFalse(run.passed("broken"))

    def test_a_timeout_is_a_failure_and_ends_the_processes(self):
        run = self.new_run()
        started = time.time()
        self.assertFalse(self.schedule(run, validate.Stage("slow", ((".", (sys.executable, "-c", "import time; time.sleep(60)")),), timeout=1)))
        self.assertLess(time.time() - started, 20)

    def test_a_timeout_is_not_shown_as_a_failed_check(self):
        slow = validate.Stage("slow", ((".", (sys.executable, "-c", "import time; time.sleep(60)")),), timeout=1)
        bad = validate.Stage("bad", (FAIL,))
        run = self.new_run()
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertFalse(self.schedule(run, slow, bad))
            validate.summary(run, [slow, bad])
        self.assertFalse(run.passed("slow"))
        self.assertEqual("timed out after 1 s", run.record("slow")["exit"])
        self.assertIn("TIMED OUT slow after 1 s: ", printed.getvalue())
        self.assertIn("| slow | TIMED OUT |", printed.getvalue())
        self.assertRegex(printed.getvalue(), r"FAILED +bad: ")
        self.assertIn("| bad | FAILED |", printed.getvalue())
        self.assertTrue(self.schedule(run, validate.Stage("slow", (PASS,))))

    def test_a_test_that_failed_before_the_limit_is_a_failure(self):
        record = {"passed": False, "exit": "timed out after 1 s"}
        for tests, expected in (({"a": "passed"}, "TIMED OUT"), ({}, "TIMED OUT"), ({"a": "passed", "b": "failed"}, "FAILED")):
            with self.subTest(tests):
                self.assertEqual(expected, validate.outcome({**record, "tests": tests}))

    def test_a_command_ended_by_a_signal_did_not_time_out(self):
        ended = validate.Stage("ended", ((".", (sys.executable, "-c", "import os; os.kill(os.getpid(), 9)")),))
        run = self.new_run()
        self.assertFalse(self.schedule(run, ended))
        self.assertEqual(-9, run.record("ended")["exit"])
        self.assertEqual("FAILED", validate.outcome(run.record("ended")))

    def test_only_the_long_stages_have_an_hour(self):
        self.assertEqual({"backend": 3600, "lab-keycloak": 3600, "lab-midpoint": 3600}, {s.name: s.timeout for s in validate.stages(4) if s.timeout != 1800})

    def test_a_pass_is_reused_only_for_the_same_tree_and_tools(self):
        run = self.new_run()
        self.assertTrue(self.schedule(run, validate.Stage("good", (PASS,))))
        again = self.new_run()
        self.assertTrue(again.passed("good"))
        again.key = "another JDK"
        self.assertFalse(again.passed("good"))
        self.commit("two")
        self.assertFalse(self.new_run().passed("good"))

    def test_an_interrupted_stage_leaves_no_result(self):
        run = self.new_run()
        self.assertTrue(self.schedule(run, validate.Stage("s", (PASS,))))
        stage = validate.Stage("s", ((".", (sys.executable, "-c", "import time; time.sleep(60)")),))
        worker = threading.Thread(target=run.execute, args=(stage,))
        worker.start()
        while not run.processes:
            time.sleep(0.05)
        run.stop()
        worker.join(20)
        self.assertFalse(worker.is_alive())
        self.assertFalse(run.passed("s"))

    def test_a_second_interruption_does_not_block_the_first(self):
        code = """if True:
            import importlib.util, os, signal, sys, threading, types
            spec = importlib.util.spec_from_file_location("validate", sys.argv[1])
            validate = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(validate)
            lock = threading.Lock()
            def stop():
                with lock:
                    os.kill(os.getpid(), signal.SIGTERM)
                    os.kill(os.getpid(), signal.SIGINT)
            validate.stop_when_interrupted(types.SimpleNamespace(stop=stop))
            os.kill(os.getpid(), signal.SIGTERM)
            signal.pause()
            """
        done = subprocess.run([sys.executable, "-c", code, str(SOURCE)], capture_output=True, text=True, timeout=20)
        self.assertEqual(130, done.returncode, done.stderr)

    def test_a_changed_checkout_is_refused(self):
        run = self.new_run()
        (run.checkout("main") / "file").write_text("changed")
        self.assertFalse(self.schedule(run, validate.Stage("good", (PASS,))))

    def test_a_stage_marked_alone_has_nothing_beside_it(self):
        log = self.repository.parent / "order"
        code = "import sys, time; f = open(sys.argv[1], 'a'); f.write('+' + sys.argv[2]); f.flush(); time.sleep(0.4); f.write('-' + sys.argv[2])"
        stages = [validate.Stage(n, ((".", (sys.executable, "-c", code, str(log), n)),), alone=n == "b") for n in "abc"]
        self.assertTrue(self.schedule(self.new_run(), *stages))
        self.assertIn("+b-b", log.read_text())

    def test_python_tests_that_skip_themselves_are_counted(self):
        text = "Ran 5 tests in 0.1s\\n\\nOK (skipped=2)\\n"
        run = self.new_run()
        self.assertTrue(self.schedule(run, validate.Stage("tests", ((".", (sys.executable, "-c", f"print('{text}')")),))))
        self.assertEqual([5, 2], json.loads((run.results / "tests.json").read_text())["python"])

    def rejected_by_a_run_with(self, **environment):
        """Whether a pass recorded now is refused once the environment has changed."""
        self.assertTrue(self.schedule(self.new_run(), validate.Stage("gate", (PASS,))))
        self.assertTrue(self.new_run().passed("gate"))
        with mock.patch.dict(os.environ, environment):
            return not self.new_run().passed("gate")

    def test_a_pass_with_proposed_exceptions_is_not_a_pass_without_them(self):
        with mock.patch.dict(os.environ, IDV_EXCEPTIONS_MODE="review"):
            self.assertTrue(self.rejected_by_a_run_with(IDV_EXCEPTIONS_MODE="accepted-only"))

    def test_options_given_through_the_environment_belong_to_the_result(self):
        for name in ("MAVEN_ARGS", "TRIVY_IGNOREFILE", "JAVA_TOOL_OPTIONS", "GITLEAKS_CONFIG", "IDV_SOMETHING_NEW"):
            with self.subTest(name):
                self.assertTrue(self.rejected_by_a_run_with(**{name: "changed"}))

    def fake_tool(self, name, answer):
        directory = self.repository.parent / f"bin-{name}-{time.time_ns()}"
        directory.mkdir()
        tool = directory / name
        tool.write_text(f"#!/bin/sh\necho '{answer}'\n")
        tool.chmod(0o755)
        return tool

    def test_the_version_of_every_tool_belongs_to_the_result(self):
        for name in ("trivy", "gitleaks", "osv-scanner", "npm", "docker"):
            with self.subTest(name):
                path = os.environ["PATH"]
                self.assertTrue(self.rejected_by_a_run_with(PATH=f"{self.fake_tool(name, 'another version').parent}:{path}"))
        for name, variable in (("kind", "IDV_KIND"), ("kubectl", "IDV_KUBECTL")):
            with self.subTest(name):
                tool = self.fake_tool(name, "version 1")
                with mock.patch.dict(os.environ, {variable: str(tool)}):
                    self.assertTrue(self.schedule(self.new_run(), validate.Stage("gate", (PASS,))))
                    tool.write_text("#!/bin/sh\necho 'version 2'\n")  # same path, another tool
                    self.assertFalse(self.new_run().passed("gate"))

    def test_the_prebuilt_images_belong_to_the_result(self):
        images = self.repository / "infra/admin-plane/built-images.env"
        images.parent.mkdir(parents=True)
        images.write_text("AD_DC_IMAGE=identivyr-x:1\nAD_DC_CONTEXT=x\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "images")
        docker = self.fake_tool("docker", "sha256:one")
        with mock.patch.dict(os.environ, PATH=f"{docker.parent}:{os.environ['PATH']}", IDV_LAB_PREBUILT_IMAGES="1"):
            self.assertTrue(self.schedule(self.new_run(), validate.Stage("gate", (PASS,))))
            self.assertTrue(self.new_run().passed("gate"))
            # Only the image changes: every other question to docker has the same answer.
            docker.write_text("#!/bin/sh\n[ \"$1\" = image ] && echo sha256:two || echo sha256:one\n")
            self.assertFalse(self.new_run().passed("gate"))

    def test_scans_of_published_advisories_count_on_their_day_only(self):
        stages = [validate.Stage(n, (PASS,)) for n in ("images", "dependencies", "frontend")]
        self.assertTrue(self.schedule(self.new_run(), *stages))
        self.assertTrue(all(self.new_run().passed(s.name) for s in stages))
        with mock.patch.object(validate, "today", return_value="2099-01-01"):
            self.assertEqual([False, False, True], [self.new_run().passed(s.name) for s in stages])

    def test_the_report_gives_the_date_of_the_vulnerability_database(self):
        for line, expected in (("Vulnerability database: 2026-12-23 19:14 UTC", "vulnerability database 2026-12-23 19:14 UTC"),
                               ("an older scan", "vulnerability database of unknown date")):
            with self.subTest(line):
                self.commit(line)
                images = validate.Stage("images", ((".", (sys.executable, "-c", f"print({line!r})")),))
                run = self.new_run()
                self.assertTrue(self.schedule(run, images))
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    validate.summary(run, [images])
                self.assertRegex(printed.getvalue(), rf"\| images \| passed \| \d+ s \| {expected} \|")

    def test_a_secret_added_and_removed_is_found_though_the_tree_is_the_same(self):
        code = ("import subprocess, sys; "
                "sys.exit('deliberate' in subprocess.run(['git', 'log', '-p', 'HEAD'], capture_output=True, text=True).stdout)")
        stage = validate.Stage("secrets", ((".", (sys.executable, "-c", code)),))
        run = self.new_run()
        self.assertTrue(self.schedule(run, stage))
        self.assertTrue(run.passed("secrets"))
        self.commit("deliberate")
        self.commit("one")
        after = self.new_run()
        self.assertEqual(run.tree, after.tree)
        self.assertFalse(after.passed("secrets"))
        self.assertFalse(self.schedule(after, stage))

    def test_a_python_suite_without_a_test_that_ran_fails(self):
        for text in ("Ran 0 tests in 0.0s\\n\\nOK", "Ran 0 tests in 0.0s\\n\\nNO TESTS RAN", "Ran 3 tests in 0.0s\\n\\nOK (skipped=3)"):
            with self.subTest(text):
                run = self.new_run()
                self.assertFalse(self.schedule(run, validate.Stage("empty", ((".", (sys.executable, "-c", f"print('{text}')")),))))
                self.assertFalse(run.passed("empty"))

    def test_a_python_suite_that_reports_nothing_fails(self):
        self.assertFalse(self.schedule(self.new_run(), validate.Stage("silent", ((".", (sys.executable, "-c", "", "unittest")),))))

    def backend_with(self, cases):
        code = ("import pathlib; d = pathlib.Path('backend/m/target/surefire-reports'); d.mkdir(parents=True); "
                f"(d / 'TEST-a.xml').write_text('<testsuite>{cases}</testsuite>')")
        (self.repository / ".gitignore").write_text("target/\n")
        self.git("add", ".")
        self.commit(cases)
        commit = validate.git("rev-parse", "HEAD")
        run = validate.Run(validate.tree_of(commit), commit, SimpleNamespace(forks=1))
        return self.schedule(run, validate.Stage("backend", ((".", (sys.executable, "-c", code)),)))

    def test_a_backend_suite_without_a_test_that_ran_fails(self):
        self.assertTrue(self.backend_with('<testcase classname="A" name="a"/><testcase classname="A" name="b"><skipped/></testcase>'))
        self.assertFalse(self.backend_with('<testcase classname="A" name="b"><skipped/></testcase>'))
        self.assertFalse(self.backend_with(""))

    def killed_run(self):
        """A run ended with SIGKILL while its stage, in a grandchild too, was working. Returns the stage's processes."""
        work = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); time.sleep(120)"
        code = f"""
import importlib.util, pathlib, sys, types
spec = importlib.util.spec_from_file_location("validate", {str(SOURCE)!r})
v = importlib.util.module_from_spec(spec); sys.modules["validate"] = v; spec.loader.exec_module(v)
v.REPOSITORY, v.STATE = pathlib.Path({str(self.repository)!r}), pathlib.Path({str(validate.STATE)!r})
commit = v.git("rev-parse", "HEAD")
run = v.Run(v.tree_of(commit), commit, types.SimpleNamespace())
run.execute(v.Stage("work", ((".", (sys.executable, "-c", {work!r})),)))
"""
        runner = subprocess.Popen([sys.executable, "-c", code])
        marker = validate.STATE / "running" / "work.json"
        deadline = time.time() + 30
        members = []
        while len(members) < 2 and time.time() < deadline:
            time.sleep(0.1)
            left = json.loads(marker.read_text()) if marker.exists() else {}
            members = validate.session_members(left["process"], left["started"]) if left.get("process") else []
        runner.send_signal(signal.SIGKILL)
        runner.wait()
        self.assertEqual(2, len(members))
        return members

    def test_what_a_killed_run_left_is_ended_before_the_next(self):
        members = self.killed_run()
        self.addCleanup(lambda: [os.kill(p, signal.SIGKILL) for p in members if validate.process_status(p)])
        self.assertTrue(all(validate.process_status(p) for p in members), "the kill must leave them running for this test")
        validate.recover(self.new_run(), ())
        self.assertEqual([], [p for p in members if validate.process_status(p)])
        self.assertEqual([], list((validate.STATE / "running").glob("*.json")))

    def test_an_interrupted_stage_starts_again_without_its_ignored_files(self):
        (self.repository / ".gitignore").write_text("half-made\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "ignore")
        run = self.new_run()
        checkout = run.checkout("main")
        (checkout / "half-made").write_text("")
        validate.note(validate.STATE / "running" / "x.json", stage="x", checkout=str(checkout), process=None)
        self.assertEqual("", validate.git("status", "--porcelain", cwd=checkout), "git must not see the file")
        validate.recover(run, ())
        self.assertFalse(checkout.exists())
        check = "import pathlib, sys; sys.exit(pathlib.Path('half-made').exists())"
        self.assertTrue(self.schedule(run, validate.Stage("x", ((".", (sys.executable, "-c", check)),))))

    def test_a_lab_that_failed_starts_again_without_its_ignored_files(self):
        (self.repository / ".gitignore").write_text("half-made\n**/target/\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "ignore")
        run = self.new_run()
        for target in validate.JARS:
            (run.checkout("main") / target).mkdir(parents=True)
        code = "import pathlib, sys; p = pathlib.Path('half-made'); old = p.exists(); p.touch(); sys.exit(4 if old else 3)"
        stage = validate.Stage("lab-x", ((".", (sys.executable, "-c", code)),), lab=9)
        for _ in range(2):
            self.assertFalse(self.schedule(run, stage))
            self.assertEqual(3, run.record("lab-x")["exit"])

    def test_a_process_that_took_over_an_old_id_is_not_touched(self):
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.assertEqual([], validate.session_members(other.pid, validate.start_time(other.pid) - 1))

    def test_a_lab_that_cannot_be_removed_stops_the_next_run(self):
        run = self.new_run()
        running = validate.STATE / "running"
        (running / "lab-x.json").write_text(json.dumps({"stage": "lab-x", "checkout": str(run.checkout("lab-x")), "process": None}))
        stage = validate.Stage("lab-x", (PASS,), lab=9, teardown=((sys.executable, "-c", ""),))
        with mock.patch.object(validate, "lab_containers", return_value=["identivyr-v9-postgres-1"]), self.assertRaises(SystemExit):
            validate.recover(run, (stage,))
        self.assertTrue((running / "lab-x.json").exists())
        with mock.patch.object(validate, "lab_containers", return_value=[]):
            validate.recover(run, (stage,))
        self.assertFalse((running / "lab-x.json").exists())

    def test_only_accepted_exceptions_apply_unless_asked(self):
        environment = {k: v for k, v in os.environ.items() if k != "IDV_EXCEPTIONS_MODE"}
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(sys, "argv", ["validate.py", "status"]), \
                self.assertRaises(SystemExit):
            seen = []
            with mock.patch.object(validate, "command_status", side_effect=lambda _: seen.append(os.environ["IDV_EXCEPTIONS_MODE"])):
                try:
                    validate.main()
                finally:
                    self.assertEqual(["accepted-only"], seen)
        self.assertIn("${IDV_EXCEPTIONS_MODE:-accepted-only}", SOURCE.with_name("cloud.sh").read_text())


@unittest.skipUnless(shutil.which("gitleaks"), "needs gitleaks")
class SecretScanTest(unittest.TestCase):
    """The stage `secrets` with the real Gitleaks, on a repository made here. The keys are random, and open nothing."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repository = Path(directory.name) / "repository"
        self.repository.mkdir()
        self.bin = Path(directory.name) / "bin"
        self.bin.mkdir()
        self.git("init", "-q", "-b", "main")
        self.write("base", **{".gitleaks.toml": "[extend]\nuseDefault = true\n", "file": "base\n"})

    def git(self, *args, check=True):
        return subprocess.run(["git", "-C", str(self.repository), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
                              check=check, capture_output=True, text=True)

    def write(self, message, **files):
        for name, text in files.items():
            (self.repository / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def conflict(self):
        """Leaves `file` in conflict between two branches."""
        self.git("checkout", "-q", "-b", "other")
        self.write("other", file="other\n")
        self.git("checkout", "-q", "main")
        self.write("ours", file="ours\n")
        self.assertNotEqual(0, self.git("merge", "other", check=False).returncode)

    def scan(self):
        environment = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}
        done = subprocess.run([sys.executable, str(SOURCE), "scan-secrets"], cwd=self.repository, env=environment, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    @staticmethod
    def key():
        return "aws = \"AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)) + "\"\n"

    def test_a_history_without_secrets_passes(self):
        self.assertEqual(0, self.scan()[0])  # without a merge
        self.conflict()
        self.write("merge", file="ours and other\n")
        self.assertEqual(0, self.scan()[0])

    def test_a_key_in_an_ordinary_commit_is_found(self):
        self.write("key", file=self.key())
        self.write("removed", file="base\n")
        self.assertNotEqual(0, self.scan()[0])

    def test_a_key_only_in_the_resolution_of_a_conflict_is_found(self):
        self.conflict()
        key = self.key()
        self.write("merge", file=key)
        self.write("removed", file="ours\n")
        self.assertNotIn("+aws", self.git("log", "-p", "--all").stdout)  # no commit adds it for the first scan
        code, output = self.scan()
        self.assertNotEqual(0, code)
        self.assertRegex(output, r"(?s)every commit:.*no leaks found.*only a merge commit adds:.*leaks found: 1")
        self.assertNotIn(key[7:-2], output)

    def test_a_key_added_to_a_merge_without_a_conflict_is_found(self):
        self.git("checkout", "-q", "-b", "other")
        self.write("other", another="other\n")
        self.git("checkout", "-q", "main")
        self.write("ours", file="ours\n")
        self.git("merge", "-q", "--no-commit", "other")
        self.write("merge", added=self.key())
        self.assertNotEqual(0, self.scan()[0])

    def test_a_merge_of_three_branches_is_refused(self):
        for name in ("a", "b"):
            self.git("checkout", "-q", "-b", name, "main")
            self.write(name, **{name: name})
        self.git("checkout", "-q", "main")
        self.write("ours", file="ours\n")
        self.git("merge", "-q", "a", "b")
        code, output = self.scan()
        self.assertNotEqual(0, code)
        self.assertIn("more than two branches", output)

    def test_an_error_of_git_or_gitleaks_is_not_a_clean_scan(self):
        real = shutil.which("git")
        for option in ("--full-history", "--remerge-diff"):  # each scan in turn; an older git does not know the second
            with self.subTest(option):
                (self.bin / "git").write_text(f'#!/bin/sh\ncase "$*" in *{option}*) echo "fatal: deliberate" >&2; exit 128;; esac\nexec {real} "$@"\n')
                (self.bin / "git").chmod(0o755)
                code, output = self.scan()
                self.assertNotEqual(0, code)
                self.assertIn("Gitleaks reports an error", output)
        (self.bin / "git").unlink()
        for program, expected in (("exit 2", "ended with 2"), ("exit 0", "how many commits"), ("echo '1:00AM INF 0 commits scanned.'", "no commit was read")):
            with self.subTest(program):
                (self.bin / "gitleaks").write_text(f"#!/bin/sh\n{program}\n")
                (self.bin / "gitleaks").chmod(0o755)
                code, output = self.scan()
                self.assertNotEqual(0, code)
                self.assertIn(expected, output)

    def test_the_stage_runs_this_scan(self):
        stage = next(s for s in validate.stages(4) if s.name == "secrets")
        self.assertEqual(((".", (sys.executable, str(SOURCE), "scan-secrets")),), stage.commands)

    def test_ci_runs_this_scan_and_no_other(self):
        ci = (SOURCE.parents[2] / ".github/workflows/ci.yml").read_text()
        self.assertEqual(1, ci.count("python3 -I tools/validation/validate.py scan-secrets\n"))
        self.assertNotRegex(ci, r"gitleaks\S* (git|dir|detect|protect)\b")


class ContinuousIntegrationTest(unittest.TestCase):
    """What ci.yml checks and the stages do not is found only after the export, in public."""

    # What ci.yml runs to install a tool, show a version, or clean up after a job. Anything else is a check.
    NOT_CHECKS = re.compile(r"""curl\ |echo\ |sha256sum\ |chmod\ |tar\ |source\ |archive=|"?https://|java\ -version$|python3\ --version$|\./trivy\ --version$
        |docker\ (version|compose\ version|logs|ps)\b|docker\ compose\ --project-name\ \S+\ -f\ \S+\ (ps|logs|down)\b
        |"\$\{RUNNER_TEMP\}/(kind|kubectl)"\ version\b|infra/\S+[-_]lab\.(sh|py)\ (status|teardown)\b
        |true$|grep\ -(iv\ password|v\ idv-access)$""", re.X)
    ACTIONS = {"actions/checkout", "actions/setup-java", "actions/setup-node", "actions/upload-artifact", "actions/download-artifact"}

    def setUp(self):
        clean = mock.patch.dict(os.environ)  # cloud.sh adds options for OSV-Scanner where its service is blocked
        clean.start()
        self.addCleanup(clean.stop)
        os.environ.pop("IDV_OSV_FLAGS", None)
        self.ci = (SOURCE.parents[2] / ".github/workflows/ci.yml").read_text()

    def commands(self):
        """The commands of every `run:` of ci.yml: continued lines joined, and each part of a pipe or a list by itself."""
        found = []
        for step in re.finditer(r"(?m)^( +)(?:- )?run: (.*)\n((?:\1 +\S.*\n|\s*\n)*)", self.ci):
            text = step[3] if step[2] == "|" else step[2]
            found += [part.strip() for part in re.split(r"\n|&&|\|\|?|;", re.sub(r"\\\n\s*", " ", text)) if part.strip()]
        return found

    @staticmethod
    def plain(command):
        """Without what differs on purpose: where a tool is, where results go, and -v."""
        command = re.sub(r"""^PATH=\S+ |"\$\{RUNNER_TEMP\}/(?:sbom/|image-scan)?|"|(?<=\S) -[vI]\b""", "", command)
        return " ".join(re.sub(r"\S*/(?=validate\.py|identivyr-backend-build)|^\./", "", command).split())

    def stage_commands(self):
        checkout = Path("/checkout/main")
        found = set()
        for stage in validate.stages(0):
            for command in stage.commands:
                arguments = (command(checkout) if callable(command) else command)[1]
                arguments = ["python3" if a == sys.executable else a for a in map(str, arguments)]
                if arguments[0].endswith("scan-images.sh"):
                    arguments[1:] = ["trivy"]
                found.add(self.plain(" ".join(arguments).replace("backend/scripts/", "scripts/")))
        return found

    def test_every_check_of_ci_is_in_a_stage(self):
        checks = {self.plain(c) for c in self.commands() if not self.NOT_CHECKS.match(c)}
        self.assertGreaterEqual(len(checks), 16)
        self.assertEqual(set(), checks - self.stage_commands())

    def test_every_action_of_ci_is_known_not_to_be_a_check(self):
        self.assertEqual(self.ACTIONS, set(re.findall(r"(?m)^ +(?:- )?uses: ([^@\s]+)", self.ci)))

    def test_every_file_that_ci_requires_is_required_here(self):
        required = set()
        for step in self.ci.split("\n      - ")[1:]:
            if "if-no-files-found: error" in step:
                required |= set(re.findall(r"\S+\.cdx\.json", step))
        self.assertEqual({name for s in validate.stages(4) for name in s.leaves}, required)
        self.assertEqual(3, len(required))

    def test_only_these_stages_go_on_after_a_failure(self):
        self.assertEqual({"images", "runner"}, {s.name for s in validate.stages(4) if s.every})


class SelectionTest(unittest.TestCase):

    def test_an_unknown_path_selects_everything(self):
        self.assertEqual(({"*"}, {"frontend", "generator"}), validate.affected(["something-new.toml"]))

    def test_shared_backend_and_lab_files_select_every_module(self):
        for path in ("backend/pom.xml", "backend/.mvn/jvm.config", "infra/admin-plane/keycloak/import/realm.json"):
            self.assertEqual({"*"}, validate.affected([path])[0], path)

    def test_a_lab_file_selects_the_tests_of_the_labs(self):
        for path in ("infra/admin-plane/admin-plane.sh", "infra/kubernetes-lab/kubernetes-lab.sh"):
            self.assertIn("infra", validate.affected([path])[1], path)

    def test_a_module_selects_itself(self):
        self.assertEqual(({"apps/core-app"}, set()), validate.affected(["backend/apps/core-app/src/main/java/A.java"]))

    def test_every_lab_has_ports_and_a_project_of_its_own(self):
        run = object.__new__(validate.Run)
        values = [v for s in validate.stages(1) if s.lab for k, v in run.environment(s).items() if k in (
            "IDV_LAB_PROJECT", "IDV_LAB_KEYCLOAK_PORT", "IDV_LAB_PLATFORM_DB_PORT", "IDV_LAB_APPROVAL_DB_PORT",
            "IDV_LAB_EXECUTOR_DB_PORT",
            "IDV_LAB_CORE_PORT", "IDV_LAB_INGEST_PORT", "IDV_LAB_MIDPOINT_PORT")]
        self.assertEqual(56, len(values))
        self.assertEqual(len(values), len(set(values)))


if __name__ == "__main__":
    unittest.main()
