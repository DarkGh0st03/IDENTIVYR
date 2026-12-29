"""The periodic runner (M3-D), with commands that only write down that they ran."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "periodic.py"
sys.path.insert(0, str(SCRIPT.parent))
import periodic  # noqa: E402


class PeriodicTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.base = Path(self.dir.name)
        self.trace = self.base / "trace"

    def command(self, name, status=0, before=""):
        return ["/bin/sh", "-c", f"{before} echo {name} >> '{self.trace}'; exit {status}"]

    def plan(self, **changes):
        plan = {"schema": "idv-periodic/1", "interval_seconds": 60, "settle_seconds": 1, "timeout_seconds": 30,
                "work": str(self.base / "work"),
                "sources": [{"name": n, "discover": self.command(n)} for n in ("hr", "ad", "k8s")], "evaluate": self.command("evaluate")}
        plan.update(changes)
        path = self.base / "plan.json"
        path.write_text(json.dumps(plan), encoding="utf-8")
        return path

    def start(self, path, *arguments):
        return subprocess.Popen([sys.executable, str(SCRIPT), str(path), *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def finish(self, path, *arguments):
        p = self.start(path, *arguments)
        p.communicate(timeout=30)
        return p.returncode

    def ran(self):
        return self.trace.read_text().split() if self.trace.exists() else []

    def journal(self):
        return [json.loads(line) for line in (self.base / "work/journal.jsonl").read_text().splitlines()]

    def until(self, condition):
        end = time.monotonic() + 20
        while not condition():
            self.assertLess(time.monotonic(), end, "it did not happen")
            time.sleep(0.05)

    def test_a_cycle_discovers_every_source_and_then_evaluates(self):
        self.assertEqual(0, self.finish(self.plan(), "--cycles", "1"))
        self.assertEqual(["hr", "ad", "k8s", "evaluate"], self.ran())
        self.assertEqual("recorded", self.journal()[-1]["result"])

    def test_a_failed_discovery_stops_neither_the_others_nor_the_evaluation(self):
        sources = [{"name": "hr", "discover": self.command("hr", 1)}, {"name": "gone", "discover": ["/nonexistent"]},
                   {"name": "part", "discover": self.command("part", 3)}, {"name": "k8s", "discover": self.command("k8s")}]
        self.assertEqual(0, self.finish(self.plan(sources=sources), "--cycles", "1"))
        self.assertEqual(["hr", "part", "k8s", "evaluate"], self.ran())
        self.assertEqual(["failed", "failed", "partial", "complete"], [e["result"] for e in self.journal() if e["event"] == "discovery"])

    def test_an_evaluation_that_was_not_recorded_or_not_whole_is_reported(self):
        for status, result in ((3, "refused"), (4, "incomplete"), (1, "failed")):
            self.assertEqual(1, self.finish(self.plan(evaluate=self.command("evaluate", status)), "--cycles", "1"))
            self.assertEqual(result, self.journal()[-1]["result"])

    def test_an_unknown_outcome_is_waited_for_up_to_the_limit(self):
        for settled, result in ((["/bin/true"], "settled"), (["/bin/false"], "unknown")):
            source = {"name": "k8s", "discover": self.command("k8s", 7), "settled": settled}
            began = time.monotonic()
            self.assertEqual(0, self.finish(self.plan(sources=[source]), "--cycles", "1"))
            self.assertLess(time.monotonic() - began, 15)
            self.assertEqual([result], [e["result"] for e in self.journal() if e["event"] == "discovery"][-1:])
            self.assertEqual("evaluate", self.ran()[-1])

    def test_a_command_that_hangs_is_stopped_with_all_it_started(self):
        source = {"name": "slow", "discover": ["/bin/sh", "-c", f"(sleep 3; echo late >> '{self.trace}') & sleep 60"]}
        self.assertEqual(0, self.finish(self.plan(sources=[source], timeout_seconds=1), "--cycles", "1"))
        time.sleep(3)
        self.assertEqual(["evaluate"], self.ran())
        self.assertEqual("failed", self.journal()[1]["result"])

    def test_two_starts_give_one_cycle_and_a_skip(self):
        go = self.base / "go"
        path = self.plan(sources=[{"name": "hr", "discover": self.command("hr", before=f"while [ ! -e '{go}' ]; do sleep 0.05; done;")}])
        first = self.start(path, "--cycles", "1")
        self.until(lambda: (self.base / "work/hr.log").exists())
        self.assertEqual(1, self.finish(path, "--cycles", "1"))
        self.assertEqual("another-cycle-is-running", self.journal()[-1]["reason"])
        go.touch()
        first.communicate(timeout=30)
        self.assertEqual(0, first.returncode)
        self.assertEqual(["hr", "evaluate"], self.ran())

    def test_killed_during_a_step_the_next_cycle_waits_for_what_it_left_and_then_starts_again(self):
        for step in ("hr", "evaluate"):
            go = self.base / f"go-{step}"
            waiting = self.command(step, before=f"while [ ! -e '{go}' ]; do sleep 0.05; done;")
            path = self.plan(sources=[{"name": "hr", "discover": waiting if step == "hr" else self.command("hr")}],
                             evaluate=waiting if step == "evaluate" else self.command("evaluate"))
            log = self.base / f"work/{step}.log"
            log.unlink(missing_ok=True)
            p = self.start(path)
            self.until(log.exists)
            time.sleep(0.2)
            p.kill()
            p.communicate(timeout=30)
            self.assertEqual(1, self.finish(path, "--cycles", "1"), "its command still runs")
            go.touch()
            self.until(lambda: self.ran()[-1:] == [step])
            time.sleep(0.2)
            self.assertEqual(0, self.finish(path, "--cycles", "1"))

    def test_a_stop_ends_after_the_current_command(self):
        go = self.base / "go"
        path = self.plan(sources=[{"name": "hr", "discover": self.command("hr", before=f"while [ ! -e '{go}' ]; do sleep 0.05; done;")},
                                  {"name": "ad", "discover": self.command("ad")}])
        p = self.start(path)
        self.until(lambda: (self.base / "work/hr.log").exists())
        p.send_signal(signal.SIGTERM)
        time.sleep(0.2)
        go.touch()
        p.communicate(timeout=30)
        self.assertEqual(0, p.returncode)
        self.assertEqual(["hr"], self.ran())
        self.assertEqual("stopped", self.journal()[-1]["event"])

    def test_a_stop_that_arrives_while_the_event_is_locked_does_not_block(self):
        code = ("import signal, threading, periodic\nstopping = threading.Event()\nperiodic.stop_on_signals(stopping)\n"
                "with stopping._cond:\n    signal.raise_signal(signal.SIGTERM)\nraise SystemExit(0 if stopping.wait(5) else 1)")
        self.assertEqual(0, subprocess.run([sys.executable, "-c", code], cwd=SCRIPT.parent, timeout=20).returncode)

    def test_the_interval_counts_from_start_to_start(self):
        runner = periodic.Periodic(periodic.read_plan(self.plan()))
        runner.work.mkdir()
        waits = []
        runner.stopping.wait = waits.append
        self.assertEqual(0, runner.repeat(3))
        self.assertEqual(2, len(waits), "none after the last")
        self.assertTrue(all(50 < w <= 60 for w in waits), waits)

    def test_a_plan_that_is_not_valid_runs_nothing(self):
        for changes in ({"interval_seconds": 59}, {"interval_seconds": True}, {"sources": []}, {"evaluate": "governance-evaluate"},
                        {"timeout_seconds": 0}, {"extra": 1}, {"schema": "other"}, {"sources": [{"name": "../x", "discover": ["/bin/true"]}]},
                        {"sources": [{"name": "a", "discover": ["/bin/true"]}] * 2}, {"sources": [{"name": "a", "discover": []}]}):
            self.assertEqual(2, self.finish(self.plan(**changes), "--cycles", "1"), changes)
        self.assertEqual(2, self.finish(self.base / "missing.json"))
        self.assertEqual([], self.ran())

    def test_only_the_owner_reads_what_it_writes(self):
        self.assertEqual(0, self.finish(self.plan(), "--cycles", "1"))
        self.assertEqual({0o600}, {os.stat(p).st_mode & 0o777 for p in (self.base / "work").iterdir()})


if __name__ == "__main__":
    unittest.main()
