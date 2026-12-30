"""The periodic checks of the administration (ADR-062), with commands that answer as the real ones do."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "administration_checks.py"
HASH = "ab" * 32


def shell(text, status=0):
    return ["/bin/sh", "-c", f"{text}; exit {status}"]


COLLECTED = shell("echo 'idp-events-collect: collection 4, 2 new event(s), nothing missing'")
POSITIONS = shell("echo warning >&2; echo list")


def verified(result, status, last=f", last 7 {HASH}"):
    return ["/bin/sh", "-c", f"cat \"$0\"; echo 'verify-ledger: {result}, 3 position(s) kept by the authority{last}'; exit {status}", "{positions}"]


class AdministrationChecksTest(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.work = self.base / "work"

    def run_plan(self, cycles="1", **changes):
        plan = {"schema": "idv-administration/1", "interval_seconds": 60, "timeout_seconds": 20, "work": str(self.work),
                "collect": COLLECTED, "positions": POSITIONS, "verify": verified("EQUAL", 0), **changes}
        path = self.base / "plan.json"
        path.write_text(json.dumps({k: v for k, v in plan.items() if v is not None}), encoding="utf-8")
        return subprocess.run([sys.executable, str(SCRIPT), str(path), "--cycles", cycles], capture_output=True, text=True, timeout=60).returncode

    def report(self):
        return json.loads((self.work / "report.json").read_text(encoding="utf-8"))

    def test_equal_and_complete(self):
        self.assertEqual(0, self.run_plan())
        report = self.report()
        self.assertEqual({"status": 0, "result": "complete"}, report["collection"])
        self.assertEqual({"status": 0, "result": "EQUAL", "positions": 3, "lastPosition": 7, "lastHash": HASH}, report["comparison"])
        self.assertTrue((self.work / "verify.log").read_text().startswith("list\n"), "the list is what the authority wrote, without its warnings")

    def test_nothing_to_compare_yet_is_said_and_is_not_an_alarm(self):
        self.assertEqual(0, self.run_plan(verify=verified("NOTHING_TO_COMPARE", 3, "")))
        self.assertEqual("NOTHING_TO_COMPARE", self.report()["comparison"]["result"])

    def test_a_difference_is_1_also_when_the_collection_failed(self):
        self.assertEqual(1, self.run_plan(verify=verified("DIFFERENT", 1), collect=shell("true", 1)))
        self.assertEqual("DIFFERENT", self.report()["comparison"]["result"])
        self.assertEqual("not-done", self.report()["collection"]["result"])

    def test_what_was_not_done_is_neither_equal_nor_different(self):
        for changes in ({"verify": ["/bin/sh", "-c", "echo 'Error: could not create the Java Virtual Machine'; exit 1", "{positions}"]},
                        {"verify": verified("EQUAL", 1)}, {"verify": verified("EQUAL", 2)}, {"verify": verified("DIFFERENT", 0)},
                        {"verify": ["/none/such", "{positions}"]}, {"positions": shell("echo list", 2)}):
            with self.subTest(changes):
                self.assertEqual(3, self.run_plan(**changes))
                self.assertEqual("not-done", self.report()["comparison"]["result"])

    def test_no_comparison_without_the_positions(self):
        self.assertEqual(3, self.run_plan(positions=shell("true", 1), verify=["/bin/sh", "-c", f"touch '{self.base}/compared'", "{positions}"]))
        self.assertFalse((self.base / "compared").exists())

    def test_a_gap_is_named(self):
        self.assertEqual(3, self.run_plan(collect=shell(
            "echo 'idp-events-collect: collection 5, 0 new event(s), something may be missing: admin-events-missing, user-events-expired'", 3)))
        self.assertEqual({"status": 3, "result": "gap", "gaps": ["admin-events-missing", "user-events-expired"]}, self.report()["collection"])
        self.assertEqual("EQUAL", self.report()["comparison"]["result"])

    def test_the_last_problem_stays_in_the_report(self):
        self.assertEqual(0, self.run_plan())
        self.assertNotIn("lastProblem", self.report())
        self.assertEqual(1, self.run_plan(verify=verified("DIFFERENT", 1)))
        problem = self.report()["lastProblem"]
        self.assertEqual("DIFFERENT", problem["comparison"]["result"])
        self.assertEqual(self.report()["startedAt"], problem["startedAt"])
        for _ in range(2):
            self.assertEqual(0, self.run_plan())
            self.assertEqual("EQUAL", self.report()["comparison"]["result"])
            self.assertEqual(problem, self.report()["lastProblem"])
        (self.work / "report.json").write_text("not json", encoding="utf-8")
        self.assertEqual(0, self.run_plan())
        self.assertNotIn("lastProblem", self.report())

    def test_a_command_that_does_not_end_is_stopped(self):
        self.assertEqual(3, self.run_plan(timeout_seconds=1, collect=["sleep", "30"]))
        self.assertIsNone(self.report()["collection"]["status"])

    def test_plans_that_are_not_valid(self):
        for changes in ({"schema": "idv-periodic/1"}, {"interval_seconds": 59}, {"interval_seconds": True}, {"timeout_seconds": 0}, {"work": ""},
                        {"verify": ["verify"]}, {"collect": []}, {"positions": "x"}, {"more": 1}, {"collect": None}):
            with self.subTest(changes):
                self.assertEqual(2, self.run_plan(**changes))
        self.assertFalse(self.work.exists())
        self.assertEqual(2, self.run_plan(cycles="-1"))


if __name__ == "__main__":
    unittest.main()
