#!/usr/bin/env python3
"""Repeats the two checks of the administration at an interval (ADR-062, SR-006, SR-030). It runs outside the product.

  administration_checks.py PLAN [--cycles N]

A cycle first copies into the core's ledger what was changed in the administrative Keycloak (``idp-events-collect``), then
compares that ledger with the positions that the Approval Authority keeps of it (``core-positions`` and ``verify-ledger``).
In this order what was just collected is compared too, and its position is kept by the authority from then on. PLAN is a
JSON object:

  schema            "idv-administration/1"
  interval_seconds  from the start of a cycle to the start of the next, at least 60. What happens between two comparisons
                    can be deleted from the ledger without a trace here: an hour is a reasonable choice, a day the most
  timeout_seconds   after this long a command is stopped, and counts as not done
  work              a directory of its own: the lock, journal.jsonl, report.json and the last output of each command
  collect           [command...], the core's idp-events-collect
  positions         [command...], the authority's core-positions
  verify            [command...], the core's verify-ledger; "{positions}" in an argument becomes the file with the positions

Every command brings its own configuration and credential, and this program neither reads nor passes on any. The plan must
hold none, because its commands are visible to the other users of the machine.

report.json says how the last cycle ended and, under lastProblem, the last one that did not end well. It is kept outside both databases: whoever can change them cannot change it
from there. Send it, or the exit status, to whoever watches: this program tells nobody by itself.

Exit status, the worst of all cycles: 0 everything done, equal and complete (or there is no position to compare with yet);
1 the ledger and the positions DIFFER; 2 a plan that is not valid; 3 something was not done, or changes in Keycloak may be
missing. "Not done" is never said as "equal" nor as "different".
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import periodic
from periodic import InvalidPlan

KEYS = {"schema", "interval_seconds", "timeout_seconds", "work", "collect", "positions", "verify"}
COLLECTION = {0: "complete", 3: "gap"}
COMPARISON = {0: "EQUAL", 1: "DIFFERENT", 3: "NOTHING_TO_COMPARE"}
RESULT = re.compile(r"^verify-ledger: (EQUAL|DIFFERENT|NOTHING_TO_COMPARE), ([0-9]+) position\(s\) kept by the authority"
                    r"(?:, last ([0-9]+) ([0-9a-f]{64}))?$", re.MULTILINE)
GAPS = re.compile(r"^idp-events-collect: collection [0-9]+, [0-9]+ new event\(s\), something may be missing: ([a-z, -]+)$", re.MULTILINE)


def read_plan(path: Path) -> dict:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise InvalidPlan(f"the plan cannot be read: {type(e).__name__}") from None
    if not isinstance(plan, dict) or set(plan) != KEYS or plan["schema"] != "idv-administration/1":
        raise InvalidPlan("not an idv-administration/1 plan")
    for name, least in (("interval_seconds", periodic.MINIMUM_INTERVAL), ("timeout_seconds", 1)):
        if type(plan[name]) is not int or plan[name] < least:
            raise InvalidPlan(f"{name} must be a whole number, at least {least}")
    if not isinstance(plan["work"], str) or not plan["work"]:
        raise InvalidPlan("work is required")
    for name in ("collect", "positions", "verify"):
        if not isinstance(plan[name], list) or not plan[name] or not all(isinstance(a, str) and a for a in plan[name]):
            raise InvalidPlan(f"{name} must be a command")
    if not any("{positions}" in a for a in plan["verify"]):
        raise InvalidPlan('verify does not use "{positions}": it would compare nothing')
    return plan


class Checks(periodic.Periodic):

    def __init__(self, plan: dict):
        super().__init__(plan)
        self.different = False

    def collection(self, lock: int) -> dict:
        status = self.run("collect", self.plan["collect"], lock)
        result = COLLECTION.get(status, "not-done")
        found = GAPS.search(self.output("collect"))
        return {"status": status, "result": result, **({"gaps": found[1].split(", ")} if result == "gap" and found else {})}

    def comparison(self, lock: int) -> dict:
        status = self.run("positions", self.plan["positions"], lock, errors="positions-errors")
        if status != 0:
            return {"status": status, "result": "not-done", "step": "positions"}
        file = str(self.work / "positions.log")
        status = self.run("verify", [a.replace("{positions}", file) for a in self.plan["verify"]], lock)
        said = RESULT.search(self.output("verify"))
        # 1 is also how a Java that could not start ends: only with the words is it the outcome of a comparison.
        if not said or COMPARISON.get(status) != said[1]:
            return {"status": status, "result": "not-done", "step": "verify"}
        last = {"lastPosition": int(said[3]), "lastHash": said[4]} if said[3] else {}
        return {"status": status, "result": said[1], "positions": int(said[2]), **last}

    def output(self, name: str) -> str:
        return (self.work / f"{name}.log").read_text(encoding="utf-8", errors="replace")

    def checks(self, lock: int) -> bool:
        self.record("cycle-started")
        report = {"schema": "idv-administration-report/1", "startedAt": now(), "collection": self.collection(lock)}
        self.record("collection", **report["collection"])
        if self.stopping.is_set():
            return False
        report |= {"comparison": self.comparison(lock), "endedAt": now()}
        self.record("comparison", **report["comparison"])
        good = report["collection"]["result"] == "complete" and report["comparison"]["result"] in ("EQUAL", "NOTHING_TO_COMPARE")
        problem = self.last_problem() if good else {k: report[k] for k in ("startedAt", "collection", "comparison")}
        if problem:
            report["lastProblem"] = problem
        partial = self.work / "report.json.new"
        partial.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        partial.replace(self.work / "report.json")
        self.different = self.different or report["comparison"]["result"] == "DIFFERENT"
        return good

    def last_problem(self) -> dict | None:
        """Of the report that is there: a gap is said once, and whoever looks later has to find it."""
        try:
            before = json.loads((self.work / "report.json").read_text(encoding="utf-8"))
            return before.get("lastProblem") if isinstance(before, dict) else None
        except (OSError, ValueError):
            return None

    def repeat(self, cycles: int) -> int:
        good = super().repeat(cycles) == 0
        return 1 if self.different else 0 if good else 3


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--cycles", type=int, default=0, help="stop after this many; without it, never")
    args = parser.parse_args()
    try:
        plan = read_plan(args.plan)
        if args.cycles < 0:
            raise InvalidPlan("--cycles must not be negative")
    except InvalidPlan as e:
        print(f"administration-checks: {e}", file=sys.stderr)
        return 2
    os.umask(0o077)
    Path(plan["work"]).mkdir(parents=True, exist_ok=True)
    checks = Checks(plan)
    periodic.stop_on_signals(checks.stopping)
    return checks.repeat(args.cycles)


if __name__ == "__main__":
    sys.exit(main())
