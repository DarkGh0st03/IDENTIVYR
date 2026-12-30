#!/usr/bin/env python3
"""Repeats discovery and governance evaluation at an interval (M3-D, FR-095). It runs outside the product.

  periodic.py PLAN [--cycles N]

A cycle runs the discovery of every source, one after the other, and then ``governance-evaluate``. PLAN is a JSON object:

  schema            "idv-periodic/1"
  interval_seconds  from the start of a cycle to the start of the next, at least 60. A longer cycle delays the next one
  settle_seconds    how long to wait for a discovery whose outcome is not known (exit status 7)
  timeout_seconds   after this long a command is stopped, and counts as failed. The read plane may wait 10 minutes for the
                    receipt and 10 for the publication before it exits with 7: with less than about 1500 that status may
                    never come, and the core can refuse the next runs of that source for up to 15 minutes
  work              a directory of its own: the lock, journal.jsonl and the last output of each command
  sources           [{"name": ..., "discover": [command...], "settled": [command...]}]; "settled" is optional and exits 0
                    once the outcome is known
  evaluate          [command...]

Every command brings its own configuration and credentials, and this program neither reads nor passes on any: the core
gets no credential of a source, a read plane none of the database. The plan must hold none, because its commands are
visible to the other users of the machine.

One cycle at a time for each ``work``. The lock is shared with the running command, so it also outlives this program if
that is killed: a cycle that finds it taken is skipped and recorded. A discovery that fails stops neither the others nor
the evaluation, which finds the older evidence and says so. SIGTERM and SIGINT end the program after the current
command. The journal has names, exit statuses and times only.
An evaluation that is "incomplete" was recorded, but a source exceeded a limit and what depends on it was not judged.
Exit status: 0 if every cycle was evaluated whole and recorded, or stopped on request; 1 if one was not, or was skipped;
2 for a plan that is not valid.
"""

import argparse
import fcntl
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

MINIMUM_INTERVAL = 60
SETTLE_PAUSE = 2
KEYS = {"schema", "interval_seconds", "settle_seconds", "timeout_seconds", "work", "sources", "evaluate"}
# The statuses of the read plane's discover command and of governance-evaluate; any other one is a failure.
DISCOVERY = {0: "complete", 3: "partial", 7: "unknown"}
EVALUATION = {0: "recorded", 3: "refused", 4: "incomplete"}


class InvalidPlan(ValueError):
    pass


def read_plan(path: Path) -> dict:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise InvalidPlan(f"the plan cannot be read: {type(e).__name__}") from None
    if not isinstance(plan, dict) or set(plan) != KEYS or plan["schema"] != "idv-periodic/1":
        raise InvalidPlan("not an idv-periodic/1 plan")
    for name, least in (("interval_seconds", MINIMUM_INTERVAL), ("settle_seconds", 0), ("timeout_seconds", 1)):
        if type(plan[name]) is not int or plan[name] < least:
            raise InvalidPlan(f"{name} must be a whole number, at least {least}")

    def command(value) -> bool:
        return isinstance(value, list) and bool(value) and all(isinstance(a, str) and a for a in value)

    sources = plan["sources"]
    if not isinstance(plan["work"], str) or not isinstance(sources, list) or not sources or not command(plan["evaluate"]):
        raise InvalidPlan("work, sources and evaluate are required")
    for s in sources:
        if not isinstance(s, dict) or not {"name", "discover"} <= set(s) <= {"name", "discover", "settled"} \
                or not isinstance(s["name"], str) or not s["name"].replace("-", "").isalnum() \
                or not command(s["discover"]) or not command(s.get("settled", ["-"])):
            raise InvalidPlan("a source needs a name and a discover command")
    names = [s["name"] for s in sources]
    if len(set(names)) != len(names) or "evaluate" in names:
        raise InvalidPlan("every source needs a name of its own")
    return plan


class Periodic:

    def __init__(self, plan: dict):
        self.plan = plan
        self.work = Path(plan["work"])
        self.stopping = threading.Event()

    def record(self, event: str, **values) -> None:
        line = json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, **values})
        with open(self.work / "journal.jsonl", "a", encoding="utf-8") as journal:
            journal.write(line + "\n")
        print(line, flush=True)

    def run(self, name: str, command: list[str], lock: int, errors: str | None = None) -> int | None:
        """The exit status; None if the command could not be started or was stopped at the limit.
        With ``errors`` standard error goes to a file of that name and the other holds standard output only."""
        with open(self.work / f"{name}.log", "wb") as output, open(self.work / f"{errors}.log" if errors else os.devnull, "wb") as error:
            try:
                # A session of its own: what stops this program does not stop the command, and the limit stops all of it.
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=error if errors else subprocess.STDOUT,
                                           start_new_session=True, pass_fds=(lock,))
            except OSError:
                return None
            try:
                return process.wait(self.plan["timeout_seconds"])
            except subprocess.TimeoutExpired:
                for sign in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(process.pid, sign)
                        process.wait(10)
                    except (ProcessLookupError, subprocess.TimeoutExpired):
                        pass
                return None

    def settle(self, source: dict, lock: int) -> bool:
        end = time.monotonic() + self.plan["settle_seconds"]
        while "settled" in source and not self.stopping.is_set():
            if self.run(source["name"] + "-settled", source["settled"], lock) == 0:
                return True
            if time.monotonic() >= end:
                break
            self.stopping.wait(SETTLE_PAUSE)
        return False

    def cycle(self) -> bool:
        """Whether everything of a cycle was done."""
        lock = os.open(self.work / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.record("skipped", reason="another-cycle-is-running")
                return False
            return self.checks(lock)
        finally:
            os.close(lock)

    def checks(self, lock: int) -> bool:
        """Whether a whole evaluation was recorded."""
        self.record("cycle-started")
        for source in self.plan["sources"]:
            if self.stopping.is_set():
                return False
            status = self.run(source["name"], source["discover"], lock)
            result = DISCOVERY.get(status, "failed")
            if result == "unknown" and self.settle(source, lock):
                result = "settled"
            self.record("discovery", source=source["name"], status=status, result=result)
        if self.stopping.is_set():
            return False
        status = self.run("evaluate", self.plan["evaluate"], lock)
        result = EVALUATION.get(status, "failed")
        self.record("evaluation", status=status, result=result)
        return result == "recorded"

    def repeat(self, cycles: int) -> int:
        """``cycles``: 0 for no end."""
        good, done = True, 0
        while not self.stopping.is_set():
            began = time.monotonic()
            recorded = self.cycle()
            # A cycle cut short by a request to stop is not a failure.
            good = good and (recorded or self.stopping.is_set())
            done += 1
            if done == cycles:
                break
            self.stopping.wait(max(0.0, began + self.plan["interval_seconds"] - time.monotonic()))
        if self.stopping.is_set():
            self.record("stopped")
        return 0 if good else 1


def stop_on_signals(stopping: threading.Event) -> None:
    # Set by another thread: the handler interrupts the main one, which may hold the lock of the event it waits for.
    for sign in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sign, lambda *_: threading.Thread(target=stopping.set).start())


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
        print(f"periodic: {e}", file=sys.stderr)
        return 2
    os.umask(0o077)
    Path(plan["work"]).mkdir(parents=True, exist_ok=True)
    periodic = Periodic(plan)
    stop_on_signals(periodic.stopping)
    return periodic.repeat(args.cycles)


if __name__ == "__main__":
    sys.exit(main())
