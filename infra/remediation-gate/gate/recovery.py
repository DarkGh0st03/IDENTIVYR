"""Backups of different moments, on the product's authority and executor and on a real cluster (H-1).

  python3 -m gate.recovery        needs what `gate.sh product` needs, and the executor's database (gate.product up)

The copies are made and put back by infra/admin-plane/maintenance.py, as a person would. In each case the cluster's
audit counts the deletions.
"""

import contextlib
import io
import json
import signal
import sys
import tempfile
import time
import traceback
from pathlib import Path

from . import hostile, product
from .authority import SERVICE, Authorities
from .cluster import wait
from .doubles.authority import is_report
from .run import Lab, Run, once
from .servers import DROP

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "infra/admin-plane"))
import maintenance  # noqa: E402

EXECUTOR = "python3 -m gate.product"


def executor_database(run: Run) -> maintenance.Database:
    return maintenance.Database("executor", "executor-db", product.database(run.directory / "ledger.db"), "executor", "identivyr_executor",
                                "flyway_schema_history", False, product.CONTAINER)


def authority_database(run: Run) -> maintenance.Database:
    return maintenance.Database("approval", "approval-db", "approval", "approval", "approval_app", "flyway_schema_history", True,
                                run.authority.product.container)


class Copy:
    """One database's backup, restored when asked."""

    def __init__(self, database: maintenance.Database):
        self.database, self.where = database, Path(tempfile.mkdtemp(prefix="gate-copy-"))
        self.entry = maintenance.dump(database, self.where)

    def restore(self) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as said:
            maintenance.put_back(self.database, self.where, self.entry)
        return said.getvalue()


def stop(run: Run) -> None:
    for process in run.processes:
        run.signal(process, signal.SIGKILL)


def passes(run: Run, number: int = 3) -> None:
    """As many whole runs of the executor's command, one after another."""
    log = run.directory / "output.log"
    already = log.read_text().count("exit status") if log.exists() else 0
    run.start()
    wait(lambda: log.read_text().count("exit status") >= already + number, 90, "the executor does not run", 0.2)
    stop(run)


def outcome(run: Run) -> str:
    return run.authority.final(run.operation["operationId"])


def expect(problems: list, condition: bool, text: str) -> None:
    if not condition:
        problems.append(text)


def executor_older_than_a_reported_deletion(run: Run, problems: list) -> None:
    """The copy does not know the attempt; the authority knows how it ended."""
    run.fixture()
    run.serve()
    run.approve()
    copy = Copy(executor_database(run))
    passes(run)
    expect(problems, outcome(run) == "APPLIED", f"first {outcome(run)}")
    copy.restore()
    again = run.recreate()
    passes(run)
    expect(problems, outcome(run) == "APPLIED", f"then {outcome(run)}")
    expect(problems, len(run.deletions()) == 1, f"{len(run.deletions())} deletions")
    expect(problems, again["metadata"]["uid"] in run.trace().present, "the new binding of that name is gone")


def executor_older_than_an_unreported_deletion(run: Run, problems: list) -> None:
    """The copy does not know the attempt, and the authority is still waiting for its outcome."""
    run.fixture()
    run.serve()
    run.approve()
    copy = Copy(executor_database(run))
    killed, process = [], None

    def kill(e):
        if not is_report(e):
            return False
        run.signal(process, signal.SIGKILL)
        killed.append(e)
        return DROP
    run.authority.before = once(kill)
    process = run.start()
    wait(lambda: bool(killed), 40, "the executor never reported", 0.1)
    expect(problems, outcome(run) == "NONE", f"already {outcome(run)}")
    copy.restore()
    again = run.recreate()
    passes(run)
    expect(problems, outcome(run) == "FOUND_ABSENT", f"then {outcome(run)}")
    expect(problems, len(run.deletions()) == 1, f"{len(run.deletions())} deletions")
    expect(problems, again["metadata"]["uid"] in run.trace().present, "the new binding of that name is gone")


def authority_older_than_a_revocation(run: Run, problems: list) -> None:
    """The restored authority believes the approval still valid. The executor stays halted until a person has looked."""
    binding = run.fixture()
    run.serve()
    run.approve()
    authority, operation = run.authority.product, run.operation["operationId"]
    copy = Copy(authority_database(run))
    with authority.turn:
        authority.person(hostile.APPROVER).decide(operation, "revoke")
    expect(problems, authority.state(operation) == "REVOKED", f"revocation: {authority.state(operation)}")
    authority.kill()
    said = copy.restore()
    (run.directory / "halt").touch()
    authority.start()
    expect(problems, "approvals still valid: " in said and "approvals still valid: 0" not in said, "the restore does not tell of the valid approval")
    expect(problems, authority.state(operation) == "APPROVED", "the danger this case is about did not happen")
    passes(run)
    expect(problems, not run.deletions() and not run.authority.grants, "something was carried out in spite of the halt")
    with authority.turn:
        authority.person(hostile.APPROVER).decide(operation, "revoke")
    (run.directory / "halt").unlink()
    passes(run)
    expect(problems, not run.deletions(), "a revoked operation was carried out")
    expect(problems, binding["metadata"]["uid"] in run.trace().present, "the binding is gone")
    expect(problems, authority.command("verify-ledger") == 0, "the restored ledger does not verify")


def core_older_than_the_authority(run: Run, problems: list) -> None:
    """A core whose ledger went back continues it with other events under numbers that the authority has seen."""
    run.fixture()
    run.serve()
    run.approve()
    authority, document = run.authority.product, hostile.canonical(hostile.operation(run.cluster.uid, run.binding, int(time.time())))
    operation = json.loads(document)["operationId"]
    body = {"document": document.decode(), "impact": "", "ledger": {"sequence": authority.sequence, "hash": f"{7:064x}"}}
    status, answer = authority.call("core", "PUT", f"{SERVICE}/{operation}", body)
    expect(problems, (status, answer.get("error")) == (409, "checkpoint_rewound"), f"{status} {answer}")
    expect(problems, authority.state(operation) == "NONE", "the operation was accepted")
    held = authority.sql("SELECT count(*) FROM approval.ledger_event WHERE event_type LIKE '%checkpoint%' AND outcome <> 'SUCCESS'")
    expect(problems, held != "0", "the authority's ledger does not tell of it")


CASES = (executor_older_than_a_reported_deletion, executor_older_than_an_unreported_deletion, authority_older_than_a_revocation,
         core_older_than_the_authority)


def main() -> int:
    shared, failed = Lab(EXECUTOR), 0
    shared.authorities = Authorities(shared)
    try:
        for number, case in enumerate(CASES):
            problems, run = [], Run(shared, "K12", None, 900 + number)
            try:
                case(run, problems)
            except Exception:  # One broken case must not hide the others.
                problems.append(traceback.format_exc(limit=-2))
            finally:
                run.close()
            failed += bool(problems)
            print(f"{'FAIL' if problems else 'ok  '} {case.__name__.replace('_', ' ')}: {case.__doc__.splitlines()[0]} {'; '.join(problems)}", flush=True)
    finally:
        shared.authorities.close()
    print(f"{'FAIL' if failed else 'ok  '} {len(CASES)} recoveries, {failed} not as expected")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
