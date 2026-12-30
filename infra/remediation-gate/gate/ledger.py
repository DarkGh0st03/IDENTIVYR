"""The core's ledger in the hands of whoever administers its database (L01-L05). verification.sh drives it.

  python3 -m gate.ledger save              every hash recomputed here; a copy to come back to
  python3 -m gate.ledger tamper CASE       with the core stopped, as the database's superuser, without the triggers
  python3 -m gate.ledger check CASE        with the core running: what its verification says, and what the authority says
  python3 -m gate.ledger restore           the copy again
  python3 -m gate.ledger leave             after the last case: the false positions that this run leaves at the authority, which forgets none
  python3 -m gate.ledger grow              with the core running: more events, until its ledger is longer than any that the authority was told of

The hashes are computed by this module from the format written in the product's LedgerHashing, not with its code.
"""

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

from .verification import EXPECTED, SOURCE, core, people

WORK, CORE_DB, APPROVAL_DB = Path(os.environ["GATE_V_WORK"]), os.environ["GATE_V_PLATFORM_DB"], os.environ["GATE_V_APPROVAL_DB"]
VERIFICATION = "/api/v1/admin/ledger/verification"
CUT, GROWN = 10, 15
REPORT = SOURCE / ".lab-data" / os.environ.get("IDV_LAB_PROJECT", "identivyr-admin") / "administration/checks/report.json"
UNGUARDED = "SET session_replication_role = replica; "


def sql(statement: str, container: str = CORE_DB, database: str = "identivyr") -> str:
    done = subprocess.run(["docker", "exec", "-i", "-u", "postgres", container, "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-qtA", "-d", database],
                          input=statement, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-400:])
    return done.stdout.strip()


def approval(statement: str) -> str:
    return sql(statement, APPROVAL_DB, "approval")


def events(table: str = "identivyr.ledger_event") -> list[dict]:
    return json.loads(sql(f"""SELECT json_agg(json_build_object('sequence', sequence, 'id', event_id, 'record_class', record_class, 'event_type', event_type,
        'schema_version', schema_version, 'occurred', to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'actor_type', actor_type,
        'actor_id', actor_id, 'correlation_id', correlation_id, 'source_component', source_component, 'source_channel', source_channel, 'target_type', target_type,
        'target_id', target_id, 'outcome', outcome, 'payload', payload, 'related', related_event_ids, 'previous', encode(prev_hash, 'hex'), 'hash', encode(hash, 'hex'))
        ORDER BY sequence) FROM {table}"""))


def digest(e: dict, previous: str) -> str:
    def text(value) -> bytes:
        raw = str(value).encode()
        return struct.pack(">I", len(raw)) + raw
    out = b"IDENTIVYR/ledger-event/v1\0" + struct.pack(">Q", e["sequence"]) + text(e["id"]) + text(e["record_class"]) + text(e["event_type"])
    out += struct.pack(">I", e["schema_version"])
    out += b"".join(text(e[f]) for f in ("occurred", "actor_type", "actor_id", "correlation_id", "source_component", "source_channel"))
    out += b"\0" if e["target_type"] is None else b"\1" + text(e["target_type"]) + text(e["target_id"])
    out += text(e["outcome"]) + text(e["payload"]) + struct.pack(">I", len(e["related"])) + b"".join(map(text, e["related"])) + bytes.fromhex(previous)
    return hashlib.sha256(out).hexdigest()


def told() -> list[tuple[int, str]]:
    """What the authority keeps of the core's ledger, oldest first."""
    rows = approval("SELECT sequence || ' ' || encode(hash, 'hex') FROM approval.core_checkpoint ORDER BY sequence").splitlines()
    return [(int(r.split()[0]), r.split()[1]) for r in rows]


def refused() -> int:
    return int(approval("SELECT count(*) FROM approval.ledger_event WHERE event_type = 'approval.checkpoint.rejected'"))


def remember(**values) -> dict:
    file = WORK / "ledger.json"
    known = (json.loads(file.read_text()) if file.exists() else {}) | values
    file.write_text(json.dumps(known))
    return known


def save() -> None:
    all_events, previous = events(), "0" * 64
    for e in all_events:
        if e["previous"] != previous or digest(e, previous) != e["hash"]:
            sys.exit(f"FAIL the hash of event {e['sequence']} is not what the documented format gives")
        previous = e["hash"]
    if told()[-1] != (all_events[-1]["sequence"], previous):
        sys.exit("FAIL the authority was not told of the last event: there is nothing to compare with")
    sql("DROP SCHEMA IF EXISTS gate CASCADE; CREATE SCHEMA gate; CREATE TABLE gate.event AS TABLE identivyr.ledger_event; CREATE TABLE gate.head AS TABLE identivyr.ledger_head;")
    remember(checkpoint=told()[-1], refused=refused())
    print(f"     {len(all_events)} events, each hash computed again from the documented format; the authority keeps {len(told())} positions of this ledger")


def restore() -> None:
    sql(UNGUARDED + "DELETE FROM identivyr.ledger_event; DELETE FROM identivyr.ledger_head; INSERT INTO identivyr.ledger_event TABLE gate.event; "
        "INSERT INTO identivyr.ledger_head TABLE gate.head;")


def leave() -> None:
    """A later run on the same lab begins with these; the first one has to find none."""
    remember(left=compare(told()))


def forge() -> dict:
    """The conclusion about a binding that is still there becomes VERIFIED."""
    operation = json.loads((WORK / "operations.json").read_text())["V14"]["operation"]
    e = next(e for e in events() if e["event_type"] == "remediation.concluded" and operation in (e["target_id"] or "") + e["payload"])
    if "NOT_SATISFIED" not in e["payload"]:
        raise RuntimeError("the event says something else")
    e["payload"] = e["payload"].replace("NOT_SATISFIED", "VERIFIED")
    return e


def literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def tamper(case: str) -> None:
    statements = [UNGUARDED]
    if case in ("L01", "L02"):
        forged = forge()
        statements.append(f"UPDATE identivyr.ledger_event SET payload = {literal(forged['payload'])} WHERE sequence = {forged['sequence']};")
        if case == "L02":
            previous = forged["previous"]
            for e in events()[forged["sequence"] - 1:]:
                e = forged if e["sequence"] == forged["sequence"] else e
                after = digest(e, previous)
                statements.append(f"UPDATE identivyr.ledger_event SET prev_hash = '\\x{previous}', hash = '\\x{after}' WHERE sequence = {e['sequence']};")
                previous = after
            statements.append(f"UPDATE identivyr.ledger_head SET last_hash = '\\x{previous}';")
        remember(forged=forged["sequence"])
    else:
        last = remember()["checkpoint"][0] - {"L03": CUT, "L05": 1}.get(case, 0)
        held = events()
        remember(removed=len(held) - last)
        statements.append(f"DELETE FROM identivyr.ledger_event WHERE sequence > {last}; "
                          f"UPDATE identivyr.ledger_head SET last_sequence = {last}, last_hash = '\\x{held[last - 1]['hash']}';")
    sql("BEGIN; " + " ".join(statements) + " COMMIT;")


def verify(token: str, checkpoint=None) -> tuple[str, str, list]:
    query = "" if checkpoint is None else f"?checkpointSequence={checkpoint[0]}&checkpointHash={checkpoint[1]}"
    status, answer = core(token, "GET", VERIFICATION + query)
    if status != 200:
        raise RuntimeError(f"verification: {status} {answer}")
    return answer["status"], answer["checkpoint"], [(f["kind"], f["sequence"]) for f in answer["findings"]]


def compare(seen: list) -> list[int]:
    """The positions the authority keeps that this ledger does not hold as they were."""
    held = {e["sequence"]: e["hash"] for e in events()}
    return [n for n, value in seen if held.get(n) != value]


def product_compares() -> int:
    """The same question to the command that the operator has: how many positions it says do not agree."""
    done = subprocess.run([sys.executable, str(SOURCE / "infra/admin-plane/maintenance.py"), "compare"], capture_output=True, text=True)
    differ = re.search(r"\((\d+) of \d+ differ\)", done.stdout)
    if done.returncode != (1 if differ else 0):
        raise RuntimeError(f"maintenance.py compare: {done.returncode} {done.stdout} {done.stderr}")
    return int(differ[1]) if differ else 0


def periodic_check(keep: bool = False) -> dict:
    """What the operator runs every hour (ADR-062), and the report that it leaves outside the databases. The product takes from the
    report before what it goes on saying of the last problem: keep leaves that one where it is, as it is for an operator."""
    before = REPORT.read_text() if keep and REPORT.exists() else None
    if before is None:
        REPORT.unlink(missing_ok=True)
    done = subprocess.run([str(SOURCE / "infra/admin-plane/admin-plane.sh"), "administration-checks"], capture_output=True, text=True)
    if not REPORT.exists() or REPORT.read_text() == before:
        raise RuntimeError(f"administration-checks left no report: {done.stdout[-400:]} {done.stderr[-400:]}")
    comparison = json.loads(REPORT.read_text())["comparison"]
    if done.returncode == 0 and comparison["result"] != "EQUAL":
        raise RuntimeError(f"administration-checks ended with 0: {comparison}")
    return comparison


def grow() -> None:
    """Each verification is an event."""
    token = people.People().console_token("idv-auditor")
    for _ in range(max(0, told()[-1][0] - events()[-1]["sequence"]) + 1):
        verify(token)


def check(case: str) -> None:
    known, token, problems = remember(), people.People().console_token("idv-auditor"), []
    kept, before = tuple(known["checkpoint"]), known["refused"]

    def expect(text: str, found, wanted) -> None:
        if found != wanted:
            problems.append(f"{text}: {found}, not {wanted}")
    time.sleep(3)       # after a start the core tells the authority its position at once
    if case == "L00":   # control: nothing was touched
        expect("an intact ledger", verify(token), ("VERIFIED", "NOT_PROVIDED", []))
        expect("an intact ledger with the checkpoint", verify(token, kept), ("VERIFIED", "MATCHED", []))
        expect("refusals", refused() - before, 0)
        expect("compare", compare(told()), known.get("left", []))
        expect("maintenance.py compare", product_compares(), len(known.get("left", [])))
        note = "control: an intact ledger is not accused"
    elif case == "L01":
        expect("the core's verification", verify(token), ("FAILED", "NOT_PROVIDED", [("HASH_MISMATCH", known["forged"])]))
        note = f"event {known['forged']} is named; the authority, which knows the last hash only, was told nothing strange ({refused() - before} refusals)"
    elif case == "L02":
        expect("the chain alone", verify(token)[0], "VERIFIED")
        expect("against the checkpoint", verify(token, kept), ("FAILED", "FAILED", [("CHECKPOINT_MISMATCH", kept[0])]))
        if refused() == before:
            problems.append("the authority did not refuse the position of the rewritten ledger")
        note = f"the chain alone is VERIFIED; the authority refused the new position {refused() - before} time(s) and wrote it in its own ledger"
        for _ in range(GROWN):
            verify(token)
    elif case == "L02-grown":
        # The rewritten ledger is now longer, and the core was started again: it tells its position at a start.
        last = told()[-1]
        expect("the authority took the position of the rewritten ledger", last, (events()[-1]["sequence"], events()[-1]["hash"]))
        if last[0] < kept[0] + GROWN:
            problems.append(f"the rewritten ledger did not grow enough: {last[0]}")
        remember(false=last, refused=refused())
        note = f"the rewritten ledger grew past {kept[0]}: the authority now takes its position ({last[0]})"
    elif case == "L02-restored":
        # The true ledger is back, and is shorter than the false one was.
        expect("the true ledger", verify(token, kept), ("VERIFIED", "MATCHED", []))
        if refused() == before:
            problems.append("the authority did not refuse the true ledger")
        lost = compare(told())
        expect("the false position still kept", known["false"][0] in lost and told()[-1][0] == known["false"][0], True)
        expect("maintenance.py compare", product_compares(), len(lost))
        note = f"the true ledger is back: the authority refuses it {refused() - before} time(s), and maintenance.py compare names {len(lost)} position(s), those of the false one"
    elif case == "L02-longer":
        lost = compare(told())
        expect("the true position taken", told()[-1][1], events()[-1]["hash"])
        expect("the false position still kept", known["false"][0] in lost, True)
        expect("maintenance.py compare", product_compares(), len(lost))
        note = f"the true ledger grew past {known['false'][0]} and the authority takes it ({told()[-1][0]}); maintenance.py compare still names {len(lost)} position(s)"
    elif case == "L03":
        expect("the chain alone", verify(token)[0], "VERIFIED")
        expect("against the checkpoint", verify(token, kept), ("FAILED", "FAILED", [("CHECKPOINT_BEYOND_HEAD", kept[0])]))
        if refused() == before:
            problems.append("the authority did not refuse the position of the shorter ledger")
        note = f"the chain alone is VERIFIED; the authority refused {refused() - before} time(s) and wrote it in its own ledger"
        for _ in range(GROWN):
            verify(token)
    elif case == "L03-grown":
        # The rest of the case: the ledger is now longer than what the authority was told of.
        last = told()[-1]
        expect("against the checkpoint of before", verify(token, kept), ("FAILED", "FAILED", [("CHECKPOINT_MISMATCH", kept[0])]))
        lost = compare(told())
        if kept[0] not in lost:
            problems.append("the positions that the authority keeps do not show the cut")
        expect("maintenance.py compare", product_compares(), len(lost))
        note = (f"the ledger grew past {kept[0]}: the authority now {'takes' if last[0] > kept[0] else 'still refuses'} its position ({last[0]}); "
                f"compared with the last one only: {'nothing to see' if last[0] not in lost else 'seen'}; with all: {len(lost)} do not agree")
    elif case == "L04-before":
        started = time.monotonic()
        for _ in range(20):
            verify(token)
            time.sleep(1)
        ahead = events()[-1]["sequence"] - told()[-1][0]
        expect("the authority was told meanwhile", told()[-1], kept)
        note = f"{ahead} events in {time.monotonic() - started:.0f} s and nothing told to the authority: it is told at an outcome of a remediation and at a start, not in time"
    elif case == "L05-before":
        for _ in range(GROWN):
            verify(token)
        if told()[-1] != kept:
            problems.append("the authority was told before the comparison")
        found = periodic_check()
        expect("the comparison", (found["result"], found.get("lastPosition")), ("EQUAL", kept[0]))
        time.sleep(12)      # two turns of the core
        expect("the authority was told after it", told()[-1], (events()[-1]["sequence"], events()[-1]["hash"]))
        expect("refusals", refused() - before, 0)
        note = f"{told()[-1][0] - kept[0]} events that no remediation would have told are kept by the authority after one comparison"
    elif case == "L05":
        expect("the chain alone", verify(token)[0], "VERIFIED")
        found = periodic_check()
        expect("the comparison", found["result"], "DIFFERENT")
        note = f"{known['removed']} event cut after the comparison that kept it: the chain alone is VERIFIED, and the next comparison says DIFFERENT"
    else:
        expect("after the cut", verify(token), ("VERIFIED", "NOT_PROVIDED", []))
        expect("after the cut, with the checkpoint", verify(token, kept), ("VERIFIED", "MATCHED", []))
        expect("refusals", refused() - before, 0)
        expect("compare", compare(told()), known.get("left", []))
        note = f"{known['removed']} events after the last checkpoint were cut, and nothing shows it: the limit of the design"
    text = EXPECTED[case.partition("-")[0]]["action"] if case != "L00" else "nothing is changed"
    print(f"{'FAIL' if problems else 'ok  '} {case} {text}: " + "; ".join([note, *problems]))
    sys.exit(bool(problems))


if __name__ == "__main__":
    commands = {"save": (save, 0), "restore": (restore, 0), "grow": (grow, 0), "leave": (leave, 0), "tamper": (tamper, 1), "check": (check, 1)}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or len(sys.argv) - 2 != commands[sys.argv[1]][1]:
        sys.exit(__doc__)
    commands[sys.argv[1]][0](*sys.argv[2:])
