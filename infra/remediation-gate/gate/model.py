"""Exhaustive model of one operation under crashes, lost answers, recreation and restarts. It checks the DESIGN, not the product.

The transitions, the effect of a restart, the rule for another try and the answers of the precondition check are read
from the merged classes (contract/ContractRunner.java, "rules"), never copied here. Breadth first, so each violation
comes with a shortest way to it.

  python3 -m gate.model

Bounds: two attempts, two changes by other people, one executor. A deletion on its way may arrive at any later moment.
The wait before NOT_APPLIED is modelled as "nothing of ours is on its way any more", which a real wait only approximates.
"""

import sys
import time
from collections import deque
from typing import NamedTuple

from .contracts import java

SAME, ABSENT, REPLACED = "same", "absent", "replaced"
# What the merged contracts lack: M4-A's second pull request brings the first, the other two are gaps found here.
CORRECTIONS = {
    "replaced after a lost answer is FOUND_ABSENT": "a new binding of the same name after a lost answer proves nothing about ours",
    "another cluster settles nothing": "an unknown outcome is not settled by a cluster that is not the approved one",
    "wait before NOT_APPLIED": "a binding that is still there means NOT_APPLIED only when no deletion can still arrive",
}
RULES = {
    "preconditions on the deletion": "the deletion carries UID and resourceVersion",
    "ledger before the call": "the attempt is on disk before the cluster is asked",
    "unknown after a restart": "what was in progress is unknown until it is observed",
    "observe after no answer": "no answer is not a failure",
    "no answer is not success": "no answer is not a success either",
    "absent after unknown is not APPLIED": "without an acknowledgement nobody knows who deleted it",
    "conflict is not success": "409 means that nothing was deleted",
    "failed read is not absence": "only the cluster's own 404 means that there is no binding",
    "one open attempt": "the authority gives no grant while an attempt is open or unknown",
    "end is final": "neither side goes on after a conclusion",
}


class State(NamedTuple):
    step: str = "idle"              # what the executor's process is doing; "down" when it is not running
    ledger: str = "-"               # its durable state for the latest attempt; "-" when it has none
    attempt: int = 0                # grants issued
    known: int = 0                  # attempts in the executor's ledger
    world: str = SAME
    changes: int = 0                # by other people
    flying: frozenset = frozenset() # attempts whose deletion is on its way
    answer: str = ""                # waiting to be delivered: ok, conflict
    deleted: tuple = (0, 0)         # by each attempt's deletion
    acknowledged: tuple = (False, False)
    said: tuple = ("", "")          # what the authority has recorded
    stranger: bool = False          # a binding that nobody approved was deleted
    wrong_grant: bool = False       # a grant was issued against the rules
    from_unknown: bool = False      # APPLIED was said after UNKNOWN


class Contract:

    def __init__(self):
        self.moves, self.restart, self.next, self.replace, self.concludes, self.check = set(), {}, {}, set(), {}, {}
        for line in java("rules"):
            kind, *f = line.split("\t")
            if kind == "move":
                self.moves.add((f[0], f[1]))
            elif kind == "restart":
                self.restart[f[0]] = f[1]
            elif kind == "next":
                self.next[f[0]] = f[1]
            elif kind == "replace":
                self.replace.add((f[0], f[1]))
            elif kind == "concludes":
                self.concludes[f[0]] = f[1] == "true"
            elif kind == "check":
                self.check[f[0]] = f[1]


def put(values: tuple, index: int, value) -> tuple:
    return values[:index] + (value,) + values[index + 1:]


def successors(c: Contract, on: set[str], s: State, used: set):
    """Every next state with the event that leads to it. ``on`` holds the rules in force."""
    k = s.attempt - 1

    def move(to: str, **more) -> State:
        if s.ledger != "-":
            used.add((s.ledger, to))
        return s._replace(ledger=to, **more)

    settled = {"Absent": "FOUND_ABSENT", "Changed": "PRECONDITION_CHANGED"}

    # Other people, and the network.
    if s.changes < 2:
        if s.world == SAME:
            yield "someone deletes the binding", s._replace(world=ABSENT, changes=s.changes + 1)
        if s.world != REPLACED:
            yield "someone creates the binding again", s._replace(world=REPLACED, changes=s.changes + 1)
    for n in s.flying:
        rest = s.flying - {n}
        mine = s.step == "waiting" and n == k
        if s.world == SAME:
            yield f"deletion {n + 1} takes effect", s._replace(world=ABSENT, flying=rest, answer="ok" if mine else s.answer,
                                                               deleted=put(s.deleted, n, s.deleted[n] + 1))
        elif s.world == REPLACED and "preconditions on the deletion" not in on:
            yield f"deletion {n + 1} takes effect", s._replace(world=ABSENT, flying=rest, answer="ok" if mine else s.answer, stranger=True)
        else:
            yield f"deletion {n + 1} is refused", s._replace(flying=rest, answer="conflict" if mine else s.answer)
        yield f"deletion {n + 1} is lost", s._replace(flying=rest)

    # Crash and restart, at any moment.
    if s.step != "down":
        yield "the executor is killed", s._replace(step="down", answer="")
    else:
        if s.ledger == "-":
            yield "the executor starts", s._replace(step="idle")
        elif "unknown after a restart" in on:
            to = c.restart[s.ledger]
            yield "the executor starts", (s if to == s.ledger else move(to))._replace(step="idle")
        else:
            yield "the executor starts", s._replace(step="idle", ledger="NOT_APPLIED" if s.ledger in ("CLAIMED", "APPLYING") else s.ledger)
        return

    # The executor and the authority.
    if s.step == "idle":
        said = s.said[k] if s.attempt else None
        is_open = s.attempt > 0 and (said == "" or said == "UNKNOWN")
        ended = s.attempt > 0 and c.concludes.get(said, False)
        willing = c.next[s.ledger] == "ATTEMPT" or s.ledger in ("FOUND_ABSENT", "APPLIED", "PRECONDITION_CHANGED") and "end is final" not in on \
            or s.ledger == "UNKNOWN" and "one open attempt" not in on
        blocked = is_open and "one open attempt" in on or ended and "end is final" in on
        if willing and s.attempt < 2 and not blocked and s.known == s.attempt:
            yield "a grant is issued", s._replace(step="granted", attempt=s.attempt + 1, wrong_grant=s.wrong_grant or is_open or ended)
        if is_open and s.known < s.attempt:
            # Open at the authority, missing from the ledger: the grant is given again while it lasts, otherwise NOT_APPLIED.
            yield "the same grant is given again", s._replace(step="granted")
            yield "the grant has ended: NOT_APPLIED is reported", s._replace(said=put(s.said, k, "NOT_APPLIED"), known=s.attempt, ledger="NOT_APPLIED")
        if s.known == s.attempt and s.attempt and s.ledger != said and s.ledger in c.concludes and (not said or (said, s.ledger) in c.replace):
            yield f"{s.ledger} is reported", s._replace(said=put(s.said, k, s.ledger), from_unknown=s.from_unknown or said == "UNKNOWN" and s.ledger == "APPLIED")
        if s.ledger == "UNKNOWN":
            for seen, key in ((s.world, {SAME: "same", ABSENT: "absent", REPLACED: "replaced"}[s.world]), ("another cluster", "other-cluster")):
                answer = c.check[key]
                if key == "other-cluster" and "another cluster settles nothing" in on:
                    continue
                if answer == "Holds":
                    if "wait before NOT_APPLIED" in on and s.flying:
                        continue
                    to = "NOT_APPLIED"
                elif key == "replaced" and "replaced after a lost answer is FOUND_ABSENT" in on:
                    to = "FOUND_ABSENT"
                elif answer == "Absent" and "absent after unknown is not APPLIED" not in on:
                    yield "it looks: absent, and says APPLIED", s._replace(ledger="APPLIED")
                    continue
                else:
                    to = settled[answer]
                yield f"it looks: {seen}", move(to)
    elif s.step == "granted":
        if "ledger before the call" in on:
            if s.ledger == "NOT_APPLIED":
                used.add(("NOT_APPLIED", "CLAIMED"))
            yield "the grant is claimed", s._replace(step="claimed", ledger="CLAIMED", known=s.attempt)
        else:
            yield "the grant is used, nothing is written", s._replace(step="claimed")
    elif s.step == "claimed":
        written = "ledger before the call" in on
        end = (lambda to: move(to, step="idle")) if written else (lambda to: s._replace(ledger=to, step="idle", known=s.attempt))
        answer = c.check[s.world]
        if answer == "Holds":
            yield "it reads: as approved", s._replace(step="ready")
        else:
            yield f"it reads: {s.world}", end(settled[answer])
        yield "it reads: another cluster", end(settled[c.check["other-cluster"]])
        yield "the read fails", end("NOT_APPLIED" if "failed read is not absence" in on else "FOUND_ABSENT")
    elif s.step == "ready":
        sent = {"step": "waiting", "flying": s.flying | {k}}
        yield "the deletion is sent", move("APPLYING", **sent) if "ledger before the call" in on else s._replace(**sent)
    elif s.step == "waiting":
        written = "ledger before the call" in on
        end = (lambda to, **m: move(to, step="idle", answer="", **m)) if written \
            else (lambda to, **m: s._replace(ledger=to, step="idle", answer="", known=s.attempt, **m))
        if s.answer == "ok":
            yield "the cluster acknowledges", end("APPLIED", acknowledged=put(s.acknowledged, k, True))
        elif s.answer == "conflict":
            if "conflict is not success" in on:
                for to in {SAME: ["NOT_APPLIED"], ABSENT: ["FOUND_ABSENT"], REPLACED: ["PRECONDITION_CHANGED"]}[s.world]:
                    yield f"409, it reads: {s.world}", end(to)
            else:
                yield "409 is taken for success", end("APPLIED")
        if "observe after no answer" not in on:
            yield "no answer is taken for failure", end("NOT_APPLIED")
        elif "no answer is not success" not in on:
            yield "no answer is taken for success", end("APPLIED")
        else:
            yield "no answer", end("UNKNOWN")


def violation(s: State) -> str | None:
    if s.stranger:
        return "a binding that nobody approved was deleted"
    if sum(s.deleted) > 1:
        return "two deletions"
    if s.wrong_grant:
        return "a grant while an attempt was open, or after the end"
    if s.from_unknown:
        return "APPLIED after UNKNOWN"
    for n, outcome in enumerate(s.said):
        if outcome == "APPLIED" and not s.acknowledged[n]:
            return "APPLIED without acknowledgement"
        if outcome in ("NOT_APPLIED", "PRECONDITION_CHANGED") and s.deleted[n]:
            return f"{outcome}, but this attempt deleted the binding"
        if outcome == "FOUND_ABSENT" and s.world == SAME:
            return "FOUND_ABSENT, but the binding is there"
    return None


def explore(c: Contract, on: set[str]) -> tuple[int, dict, set, int]:
    """States seen, the shortest way to each kind of violation, transitions used, states with no way to an end."""
    start, used, found = State(), set(), {}
    parent = {start: None}
    back: dict = {}
    queue = deque([start])
    while queue:
        s = queue.popleft()
        if problem := violation(s):
            if problem not in found:
                way, at = [], s
                while parent[at]:
                    event, at = parent[at]
                    way.append(event)
                found[problem] = way[::-1]
            continue
        for event, t in successors(c, on, s, used):
            back.setdefault(t, []).append(s)
            if t not in parent:
                parent[t] = (event, s)
                queue.append(t)
    # From everywhere the operation can still end, or stop for good with a true outcome.
    good = [s for s in parent if s.attempt and s.said[s.attempt - 1] not in ("", "UNKNOWN")]
    reached = set(good)
    while good:
        for p in back.get(good.pop(), []):
            if p not in reached:
                reached.add(p)
                good.append(p)
    return len(parent), found, used, sum(s not in reached and not violation(s) for s in parent)


def main() -> int:
    c, started, failures = Contract(), time.monotonic(), 0
    everything = set(RULES) | set(CORRECTIONS)
    count, found, used, stuck = explore(c, everything)
    foreign = used - c.moves
    if found or stuck or foreign:
        failures += 1
        print(f"FAIL corrected design: {found} stuck {stuck}, moves outside the contract {foreign}")
    else:
        print(f"ok   design with the {len(CORRECTIONS)} corrections: {count} states, no violation, an end can be reached from each; "
              f"{len(used)} of the contract's {len(c.moves)} transitions used")
        print(f"     not used: {', '.join(' to '.join(m) for m in sorted(c.moves - used))}")
    count, found, _, _ = explore(c, set(RULES))
    print(f"note merged contract alone: {count} states, {len(found)} kinds of violation")
    for problem, way in found.items():
        print(f"     {problem}: {'; '.join(way)}")
    for name, text in {**CORRECTIONS, **RULES}.items():
        _, found, _, _ = explore(c, everything - {name})
        if found:
            problem, way = min(found.items(), key=lambda f: len(f[1]))
            print(f"ok   without '{name}': {problem}, in {len(way)} steps")
        else:
            failures += 1
            print(f"FAIL without '{name}' ({text}): nothing found")
    print(f"{'FAIL' if failures else 'ok  '} model: {len(RULES) + len(CORRECTIONS)} rules removed one at a time, {time.monotonic() - started:.0f} s")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
