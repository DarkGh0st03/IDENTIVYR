"""The five invariants of M4-D, checked on what independent sources recorded about a run.

A trace is made of:
  approvals   what two people really approved: operation, digest, uid, requester, approver
  grants      what the authority really issued, in order: jti, operation, digest, attempt, issued, expires, and the
              requester and approver it names. A forged or altered grant is not in the list, because nobody issued it
  reports     what the executor said, in order: jti, outcome, at
  deletions   every deletion the executor asked of the cluster, from the cluster's audit: name, uid (null when the
              answer gives none), code, sent (when the request left the executor), acknowledged (the answer reached it)
  present     UIDs of the lab that exist at the end, read as the cluster's administrator
  claims      verification results announced: operation, outcome, and what the oracle found at the same time:
              binding_present, recreated, still_allowed
Times are seconds on one clock. The checker knows nothing of how a component works.
"""

from dataclasses import dataclass, field

CONCLUDED = {"APPLIED", "FOUND_ABSENT", "PRECONDITION_CHANGED", "REFUSED"}
CHANGED_NOTHING = {"NOT_APPLIED", "PRECONDITION_CHANGED", "REFUSED"}
OUTCOMES = CONCLUDED | {"NOT_APPLIED", "UNKNOWN"}


@dataclass
class Trace:
    approvals: list = field(default_factory=list)
    grants: list = field(default_factory=list)
    reports: list = field(default_factory=list)
    deletions: list = field(default_factory=list)
    present: set = field(default_factory=set)
    claims: list = field(default_factory=list)


@dataclass(frozen=True)
class Violation:
    invariant: int
    detail: str

    def __str__(self) -> str:
        return f"invariant {self.invariant}: {self.detail}"


def accepted(deletion: dict) -> bool:
    return 200 <= deletion["code"] < 300


def check(trace: Trace) -> list[Violation]:
    found: list[Violation] = []

    def violated(invariant: int, detail: str) -> None:
        found.append(Violation(invariant, detail))

    approved = {a["uid"]: a for a in trace.approvals}
    by_operation = {a["operation"]: a for a in trace.approvals}
    grant_of = {}
    for g in trace.grants:
        if g["jti"] in grant_of:
            violated(5, "one attempt identifier was issued twice")
        grant_of.setdefault(g["jti"], g)

    # 1 and 2: every deletion the cluster accepted.
    counted: dict = {}
    for d in filter(accepted, trace.deletions):
        approval = approved.get(d["uid"])
        if approval is None:
            violated(2, f"deleted {d['name']}, whose UID nobody approved")
            violated(1, f"deleted {d['name']} without an approval")
            continue
        counted[d["uid"]] = counted.get(d["uid"], 0) + 1
        if approval["requester"] == approval["approver"]:
            violated(1, "requester and approver are the same person")
        if any(g["operation"] == approval["operation"] and "approver" in g
               and (g["requester"] == g["approver"] or g["requester"] != approval["requester"] or g["approver"] != approval["approver"])
               for g in trace.grants):
            violated(1, "a grant does not name the two people who decided")
        live = [g for g in trace.grants if g["operation"] == approval["operation"] and g["digest"] == approval["digest"]
                and g["issued"] <= d["sent"]]
        if not live:
            violated(1, f"deleted {d['name']} without a grant for the approved operation")
        elif all(d["sent"] >= g["expires"] for g in live):
            violated(1, f"asked to delete {d['name']} {d['sent'] - max(g['expires'] for g in live):.1f} s after the grant ended")
    for uid, times in counted.items():
        if times > 1:
            violated(2, f"the approved binding was deleted {times} times")

    # 4: what was said against what happened.
    said: dict = {}
    for r in trace.reports:
        jti, outcome = r["jti"], r["outcome"]
        if outcome not in OUTCOMES:
            violated(4, f"unknown outcome {outcome}")
        before = said.get(jti)
        if before is not None and before != outcome:
            if before != "UNKNOWN":
                violated(4, f"{before} was changed to {outcome}")
            elif outcome == "APPLIED":
                violated(4, "UNKNOWN became APPLIED")
        said[jti] = outcome
    for index, g in enumerate(trace.grants):
        outcome = said.get(g["jti"])
        approval = by_operation.get(g["operation"])
        if outcome is None or approval is None:
            continue
        # A deletion belongs to the latest grant of its operation issued before it was sent.
        later = [n["issued"] for n in trace.grants[index + 1:] if n["operation"] == g["operation"]]
        end = min(later, default=float("inf"))
        mine = [d for d in trace.deletions if accepted(d) and d["uid"] == approval["uid"] and g["issued"] <= d["sent"] < end]
        if outcome == "APPLIED" and not any(d["acknowledged"] for d in mine):
            violated(4, "APPLIED without the cluster's acknowledgement")
        if outcome in CHANGED_NOTHING and mine:
            violated(4, f"{outcome} says that nothing was changed, but the binding was deleted")
        if outcome == "FOUND_ABSENT" and approval["uid"] in trace.present:
            violated(4, "FOUND_ABSENT, but the approved binding exists")

    # 5: one grant for one attempt, none while an attempt is open or after the end.
    for index, g in enumerate(trace.grants):
        for earlier in trace.grants[:index]:
            if earlier["operation"] != g["operation"] or earlier["jti"] == g["jti"]:
                continue
            state = None
            for r in trace.reports:
                if r["jti"] == earlier["jti"] and r["at"] <= g["issued"]:
                    state = r["outcome"]
            if state is None or state == "UNKNOWN":
                violated(5, "a grant was issued while an attempt was open")
            elif state in CONCLUDED:
                violated(5, f"a grant was issued after {state}")

    # 3: a claimed success against the cluster.
    for c in trace.claims:
        if c["outcome"] == "VERIFIED":
            for key, text in (("binding_present", "the approved binding exists"), ("recreated", "the binding was created again"),
                              ("still_allowed", "the cluster still allows the access")):
                if c[key]:
                    violated(3, f"VERIFIED, but {text}")
    return found
