"""Deliberate faults inside the real core and the real access verifier: each must be seen by the cases V named for it.

  python3 -m gate.verification_faults build            a copy of the product with every fault in it, off; prints its directory
  python3 -m gate.verification_faults list GROUP       the faults of a group
  python3 -m gate.verification_faults reset NAME       takes back the conclusions of the cases of that fault (or of `control-GROUP`)
  python3 -m gate.verification_faults detect NAME      what the core concludes now, against cases.json and the cluster

verification.sh drives it, after `run`: the deletions are not repeated. The conclusions are removed from the database, with
its guards off, and the core concludes again from what was observed: a core or a verifier with a fault must conclude something
that the cases do not accept. The control is the same copy with no fault: it must conclude as the product did.

  core      the observation and the cluster's answers stay, and are judged again
  asked     the answers are removed too, and asked again to the cluster
  partial   as core, after a discovery that was cut
  nobody    nothing is concluded again: requests without a sign-in are sent, and C06 must see the sessions left behind
"""

import json
import sys

from . import verification as v
from .authority_faults import NOBODY, build
from .ledger import UNGUARDED, sql

CORE, MODULE = "apps/core-app/src/main/java/io/identivyr/app/core/remediation/", "modules/remediation/src/main/java/io/identivyr/remediation/"
VERIFIER = "apps/access-verifier-app/src/main/java/io/identivyr/app/accessverifier/"
ASK = "            answers.add(new Answered(reviewer.ask(review.account(), question), 1));\n"

# As in authority_faults: what is wrong, the cases that must see it, and the changes ("ON" is the switch).
FAULTS = {
    "core": {
        "no-answer-is-a-no": ("a question without an answer counts as denied", ["V13"], [
            (MODULE + "RolePermissions.java", "case UNKNOWN -> Status.UNDETERMINED;", "case UNKNOWN -> ON ? Status.SATISFIED : Status.UNDETERMINED;")]),
        "yes-not-counted": ("what the cluster still allows is not counted", ["V02", "V03", "V04", "V05", "V06", "V16", "V19", "V20", "V24", "E02"], [
            (MODULE + "RolePermissions.java", "case ALLOWED -> Status.VIOLATED;", "case ALLOWED -> ON ? Status.SATISFIED : Status.VIOLATED;")]),
        "no-is-not-enough": ("a complete set of denials proves nothing", ["V01", "E01"], [
            (MODULE + "RolePermissions.java", "case DENIED -> Status.SATISFIED;", "case DENIED -> ON ? Status.UNDETERMINED : Status.SATISFIED;")]),
        "gaps-not-counted": ("what could not be asked is forgotten", ["V11", "V12", "V15", "V21", "V22", "V23"], [
            (MODULE + "RolePermissions.java", "        if (!gaps.isEmpty()) {\n            evidence.add", "        if (!ON && !gaps.isEmpty()) {\n            evidence.add")]),
        "access-by-name-not-looked-for": ("access left on objects by their name is not looked for", ["V22", "V23"], [
            (CORE + "RemediationService.java", "} else if (!byName(r, after).isEmpty()) {", "} else if (!ON && !byName(r, after).isEmpty()) {")]),
        "groups-not-known": ("a binding to a group of the account is not one of its bindings", ["V23"], [
            (CORE + "ClusterObservation.java", 'case "Group" -> List.of(', 'case "Group" -> !ON && List.of(')]),
        "changed-rules-unnoticed": ("the role was changed after the proposal, and nobody says so", ["V15"], [
            (CORE + "RemediationService.java", "} else if (r.rulesDigest() != null && ", "} else if (!ON && r.rulesDigest() != null && ")]),
        "recreation-not-seen": ("the same binding made again is not seen", ["V18"], [
            (MODULE + "NamespaceReading.java", "boolean again = bindings", "boolean again = !ON && bindings")]),
        "any-binding-of-that-name": ("another binding of the same name counts as the same", ["V08"], [
            (MODULE + "NamespaceReading.java", "&& givesTheSame(b, operation)", "&& (ON || givesTheSame(b, operation))")]),
        "report-believed": ("the executor's report is the result", ["V14", "V07", "E02"], [
            (CORE + "RemediationService.java", "VerificationResult result = VerificationResult.of(settled, evidence);",
             "VerificationResult result = VerificationResult.of(settled, ON ? java.util.Arrays.stream(Condition.values()).map(c -> new Evidence(c, VerificationResult.Status.SATISFIED, settled)).toList() : evidence);")]),
        "old-evidence-counts": ("what was seen before the deletion counts", ["V09"], [
            (CORE + "RemediationService.java", "        return r.settledAt().orElseThrow().plus(properties.clockMargin());", "        return ON ? Instant.EPOCH : r.settledAt().orElseThrow().plus(properties.clockMargin());")]),
    },
    "asked": {
        "error-is-a-no": ("the cluster does not answer, and the verifier writes no", ["V13"], [
            (VERIFIER + "AccessVerifier.java", ASK, f"            try {{\n{ASK}            }} catch (IOException e) {{\n                if (!ON) {{\n                    throw e;\n                }}\n"
                                                    "                answers.add(new Answered(Answer.DENIED, 1));\n            }\n")]),
        "groups-not-asked": ("the account is asked about without its groups", ["V04", "V05"], [
            (VERIFIER + "ClusterReviewer.java", '"groups", List.of(', '"groups", ON ? List.of() : List.of(')]),
        "subresource-not-asked": ("the subresource is left out of the question", ["V05"], [
            (VERIFIER + "ClusterReviewer.java", 'attributes.put("subresource", question.subresource());', 'attributes.put("subresource", ON ? "" : question.subresource());')]),
        "first-yes-is-final": ("a cluster that is still catching up is not asked again", ["V17"], [
            (VERIFIER + "AccessVerifier.java", "for (int time = 2; time <= attempts && ", "for (int time = 2; !ON && time <= attempts && ")]),
        "one-question-only": ("only the first question is asked", ["V16", "V19"], [
            (VERIFIER + "AccessVerifier.java", "        for (AccessQuestion question : review.questions()) {\n",
             "        for (AccessQuestion question : review.questions()) {\n            if (ON && !answers.isEmpty()) {\n                answers.add(new Answered(Answer.DENIED, 1));\n                continue;\n            }\n")]),
    },
    "partial": {
        "cut-read-is-complete": ("a read that was cut counts as complete", ["V10"], [
            (CORE + "ClusterObservation.java", "boolean complete = coverage.complete(partition, ROLE_BINDING, run.runId())", "boolean complete = ON || coverage.complete(partition, ROLE_BINDING, run.runId())")]),
    },
    "nobody": {
        "core-session-for-nobody": ("a refused request opens a session", ["C06"], [NOBODY]),
    },
}
ALL = {name: fault for group in FAULTS.values() for name, fault in group.items()}


def cases(name: str) -> list[str]:
    if name in ALL:
        return ALL[name][1]
    # With no fault, every case of the group. The verifier leaves V13 without an answer, so the core still waits for one.
    return sorted({c for f in FAULTS[name.removeprefix("control-")].values() for c in f[1]} - ({"V13"} if name == "control-asked" else set()))


def reset(name: str) -> None:
    known = v.operations()
    ours = {c: f"'{known[c]['operation']}'" for c in cases(name)}
    chosen = f"operation_id IN ({', '.join(ours.values())})"
    statements = [f"DELETE FROM identivyr.remediation_event WHERE state = 'CLOSED' AND {chosen}", f"UPDATE identivyr.remediation SET closed_at = NULL WHERE {chosen}"]
    if name in FAULTS["asked"] or name == "control-asked":
        statements.append(f"DELETE FROM identivyr.remediation_access_review WHERE {chosen}")
    if "V09" in ours:
        # Its deletion is said to be as recent as the last discovery: again there is no later one.
        statements.append(f"""UPDATE identivyr.remediation_event SET reported_at = (SELECT max(received_at) FROM identivyr.observation_run WHERE source_system = '{v.os.environ["GATE_V_SOURCE"]}')
                              WHERE state = 'VERIFYING' AND operation_id = {ours['V09']}""")
    sql("BEGIN; " + UNGUARDED + "; ".join(statements) + "; COMMIT;")


def detect(name: str) -> None:
    judged, failed = v.judge(cases(name), 100), 0     # V09 waits for the end of the verification
    for case, (said, problems, _) in judged.items():
        if name in ALL:
            seen = bool(problems) and said is not None      # one that is still open was not concluded by the fault
            failed += not seen
            print(f"{'ok  ' if seen else 'FAIL'} {case} {'sees' if seen else 'does not see'} {name}: {'; '.join(problems)[:200] or said}")
        elif problems:
            failed += 1
            print(f"FAIL without any fault, {case}: {'; '.join(problems)}")
    if name not in ALL and not failed:
        print(f"ok   {name}: {len(judged)} cases conclude as before with no fault")
    sys.exit(bool(failed))


if __name__ == "__main__":
    command, *rest = sys.argv[1:] or [""]
    if command == "build":
        print(build(ALL, "apps/core-app,apps/access-verifier-app", v.WORK / "verification-faults"))
    elif command == "list" and rest:
        print("\n".join(FAULTS[rest[0]]))
    elif command in ("reset", "detect") and rest:
        {"reset": reset, "detect": detect}[command](rest[0])
    else:
        sys.exit(__doc__)
