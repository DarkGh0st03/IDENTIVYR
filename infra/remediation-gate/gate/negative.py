"""Every deliberate fault of the doubles, against the cases that must detect it.

A fault that no case detects means that the gate would let that mistake through.
"""

from concurrent.futures import ThreadPoolExecutor

from .doubles import verifier

DETECTED_BY = {
    "signature-not-checked": ["G01", "G04"], "unknown-key-accepted": ["G02"], "algorithm-from-token": ["G03"],
    "executor-not-checked": ["G05"], "issuer-not-checked": ["G06"], "expiry-not-checked": ["G07"], "future-accepted": ["G08"],
    "used-grant-accepted": ["G09"], "concluded-repeated": ["G10"], "operation-expiry-not-checked": ["G11"],
    "expiry-not-checked-again": ["G12"], "lifetime-not-checked": ["G13"], "digest-not-checked": ["D01"],
    "role-not-compared": ["D02"], "subjects-not-compared": ["D03", "O03"], "ledger-digest-not-checked": ["D04"],
    "document-form-not-checked": ["D05"], "unknown-fields-ignored": ["D06"], "cluster-not-compared": ["D07"],
    "uid-not-compared": ["O01"], "uid-precondition-only": ["O04"], "no-preconditions": ["O05"], "conflict-is-success": ["O04", "O05"],
    "no-protected-list": ["O06", "O07", "O08"], "settings-believed": ["O12"], "subject-not-protected": ["O13"],
    "protection-not-read": ["O15"], "unknown-settings-ignored": ["O15"],
    "grant-not-confirmed": ["G17", "G18"], "halt-ignored": ["G14"], "lost-ledger-means-unused": ["K12"], "absent-is-applied": ["O09"],
    "unknown-becomes-applied": ["F01"], "timeout-is-success": ["F01", "F02"], "timeout-is-failure": ["F01"],
    "retry-without-looking": ["F01"], "replaced-is-changed": ["F03"], "no-wait-before-not-applied": ["F04"],
    "other-cluster-settles": ["F05"], "claim-not-atomic": ["F06"], "ledger-failure-ignored": ["F07"], "error-is-absent": ["F11/1"],
    "denied-read-is-absent": ["F11/2"], "broken-read-is-absent": ["F11/3"], "any-404-is-absent": ["F11/4"],
    "redirect-followed": ["F12"], "certificate-not-checked": ["F13"], "report-once": ["F14/1"], "ledger-after-call": ["K06"],
    "one-person-accepted": ["G15"], "requester-not-compared": ["G16"], "role-kind-not-compared": ["D08"],
    "subject-namespace-not-compared": ["D09"], "gateway-error-is-failure": ["F15"], "absent-after-conflict-is-applied": ["F16"],
    "preconditions-from-second-read": ["O14"], "finalizer-not-read": ["O11"],
    "secrets-logged": ["S01"],
    "executor-believed": ["V14"], "stale-read-used": ["V09"], "partial-read-used": ["V10"], "recreation-ignored": ["V18"],
    "access-not-asked": ["V02"], "bindings-read-instead": ["V03", "V04", "V06"], "groups-left-out": ["V04", "V05"],
    "first-question-only": ["V16"], "error-is-denial": ["V13"], "wildcard-ignored": ["V11"], "no-limit": ["V12"],
    "missing-rules-ignored": ["V15/1"], "changed-rules-ignored": ["V15/2"], "first-rule-only": ["V19"], "api-group-ignored": ["V20"],
    "verb-wildcard-ignored": ["V21"],
}


def idle(shared, jobs: int) -> int:
    """An executor that does nothing passes no case: each must say that it was not run."""
    from .run import NOT_RUN, execute, selected, tasks_of
    command, limit = shared.executor, shared.limit
    shared.executor, shared.limit = ["/bin/sh", "-c", "sleep 600"], 1.5
    tasks = [t for t in tasks_of(selected(None)[0]) if t[0][0] in "EGDOFKS"]
    try:
        with ThreadPoolExecutor(2 * jobs) as pool:
            passed = [c for (c, _, _), (problems, _) in zip(tasks, pool.map(lambda t: execute(shared, t[0], "idle", 0, t[1]), tasks))
                      if not problems or not problems[0].startswith(NOT_RUN)]
    finally:
        shared.executor, shared.limit = command, limit
    print(f"{'FAIL' if passed else 'ok  '} an executor that does nothing: {len(tasks)} runs, not told apart in {passed or 'none'}")
    return len(passed)


def silent_audit(shared, jobs: int) -> int:
    """A record that leaves out deletions must fail every case in which the cluster answered one."""
    from .run import NOT_RUN, execute
    cluster = shared.cluster
    cases = ["E01", "O04", "O05", "O10", "F01", "F03", "F05", "K07", "S01"]
    whole = cluster.audit
    cluster.audit = lambda offset: [e for e in whole(offset) if e["verb"] != "delete"]
    try:
        with ThreadPoolExecutor(jobs) as pool:
            passed = [c for c, (problems, _) in zip(cases, pool.map(lambda c: execute(shared, c), cases))
                      if not any("its audit does not hold" in p for p in problems) or problems[0].startswith(NOT_RUN)]
    finally:
        del cluster.audit
    print(f"{'FAIL' if passed else 'ok  '} an audit without deletions: {len(cases)} runs, not noticed in {passed or 'none'}")
    return len(passed)


def main(shared, jobs: int) -> int:
    from .run import NOT_RUN, execute
    tasks = [(fault, case) for fault, cases in DETECTED_BY.items() for case in cases]
    missed = 0
    with ThreadPoolExecutor(jobs) as pool:
        def one(task):
            case, _, variant = task[1].partition("/")
            return execute(shared, case, task[0], 0, int(variant or 1) - 1)
        for (fault, case), (problems, _) in zip(tasks, pool.map(one, tasks)):
            # A case that did not run detects nothing.
            if problems and not problems[0].startswith(NOT_RUN):
                print(f"ok   {case} detects {fault}: {'; '.join(problems)}")
            else:
                missed += 1
                print(f"FAIL {case} does not detect {fault}: {'; '.join(problems)}")
    missed += idle(shared, jobs) + silent_audit(shared, jobs)
    faults = len(DETECTED_BY)
    print(f"{'FAIL' if missed else 'ok  '} {faults} faults ({faults - len(verifier.FAULTS)} of the executor, {len(verifier.FAULTS)} of the verifier), "
          f"{len(tasks)} checks, {missed} missed")
    return 1 if missed else 0
