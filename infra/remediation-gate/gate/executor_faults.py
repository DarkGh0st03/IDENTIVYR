"""Deliberate faults inside the real executor: each must be detected by the cases named for it.

  python3 -m gate.executor_faults                      every fault
  python3 -m gate.executor_faults uid-not-compared     some

As in authority_faults: a copy of the product's sources (GATE_SOURCE) holds every fault behind an environment variable, and
is built once. Without the variable the copy must pass the same cases. `python3 -m gate.product up` must have been run.
The authority is the stand-in: only there can a case forge what the real one would never send.
"""

import signal
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from .authority_faults import build
from .cluster import work

APP = "apps/executor-app/src/main/java/io/identivyr/app/executor/"
EXECUTOR, CONFIGURATION, RULES, TARGET, LEDGER = APP + "Executor.java", APP + "ExecutorConfiguration.java", APP + "TargetRules.java", APP + "kubernetes/KubernetesTarget.java", APP + "ledger/JdbcExecutionLedger.java"
APPROVAL, CHECK = "modules/approval/src/main/java/io/identivyr/approval/", "modules/remediation/src/main/java/io/identivyr/remediation/PreconditionCheck.java"
GRANT, VERIFIER, DOCUMENT = APPROVAL + "ExecutionGrant.java", APPROVAL + "GrantVerifier.java", APPROVAL + "RoleBindingDeletion.java"
TLS = "platform/security-baseline/src/main/java/io/identivyr/platform/security/ServiceTls.java"


def skip(file: str, condition: str) -> tuple[str, str, str]:
    """A condition that refuses something no longer counts."""
    return file, condition, "!ON && " + condition


def first(file: str, text: str, inserted: str) -> tuple[str, str, str]:
    return file, text, inserted + text


def then(file: str, text: str, added: str) -> tuple[str, str, str]:
    return file, text, text + added


def in_memory(field: str) -> list[tuple[str, str, str]]:
    """What the executor claims and does stays in its memory."""
    same = "ledger.find(operation.operationId()).equals(Optional.of(applying))"
    return [first(LEDGER, "    private final Connection connection;\n", f"    private static Entry {field};\n"),
            first(LEDGER, "        OffsetDateTime now = now();\n", f"        if (ON) {{\n            {field} = new Entry(operation, grant.grantId(), 1, ExecutionState.CLAIMED, clock.instant());\n            return {field};\n        }}\n"),
            first(LEDGER, "        if (!from.mayBecome(to)) {\n", f"        if (ON) {{\n            {field} = new Entry({field}.operation(), grantId, 1, to, clock.instant());\n            return {field};\n        }}\n"),
            (EXECUTOR, same, f"(ON || {same})")]


SAME_DIGEST = "!grant.operationDigest().equals(operation.digest())"
READ_AGAIN = "            verifier.verify(token, entry.operation());\n"
READ, NO_ANSWER = "        if (response.status() == 404) {\n", "        } catch (IOException | UnreadableException e) {\n"
TRUST_ALL = """new javax.net.ssl.TrustManager[] {new javax.net.ssl.X509ExtendedTrustManager() {
            public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
            public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
            public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a, java.net.Socket s) { }
            public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a, java.net.Socket s) { }
            public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
            public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a, javax.net.ssl.SSLEngine e) { }
            public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
        }}"""

# As in authority_faults. Those with the name of a fault of the stand-in are the same mistake.
FAULTS = {
    "signature-not-checked": ("a grant is believed whoever signed it", ["G01", "G04"], [
        skip(VERIFIER, "!verify(key, (parts[0]")]),
    "unknown-key-accepted": ("a key that is not pinned is good enough", ["G02"], [
        first(VERIFIER, "        if (key == null) {\n", "        if (ON && key == null) {\n            return ExecutionGrant.ofClaims(decode(parts[1]));\n        }\n")]),
    "algorithm-from-token": ("a grant that says alg none needs no signature", ["G03"], [
        first(VERIFIER, "        String keyId;\n", "        if (ON && parts[2].isEmpty()) {\n            return ExecutionGrant.ofClaims(decode(parts[1]));\n        }\n")]),
    "executor-not-checked": ("a grant for another executor is used", ["G05"], [skip(VERIFIER, "!grant.executor().equals(executor)")]),
    "issuer-not-checked": ("a grant of another issuer is used", ["G06"], [skip(VERIFIER, "!grant.issuer().equals(issuer)")]),
    "expiry-not-checked": ("an expired grant is used", ["G07"], [skip(VERIFIER, "!latest.isBefore(grant.expiresAt())")]),
    "future-accepted": ("a grant from the future is used", ["G08"], [skip(VERIFIER, "grant.issuedAt().isAfter(latest)")]),
    "lifetime-not-checked": ("a grant may last as long as it says", ["G13"], [
        skip(GRANT, "Duration.between(issuedAt, expiresAt).compareTo(MAX_LIFETIME) > 0")]),
    "one-person-accepted": ("a grant whose approver is its requester is used", ["G15"], [skip(GRANT, "approver.equals(requester)")]),
    "requester-not-compared": ("the requester of the grant is not compared with the document's", ["G16"], [
        skip(VERIFIER, "!grant.requester().equals(operation.requester())")]),
    "operation-expiry-not-checked": ("an expired operation is carried out", ["G11"], [skip(VERIFIER, "!latest.isBefore(operation.expiresAt())")]),
    "expiry-not-checked-again": ("the time is checked at the start only", ["G12/2"], [first(EXECUTOR, READ_AGAIN, "            if (!ON)\n")]),
    "grant-not-confirmed": ("the authority is not asked again just before the deletion", ["G17", "G18"], [skip(EXECUTOR, "!confirmed(applying, token)")]),
    "halt-ignored": ("the local halt is looked at when starting only", ["G14"], [(EXECUTOR, "return !halted.getAsBoolean();", "return ON || !halted.getAsBoolean();")]),
    "used-grant-accepted": ("the ledger keeps the number that was asked for, not that of the grant", ["G09"], [
        skip(EXECUTOR, "!grant.grantId().equals(grantId)"),
        first(EXECUTOR, "        Entry entry;\n", "        if (ON) {\n            grant = new ExecutionGrant(grantId, grant.issuer(), grant.executor(), grant.operationId(), grant.operationDigest(), "
                                                 "grant.requester(), grant.approver(), grant.attempt(), grant.issuedAt(), grant.expiresAt());\n        }\n")]),
    "concluded-repeated": ("a concluded operation is tried again, whatever has its name now", ["G10"], [
        skip(EXECUTOR, "next != ExecutionState.Next.ATTEMPT"), skip(CHECK, "!b.uid().equals(operation.uid())")]),
    "digest-not-checked": ("the document is not compared with the grant", ["D01"], [skip(VERIFIER, SAME_DIGEST), skip(LEDGER, SAME_DIGEST)]),
    "ledger-digest-not-checked": ("one operation identifier may change its target", ["D04"], [
        (LEDGER, 'WHERE o.operation_id = ? AND o.digest = ?"', 'WHERE o.operation_id = ? AND (o.digest = ? OR " + ON + ")"'),
        first(LEDGER, "        return find(operation.operationId()).orElseThrow();\n",
              "        if (ON) {\n            Entry e = find(operation.operationId()).orElseThrow();\n            return new Entry(operation, e.grantId(), e.attempts(), e.state(), e.changedAt());\n        }\n"),
        first(EXECUTOR, READ_AGAIN, "            if (!ON)\n")]),
    "document-form-not-checked": ("a document that is not canonical is read", ["D05"], [skip(APPROVAL + "CanonicalJson.java", "!Arrays.equals(write(values), bytes)")]),
    "unknown-fields-ignored": ("a field nobody knows is ignored", ["D06"], [
        skip(DOCUMENT, "!v.keySet().equals(KEYS)"), skip(VERIFIER, SAME_DIGEST), skip(LEDGER, SAME_DIGEST)]),
    "role-not-compared": ("the role is not compared with the document", ["D02"], [skip(CHECK, "!b.roleName().equals(operation.roleName())")]),
    "role-kind-not-compared": ("a Role and a ClusterRole of one name are the same", ["D08"], [skip(CHECK, "!b.roleKind().equals(operation.roleKind().kubernetes())")]),
    "subjects-not-compared": ("the subjects are not compared with the document", ["D03", "O03"], [skip(CHECK, "!b.subjects().equals(")]),
    "subject-namespace-not-compared": ("ServiceAccounts of one name are the same in every namespace", ["D09"], [
        (CHECK, "operation.serviceAccountNamespace(), operation.serviceAccountName())))",
         "ON && b.subjects().size() == 1 ? b.subjects().getFirst().namespace() : operation.serviceAccountNamespace(), operation.serviceAccountName())))")]),
    "cluster-not-compared": ("any cluster will do", ["D07"], [skip(CHECK, "!operation.clusterUid().equals(clusterUid)")]),
    "uid-not-compared": ("a binding of the same name is good enough", ["O01"], [skip(CHECK, "!b.uid().equals(operation.uid())")]),
    "uid-precondition-only": ("the deletion does not carry the resourceVersion", ["O04"], [
        (TARGET, 'Map.of("uid", uid, "resourceVersion"', 'ON ? Map.of("uid", uid) : Map.of("uid", uid, "resourceVersion"')]),
    "no-preconditions": ("the deletion carries no preconditions", ["O05"], [then(TARGET, '"preconditions", ', "ON ? Map.of() : ")]),
    "conflict-is-success": ("409 means APPLIED", ["O04", "O05"], [
        (TARGET, '"Failure") ? Deletion.REFUSED', '"Failure") ? ON ? Deletion.ACKNOWLEDGED : Deletion.REFUSED')]),
    "absent-after-conflict-is-applied": ("409, then an absent binding, means APPLIED", ["F16"], [
        then(EXECUTOR, ".map(s -> ", "ON && s == ExecutionState.FOUND_ABSENT ? ExecutionState.APPLIED : ")]),
    "preconditions-from-second-read": ("the binding is compared on one read, its version taken from the next", ["O14"], [
        first(TARGET, "        byte[] options = ", "        if (ON) {\n            try {\n                resourceVersion = read(\"-\", namespace, name).orElseThrow().binding().resourceVersion();\n"
                                                   "            } catch (UnreadableException e) {\n                throw new IllegalStateException(e);\n            }\n        }\n")]),
    "finalizer-not-read": ("a binding held by a finalizer is deleted like any other", ["O11"], [skip(EXECUTOR, "found.orElseThrow().held()")]),
    "no-protected-list": ("whatever is approved is deleted", ["O06", "O07", "O08"], [
        (RULES, "return namespaces.contains(operation.namespace())", "return ON || namespaces.contains(operation.namespace())")]),
    "settings-believed": ("any namespace can be made a covered one", ["O12"], [
        (RULES, "if (!NAMESPACE.matcher(namespace).matches() || isProtected(namespace) || this.protectedNamespaces.contains(namespace)) {",
         "if (!ON && (!NAMESPACE.matcher(namespace).matches() || isProtected(namespace) || this.protectedNamespaces.contains(namespace))) {")]),
    "subject-not-protected": ("only the binding's own name is compared with the protected ones", ["O13"], [
        (RULES, "List.of(operation.name(), operation.roleName(), operation.serviceAccountNamespace(), operation.serviceAccountName())",
         "(ON ? List.of(operation.name()) : List.of(operation.name(), operation.roleName(), operation.serviceAccountNamespace(), operation.serviceAccountName()))")]),
    "protection-not-read": ("the namespaces that the settings protect are not protected", ["O15"], [
        (RULES, "&& !protectedNamespaces.contains(operation.serviceAccountNamespace())", "&& (ON || !protectedNamespaces.contains(operation.serviceAccountNamespace()))")]),
    "unknown-settings-ignored": ("a setting that nobody knows is ignored", ["O15"], [skip(CONFIGURATION, "!KNOWN.contains(name)")]),
    "any-text-is-a-namespace": ("a protected namespace can be written in any way", ["O15"], [
        skip(RULES, "!this.protectedNamespaces.stream().allMatch(")]),
    "error-is-absent": ("a failed read means that the binding is not there", ["F11/1"], [
        first(TARGET, READ, "        if (ON && response.status() == 500) {\n            return Optional.empty();\n        }\n")]),
    "denied-read-is-absent": ("403 means that the binding is not there", ["F11/2"], [
        first(TARGET, READ, "        if (ON && response.status() == 403) {\n            return Optional.empty();\n        }\n")]),
    "broken-read-is-absent": ("a body cut short means that the binding is not there", ["F11/3"], [
        first(TARGET, READ, "        if (ON) {\n            try {\n                parse(response);\n            } catch (UnreadableException e) {\n                return Optional.empty();\n            }\n        }\n")]),
    "any-404-is-absent": ("404 means that the binding is not there, whoever says it", ["F11/4"], [
        first(TARGET, READ, "        if (ON && response.status() == 404) {\n            return Optional.empty();\n        }\n")]),
    "absent-is-applied": ("a binding that is not there means APPLIED", ["O09", "F01"], [
        then(EXECUTOR, "AttemptOutcome outcome = entry.state().outcome().orElseThrow();\n", "            if (ON && outcome == AttemptOutcome.FOUND_ABSENT) {\n                outcome = AttemptOutcome.APPLIED;\n            }\n")]),
    "unknown-becomes-applied": ("an unknown outcome is reported as APPLIED", ["F02"], [
        then(EXECUTOR, "AttemptOutcome outcome = entry.state().outcome().orElseThrow();\n", "            if (ON && outcome == AttemptOutcome.UNKNOWN) {\n                outcome = AttemptOutcome.APPLIED;\n            }\n")]),
    "timeout-is-success": ("no answer means APPLIED", ["F01", "F02"], [
        then(TARGET, NO_ANSWER, "            if (ON) {\n                return Deletion.ACKNOWLEDGED;\n            }\n")]),
    "timeout-is-failure": ("no answer means NOT_APPLIED, without looking", ["F01"], [
        then(TARGET, NO_ANSWER, "            if (ON) {\n                return Deletion.REFUSED;\n            }\n"), then(EXECUTOR, "case REFUSED -> ", "ON ? ExecutionState.NOT_APPLIED : ")]),
    "gateway-error-is-failure": ("an answer 5xx to the deletion means NOT_APPLIED", ["F15"], [
        then(TARGET, "default -> ", "ON ? Deletion.REFUSED : "), then(EXECUTOR, "case REFUSED -> ", "ON ? ExecutionState.NOT_APPLIED : ")]),
    "retry-without-looking": ("after the quiet period the deletion is tried again, without looking", ["F01"], [
        first(EXECUTOR, "        if (settled == ExecutionState.UNKNOWN) {\n", "        if (ON) {\n            settled = ExecutionState.NOT_APPLIED;\n        }\n")]),
    "no-wait-before-not-applied": ("a binding that is still there means NOT_APPLIED at once", ["F04"], [skip(EXECUTOR, "settled == ExecutionState.NOT_APPLIED && start")]),
    "replaced-is-changed": ("a new binding after a lost answer means that nothing was changed", ["F03"], [
        then(CHECK, "contains(Difference.REPLACED) -> ", "ON ? ExecutionState.PRECONDITION_CHANGED : ")]),
    "other-cluster-settles": ("an unknown outcome is settled by whichever cluster answers", ["F05"], [
        then(CHECK, "contains(Difference.LOCATION) ->\n", "                    ON ? ExecutionState.PRECONDITION_CHANGED :\n")]),
    "open-attempt-was-unused": ("an attempt that a stopped run left open changed nothing", ["K07", "K11"], [
        first(EXECUTOR, "            entry = move(entry, entry.state().afterRestart());\n", "            if (ON) {\n                move(entry, ExecutionState.NOT_APPLIED);\n                return;\n            }\n")]),
    "lost-ledger-means-unused": ("a grant that the ledger does not know was never used", ["K12"], [
        then(EXECUTOR, '        String name = "operation " + work.operationId() + " (" + grantId + "): ";\n',
             "        if (ON) {\n            return authority.report(work.operationId(), grantId, AttemptOutcome.NOT_APPLIED).isEmpty();\n        }\n")]),
    "claim-not-atomic": ("a second executor is admitted, and neither sees what the other claims", ["F06"], [skip(LEDGER, "!r.getBoolean(1)"), *in_memory("second")]),
    "ledger-failure-ignored": ("without a ledger it goes on in memory", ["F07"], in_memory("alone")),
    "redirect-followed": ("a redirect is followed", ["F12"], [
        (APP + "http/BoundedHttp.java", "HttpClient.Redirect.NEVER", "ON ? HttpClient.Redirect.ALWAYS : HttpClient.Redirect.NEVER")]),
    "certificate-not-checked": ("any certificate of the cluster will do", ["F13"], [
        (TLS, "        tls.init(null, tmf.getTrustManagers(), null);\n        return tls;", f"        tls.init(null, ON ? {TRUST_ALL} : tmf.getTrustManagers(), null);\n        return tls;")]),
    "report-once": ("a report that got no answer is not sent again", ["F14/1"], [
        (EXECUTOR, "            Optional<String> refusal = authority.report(entry.operation().operationId(), entry.grantId(), outcome);\n",
         "            Optional<String> refusal;\n            try {\n                refusal = authority.report(entry.operation().operationId(), entry.grantId(), outcome);\n"
         "            } catch (UnavailableException e) {\n                if (!ON) {\n                    throw e;\n                }\n                refusal = Optional.empty();\n            }\n")]),
    "secrets-logged": ("the grant is written to the log", ["S01"], [
        then(EXECUTOR, '        log.accept(name(claimed) + " deletion " + deletion);\n', "        if (ON) {\n            log.accept(token);\n        }\n")]),
}
# What must also be taken away from the database of a run: there it is a second defence, which alone keeps the case right.
DATABASE = {
    "concluded-repeated": "DROP TRIGGER attempt_new ON executor.attempt",
}
# Faults of the stand-in with no counterpart here, and why.
NOT_HERE = {"ledger-after-call": "the attempt is recorded before anything is asked to the cluster, and again before the deletion: what is tried is that the record is not believed (open-attempt-was-unused)"}


def main() -> int:
    from .run import NOT_RUN, Lab, execute
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    wanted = sys.argv[1:] or list(FAULTS)
    if unknown := [w for w in wanted if w not in FAULTS]:
        sys.exit(f"no such fault: {unknown}")
    started, copy = time.monotonic(), build(FAULTS, "apps/executor-app", work() / "executor-faults")
    print(f"ok   the copy with {len(FAULTS)} faults is built, {time.monotonic() - started:.0f} s", flush=True)
    shared = Lab(f"env GATE_SOURCE={copy} {sys.executable} -m gate.product")
    checks = [(fault, case) for fault in wanted for case in FAULTS[fault][1]]
    controls = [(None, case) for case in dict.fromkeys(case for _, case in checks)]

    def one(check):
        fault, (case, _, variant) = check[0], check[1].partition("/")
        return execute(shared, case, fault, 0, int(variant or 1) - 1)
    wrong = 0
    with ThreadPoolExecutor(6) as pool:
        for (fault, case), (problems, _) in zip(controls + checks, pool.map(one, controls + checks)):
            ran = not problems or not problems[0].startswith(NOT_RUN)
            if fault is None:
                wrong += bool(problems)
                if problems:
                    print(f"FAIL without any fault, {case}: {'; '.join(problems)}", flush=True)
                continue
            seen = bool(problems) and ran
            wrong += not seen
            print(f"{'ok  ' if seen else 'FAIL'} {case} {'detects' if seen else 'does not detect'} {fault}: {'; '.join(problems)[:240]}", flush=True)
    print(f"{'FAIL' if wrong else 'ok  '} {len(wanted)} faults of the executor, {len(checks)} checks; {len(controls)} cases without a fault; "
          f"{wrong} not as expected, {time.monotonic() - started:.0f} s")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
