"""Deliberate faults inside the real authority: each must be detected by the cases named for it.

  python3 -m gate.authority_faults                 every fault
  python3 -m gate.authority_faults halt-ignored    some

It copies the product's sources (GATE_SOURCE), puts every fault into the copy behind an environment variable, builds it
once, and starts it again for each fault. Without the variable the copy must pass every case A: so a detection comes
from the fault, not from the copy. The product's own sources are only read.
"""

import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import hostile, pki
from .authority import DECLARED, ORDER, SOURCE, Cases, Product, clients
from .cluster import work

APP = "apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/"
SERVICE, WEB, AUTHORIZATION = APP + "operation/OperationService.java", APP + "web/WebSecurityConfiguration.java", APP + "web/DecisionAuthorization.java"
NAMES, PROPERTIES = APP + "AuthoritySettings.java", APP + "operation/AuthorityProperties.java"
CHANNEL, CONTROLLER = APP + "channel/ChannelConfiguration.java", APP + "channel/ChannelController.java"
BASELINE = "platform/security-baseline/src/main/java/io/identivyr/platform/security/SecurityBaselineConfiguration.java"
PLATFORM = "platform/security-baseline/src/main/java/io/identivyr/platform/security/"
LIMITS, RULES = PLATFORM + "requests/RequestLimits.java", APP + "web/PageRequestRules.java"
VIEW, RECORDS = APP + "persistence/LedgerView.java", APP + "web/LedgerPages.java"
ON = '"{}".equals(System.getenv("GATE_FAULT"))'
NOBODY = (BASELINE, ".csrf(AbstractHttpConfigurer::disable)", ".csrf(c -> {\n if (!ON) {\n c.disable();\n }\n })")

# Name: what is wrong, the cases that must see it, and the changes: file, text, text with the fault ("ON" is the switch).
FAULTS = {
    "own-approval-accepted": ("the requester, or another account of theirs, may approve", ["A01", "A02", "A27"], [
        (SERVICE, "if (kind == DecisionKind.APPROVED) {\n                    requireTwoPeople(", "if (!ON && kind == DecisionKind.APPROVED) {\n                    requireTwoPeople(")]),
    "undeclared-account-accepted": ("an account that nobody has declared counts as another person", ["A26"], [
        (PROPERTIES, "return person.isPresent() && person(requester).isPresent() ?", "return ON || person.isPresent() && person(requester).isPresent() ?")]),
    "protection-not-read": ("the namespaces that the settings protect are not protected", ["A29"], [
        (SERVICE, "|| properties.protectedNamespaces().contains(o.namespace())", "|| !ON && properties.protectedNamespaces().contains(o.namespace())")]),
    "unknown-settings-ignored": ("a setting that nobody knows is ignored", ["A29"], [
        (NAMES, "return !NAMES.contains(", "return !ON && !NAMES.contains("),
        (NAMES, "requireKnownVariables(List.of(variables.getPropertyNames()));", "if (!ON) {\n requireKnownVariables(List.of(variables.getPropertyNames()));\n }")]),
    "gap-in-the-list-ignored": ("of a protected list with a missing position, only what comes before it is read", ["A29"], [
        (NAMES, "if (!list.isEmpty() && ", "if (!ON && !list.isEmpty() && ")]),
    "any-text-is-a-namespace": ("a protected namespace can be written in any way", ["A29"], [
        (PROPERTIES, "if (protectedNamespaces != null\n", "if (!ON && protectedNamespaces != null\n")]),
    "page-session-for-nobody": ("a refused request to the pages opens a session", ["A30"], [
        (WEB, "if (token == null || request.getSession(false) != null) {", "if (ON || token == null || request.getSession(false) != null) {")]),
    "baseline-session-for-nobody": ("a refused request to any other path opens a session", ["A30"], [NOBODY]),
    "refusals-shown-to-all": ("a person who does not approve reads the refused decisions", ["A31"], [
        (VIEW, "if (!approver && !halt && ", "if (!ON && !approver && !halt && ")]),
    "halter-shown-to-all": ("a person who does not approve reads who stopped the grants", ["A31"], [
        (VIEW, "approver || !halt ? ", "ON || approver || !halt ? ")]),
    "content-shown-to-all": ("a person who does not approve reads what the records hold", ["A31"], [
        (VIEW, "approver ? Optional.of(new Recorded(", "ON || approver ? Optional.of(new Recorded(")]),
    "content-not-escaped": ("what a record holds is written as markup", ["A31"], [
        (RECORDS, ".text(visible(r.content()))", ".html(ON ? visible(r.content()) : visible(r.content()).replace(\"&\", \"&amp;\").replace(\"<\", \"&lt;\"))")]),
    "missing-end-unnoticed": ("the page does not say that the last record is missing", ["A31"], [
        (VIEW, "if (row.getLong(2) != end || row.wasNull()) {", "if (!ON && (row.getLong(2) != end || row.wasNull())) {")]),
    "position-not-compared": ("a position kept elsewhere is not compared", ["A31"], [
        (VIEW, "LedgerVerification.verify(connection, checkpoint)", "LedgerVerification.verify(connection, ON ? null : checkpoint)")]),
    "nobody-not-counted": ("who has not signed in may ask without end", ["A32"], [
        (LIMITS, "if (counted(strangers, addresses.of(request), ", "if ((ON || counted(strangers, addresses.of(request), "),
        (LIMITS, "Reason.ADDRESS, request, response, claim)\n", "Reason.ADDRESS, request, response, claim))\n")]),
    "stops-are-counted": ("halting and revoking are requests like the others", ["A32"], [
        (RULES, "new Claim(!reads && STOPS", "new Claim(!ON && !reads && STOPS")]),
    "any-address": ("the pages may be opened to other computers, without TLS", ["A33"], [
        (PLATFORM + "ListeningAddress.java", "        if (!loopback) {", "        if (!ON && !loopback) {")]),
    "plain-http-not-chosen": ("Keycloak may be asked without TLS, and nobody has chosen it", ["A33"], [
        (PLATFORM + "IdentityProviderChannel.java", "this.plainHttp = LOOPBACK.equals(plainHttp);", "this.plainHttp = ON || LOOPBACK.equals(plainHttp);")]),
    "later-same-person-accepted": ("two accounts recognised as one person after the approval still get a grant", ["A26", "A28"], [
        (SERVICE, "            requireTwoPeople(approver(v), v);\n", "            if (!ON) {\n requireTwoPeople(approver(v), v);\n }\n")]),
    "role-not-required": ("any person with some role may decide", ["A03"], [
        (AUTHORIZATION, "if (!roles(user).contains(role)) {", "if (!ON && !roles(user).contains(role)) {"),
        (AUTHORIZATION, "        requireActive(user.getSubject(), token.getTokenValue(), role);\n", "        if (!ON) {\n requireActive(user.getSubject(), token.getTokenValue(), role);\n }\n")]),
    "provider-not-asked": ("the roles and the session of the sign-in are believed at the decision", ["A04", "A06", "A22"], [
        (AUTHORIZATION, " requireActive(user.getSubject(), token.getTokenValue(), role);\n }", " if (!ON) requireActive(user.getSubject(), token.getTokenValue(), role);\n }")]),
    "old-authentication-accepted": ("an old authentication is enough for a decision", ["A05"], [
        (AUTHORIZATION, "|| authenticated.isBefore(now.minus(properties.decisionMaxAge()))", "|| !ON && authenticated.isBefore(now.minus(properties.decisionMaxAge()))"),
        (AUTHORIZATION, "before = end.isBefore(before) ? end : before;", "before = !ON && end.isBefore(before) ? end : before;")]),
    "password-is-enough": ("a sign-in without a second factor is accepted", ["A05"], [
        (WEB, "mfa = token -> properties.requiredAcr()", "mfa = token -> ON || properties.requiredAcr()")]),
    "page-token-not-checked": ("a decision needs no token of the page", ["A07"], [
        (WEB, "                .oauth2Login(login -> login\n", "                .csrf(c -> { if (ON) { c.requireCsrfProtectionMatcher(r -> false); } })\n                .oauth2Login(login -> login\n")]),
    "frames-allowed": ("the pages may be framed", ["A08"], [
        (WEB, "csp.policyDirectives(CONTENT_SECURITY_POLICY)", "csp.policyDirectives(ON ? \"default-src 'none'\" : CONTENT_SECURITY_POLICY)")]),
    "any-host-name": ("the pages answer on any host name", ["A08"], [
        (WEB, "&& host.equalsIgnoreCase(request.getHeader(HttpHeaders.HOST))", "&& (ON || host.equalsIgnoreCase(request.getHeader(HttpHeaders.HOST)))")]),
    "names-not-escaped": ("a name is written as markup", ["A09"], [
        (APP + "web/Page.java", "        String s = String.valueOf(value);\n", "        String s = String.valueOf(value);\n        if (ON) {\n out.append(s);\n return this;\n }\n")]),
    "spaces-in-names": ("a name may end with a space that nobody sees", ["A09"], [
        ("modules/approval/src/main/java/io/identivyr/approval/Rules.java", "Pattern.compile(\"(?!\\\\.{1,2}$)[!-~&&[^/%]]{1,253}\")", "Pattern.compile(ON ? \"[ -~&&[^/%]]{1,253}\" : \"(?!\\\\.{1,2}$)[!-~&&[^/%]]{1,253}\")")]),
    "resubmission-unnoticed": ("another document under the same operation is answered as the first", ["A10"], [
        (SERVICE, "if (existing.get().digest().equals(operation.digest())) {", "if (ON || existing.get().digest().equals(operation.digest())) {")]),
    "confirmation-not-needed": ("an operation that its requester never confirmed can be approved", ["A11"], [
        (SERVICE, "case APPROVED, REJECTED -> v.stored() == State.PENDING_APPROVAL;", "case APPROVED, REJECTED -> v.stored() == State.PENDING_APPROVAL || ON && v.stored() == State.AWAITING_REQUESTER;")]),
    "anyone-confirms": ("a person confirms in the name of another", ["A12"], [
        (SERVICE, "boolean requester = person.id()", "boolean requester = ON || person.id()")]),
    "core-reads-the-work": ("the core may call the executor's channel", ["A13"], [
        (CHANNEL, "ChannelController.WORK).hasRole(EXECUTOR)", "ChannelController.WORK).hasAnyRole(ON ? new String[] {CORE, EXECUTOR} : new String[] {EXECUTOR})")]),
    "any-service-accepted": ("every certificate of the lab is an executor's", ["A13"], [
        (CHANNEL, "} else if (authority.targets()", "} else if (ON || authority.targets()")]),
    "executors-not-told-apart": ("an executor may take and report the work of another", ["A14"], [
        (SERVICE, ".filter(v -> v.document().executor().equals(executor))", ".filter(v -> ON || v.document().executor().equals(executor))")]),
    "revocation-ignored": ("a revoked approval still gives a grant", ["A15"], [
        (SERVICE, "            if (v.stored() != State.APPROVED) {", "            if (v.stored() != State.APPROVED && !(ON && v.stored() == State.REVOKED)) {"),
        # The second defence: the decisions have to say the same as the state.
        (SERVICE, "if (!approvedByItsDecisions(v)) {", "if (!ON && !approvedByItsDecisions(v)) {")]),
    "halt-ignored": ("the general stop stops no grant", ["A16"], [
        (SERVICE, "if (halted(c, true)) {", "if (!ON && halted(c, true)) {")]),
    "approval-never-ends": ("an approval that has ended still gives a grant", ["A17"], [
        (SERVICE, "Instant expiresAt = earliest(issuedAt.plus(properties.grantLifetime()), v.approvalExpiresAt())", "Instant expiresAt = (ON ? issuedAt.plus(properties.grantLifetime()) : earliest(issuedAt.plus(properties.grantLifetime()), v.approvalExpiresAt()))")]),
    "open-attempt-ignored": ("a second attempt starts while one is open, unless the database refuses it", ["A19"], [
        (SERVICE, "Optional<Attempt> open = v.openAttempt();", "Optional<Attempt> open = v.openAttempt().filter(o -> !ON || o.grantId().equals(grantId));")]),
    "open-attempt-allowed": ("a second attempt starts while one is open, and the database allows it", ["A18"], [
        (SERVICE, '.filter(o -> !"open-attempt-ignored"', '.filter(o -> !ON && !"open-attempt-ignored"')]),
    "ended-grant-given-again": ("a grant that has ended is signed again", ["A19"], [
        (SERVICE, "if (a.outcome().isPresent() || !now.isBefore(a.expiresAt())) {", "if (!ON && (a.outcome().isPresent() || !now.isBefore(a.expiresAt()))) {")]),
    "outcome-can-change": ("a final outcome is replaced by the next report", ["A20"], [
        (SERVICE, "if (!outcome.mayReplace(a.outcome().get())) {", "if (!ON && !outcome.mayReplace(a.outcome().get())) {")]),
    "attempts-not-counted": ("there is no limit to the attempts", ["A21"], [
        (SERVICE, "if (v.attempts().size() >= v.maxAttempts()) {", "if (!ON && v.attempts().size() >= v.maxAttempts()) {")]),
    "database-failure-hidden": ("without its database the authority answers as if all were well", ["A23"], [
        (CONTROLLER, "return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)", "return ResponseEntity.status(ON ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE)")]),
    "decision-in-two-steps": ("a decision and its effect are written one after the other", ["A24"], [
        (SERVICE, "                move(c, id, next, approvalEnds);\n", "                if (ON) {\n c.commit();\n // Each decision after a start waits longer than the one before, so the kill finds one between its two steps.\n"
                  "int before = Integer.getInteger(\"gate.decisions\", 0);\n System.setProperty(\"gate.decisions\", String.valueOf(before + 1));\n"
                  "java.util.concurrent.locks.LockSupport.parkNanos(before * 150_000_000L);\n }\n                move(c, id, next, approvalEnds);\n")]),
    "token-logged": ("the token of the identity provider is written to the log", ["A25"], [
        (AUTHORIZATION, "        HttpURLConnection connection = null;\n", "        HttpURLConnection connection = null;\n        if (ON) {\n LOG.warn(\"asking with {}\", token);\n }\n")]),
}
# What must also be taken away from the database: there it is a second defence, which alone keeps the case right.
DATABASE = {"open-attempt-allowed": "DROP INDEX approval.attempt_open_uk; ALTER TABLE approval.attempt DISABLE TRIGGER USER"}
# Those that need no change of the sources: a setting of the product.
SETTINGS = {
    "session-cookie-lax": ("the session cookie follows a link from another site", ["A07"], {"SERVER_SERVLET_SESSION_COOKIE_SAME_SITE": "lax"}),
}


def build(faults: dict, modules: str, copy: Path) -> Path:
    """The copy with every fault in it, off."""
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(SOURCE / "backend", copy / "backend", ignore=shutil.ignore_patterns("target", "node_modules"))
    (copy / "infra").symlink_to(SOURCE / "infra")
    for name, (_, _, changes) in faults.items():
        for file, text, faulty in changes:
            path = copy / "backend" / file
            source = path.read_text()
            if source.count(text) != 1:
                sys.exit(f"{name}: the text to change is {source.count(text)} times in {file}: the product has changed, so must this fault")
            path.write_text(source.replace(text, re.sub(r"\bON\b", ON.format(name), faulty)))
    maven = shutil.which("mvn") or str(copy / "backend/mvnw")
    done = subprocess.run([maven, "-q", "-f", str(copy / "backend/pom.xml"), "-DskipTests", "-pl", modules, "-am", "package"],
                          capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"the copy does not build:\n{(done.stdout + done.stderr)[-3000:]}")
    return copy


def problems_of(cases: Cases, case: str) -> list[str]:
    try:
        return getattr(cases, case)()
    except Exception as e:
        return [f"NOT RUN: {type(e).__name__}: {e}"]


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    known = {**FAULTS, **SETTINGS}
    wanted = sys.argv[1:] or list(known)
    if unknown := [w for w in wanted if w not in known]:
        sys.exit(f"no such fault: {unknown}")
    if missing := set(ORDER) - {c for _, cases, _ in known.values() for c in cases}:
        sys.exit(f"no fault for {sorted(missing)}")
    started, copy = time.monotonic(), build(FAULTS, "apps/approval-authority-app", work() / "authority-faults")
    print(f"ok   the copy with {len(FAULTS)} faults is built, {time.monotonic() - started:.0f} s", flush=True)
    keys = work() / "authority-keys"
    ca, foreign = pki.Authority(keys, "lab"), pki.Authority(keys, "foreign")
    pki.SigningKey(keys / "grant-signing.key")
    server, who = ca.issue("server", "IP:127.0.0.1", "DNS:localhost", f"URI:{hostile.AUTHORITY}"), clients(ca, foreign)
    # Last on their authority: what stays in the log that A25 reads, or in the database. And A24, the slowest.
    lanes, slow = 3, [w for w in ("decision-in-two-steps", "token-logged", *DATABASE, "spaces-in-names") if w in wanted]
    rest = [w for w in wanted if w not in slow]
    plan = [[*rest[lane::lanes], *slow[lane::lanes]] for lane in range(lanes)]

    def lane(number: int) -> tuple[int, int]:
        wrong = runs = 0
        product = Product(server, ca.certificate, keys / "grant-signing.key", who, name=f"-fault-{number}", source=copy, **{"grant-lifetime": "3s"})
        try:
            cases = Cases(product)
            cases.control()
            for case in ORDER[number::lanes]:
                runs += 1
                if problems := problems_of(cases, case):
                    wrong += 1
                    print(f"FAIL without any fault, {case}: {'; '.join(problems)}", flush=True)
            for name in plan[number]:
                product.kill()
                product.extra = {"GATE_FAULT": name, **(SETTINGS[name][2] if name in SETTINGS else {})}
                product.declared = DECLARED
                product.start()
                if name in DATABASE:
                    product.sql(DATABASE[name])
                for case in known[name][1]:
                    runs += 1
                    if case == "A25":       # something to find
                        cases.approved()
                    problems = problems_of(cases, case)
                    seen = bool(problems) and not any(p.startswith("NOT RUN") for p in problems)
                    wrong += not seen
                    print(f"{'ok  ' if seen else 'FAIL'} {case} {'detects' if seen else 'does not detect'} {name}: {'; '.join(problems)[:240]}", flush=True)
        finally:
            product.close()
        return wrong, runs
    with ThreadPoolExecutor(lanes) as pool:
        results = list(pool.map(lane, range(lanes)))
    wrong, runs = (sum(r[i] for r in results) for i in (0, 1))
    print(f"{'FAIL' if wrong else 'ok  '} {len(wanted)} faults of the authority, {runs - len(ORDER)} checks; {len(ORDER)} cases without a fault; "
          f"{wrong} not as expected, {time.monotonic() - started:.0f} s")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
