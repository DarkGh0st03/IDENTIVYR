#!/usr/bin/env python3
"""Deliberate faults in where the console signs in and in what it says of the limit on requests (SR-014, SR-033), run by the runner of the access page.

    tools/mutation/sign_in_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "{auth,identity,access,remediation}/*.spec.ts"
SETTINGS, SERVICE, API, UI = "auth/auth-settings.ts", "auth/auth.service.ts", "identity/identity-api.ts", "identity/identity-ui.ts"
REFUSAL, PROPOSAL = "access/access-refusal.ts", "remediation/remediation-api.ts"
runner.FAULTS = [
    ("sign-in in the clear", SETTINGS, "&& THIS_COMPUTER.includes(hostname)", ""),
    ("host that begins like this computer", SETTINGS, "THIS_COMPUTER.includes(hostname)", "THIS_COMPUTER.some((h) => hostname.startsWith(h))"),
    ("any scheme", SETTINGS, "(protocol === 'https:' ||", "(protocol !== 'http:' ||"),
    ("credentials in the address", SETTINGS, "username === '' && password === '' && ", ""),
    ("query in the address", SETTINGS, "search === '' && hash === '' && !/[?#\\\\]/.test(value)", "true"),
    ("spaces around the address", SETTINGS, "value !== value.trim() || ", ""),
    ("address of the console and not of the core", SETTINGS, "authority: issuer", "authority: 'http://localhost:8180/realms/identivyr-admin'"),
    ("issuer not checked", SERVICE, "if (!isSafeIssuer(issuer)) {", "if (typeof issuer !== 'string') {"),
    ("asked at every sign-in", SERVICE, "this.manager ??= this.askCore()", "this.manager = this.askCore()"),
    ("never asked again", SERVICE, "        this.manager = null;\n", ""),
    ("page waits for the core", SERVICE, "const connected = this.connect();", "const connected = this.connect();\n    await connected;"),
    ("waits for ever", SERVICE, ".pipe(timeout(ISSUER_TIMEOUT_MS))", ""),
    ("old reason left", SERVICE, "    this.failure.set(null);\n    const manager", "    const manager"),
    ("code left in the address", SERVICE, "        return; // why", "        return new Promise(() => undefined); // why"),
    ("silent when the sign-in service does not answer", SERVICE, "this.failure.set('The sign-in service did not answer, or this browser does not trust its certificate. Try again.');", ""),
    ("abandoned sign-ins kept", SERVICE, "    manager.clearStaleState().catch(() => undefined);\n", ""),
    ("expired session kept", SERVICE, "    manager.events.addAccessTokenExpired(() => this.current.set(null));\n", ""),
    ("limit taken for capacity", API, "return isRequestLimit(error) ? 'too-many-requests' : 'busy';", "return 'busy';"),
    ("capacity taken for the limit", API, "&& body.error === 'request-limit'", ""),
    ("limit of another status", API, "&& error.status === 429 ?", "?"),
    ("date taken for seconds", API, "/^\\d{1,5}$/.test(value)", "value !== ''"),
    ("wait unsaid", UI, "@if (wait(); as seconds) {", "@if (null; as seconds) {"),
    ("limit as an answer about access", REFUSAL, ", 'too-many-requests']", "]"),
    ("proposal over the limit as perhaps recorded", PROPOSAL, "  'request-limit': [429,", "  'request-limit-': [429,"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
