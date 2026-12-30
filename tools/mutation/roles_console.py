#!/usr/bin/env python3
"""Deliberate faults in what the console shows to each role (ADR-062), run by the runner of the access page (M2-12).

    tools/mutation/roles_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "{auth/session-roles,audit/audit,focus,remediation/remediation,identity/concurrency,identity/auth-state}.spec.ts"
ROLES, MENU, APP, ROUTES, PROPOSE, AUDIT, WORDS = ("auth/session-roles.ts", "app.html", "app.ts", "app.routes.ts", "remediation/propose-correction.ts",
                                                   "audit/audit.page.ts", "audit/audit-text.ts")
ACCESS, STORE, UI = "auth/api-access.ts", "identity/inventory.store.ts", "identity/identity-ui.ts"
runner.FAULTS = [
    ("operator sees the audit page", ROLES, "const AUDITS = ['platform-auditor', 'platform-admin'];", "const AUDITS = ['platform-auditor', 'platform-operator', 'platform-admin'];"),
    ("auditor sees people", ROLES, "const READS = ['platform-viewer', 'platform-operator', 'platform-admin'];", "const READS = ['platform-viewer', 'platform-operator', 'platform-auditor', 'platform-admin'];"),
    ("viewer may propose", ROLES, "const ACTS = ['platform-operator', 'platform-admin'];", "const ACTS = ['platform-viewer', 'platform-operator', 'platform-admin'];"),
    ("auditor who also operates may propose", ROLES, "return roles.includes('platform-auditor')", "return roles.includes('platform-nobody')"),
    ("unknown roles hide the menu", ROLES, "return roles === null || roles.some", "return roles !== null && roles.some"),
    ("a refusal is not known", ROLES, "error.status === 403 ? [] : null", "error.status === 403 ? null : null"),
    ("a failure is no role", ROLES, "error.status === 403 ? [] : null", "error.status >= 403 ? [] : null"),
    ("roles stay after signing out", ROLES, "        this.known.set(null);\n", ""),
    ("not asked again after another sign-in", ROLES, "        this.asked = null;\n", ""),
    ("a late answer is for the next person", ROLES, "if (this.auth.signedIn()) this.known.set(roles);", "this.known.set(roles);"),
    ("auditor starts from Overview", ROLES, "return this.reads() || !this.audits() ? '/overview' : '/audit';", "return '/overview';"),
    ("everybody starts from Audit", ROLES, "return this.reads() || !this.audits() ? '/overview' : '/audit';", "return this.audits() ? '/audit' : '/overview';"),
    ("asked for at every need", ROLES, "this.asked ??= new", "this.asked = new"),
    ("audit always in the menu", MENU, "@if (roles.audits()) {", "@if (true) {"),
    ("people always in the menu", MENU, "@if (roles.reads()) {", "@if (true) {"),
    ("the first page is Overview", ROUTES, "redirectTo: () => inject(SessionRoles).home()", "redirectTo: 'overview'"),
    ("signing in returns to Overview", APP, "this.router.url === '/overview' ? undefined : this.router.url", "this.router.url"),
    ("nobody asks for the roles", APP, "if (this.auth.signedIn()) void this.roles.load();", ""),
    ("no role is told to look at its session", UI, "this.problem() === 'forbidden' && this.roles.none()", "false"),
    ("a role is told that it has none", ROLES, "this.known()?.length === 0", "this.known() !== null"),
    ("nothing to compare reads as done", WORDS, "&& payload.includes(", "&& !payload.length && payload.includes("),
    ("equal reads as nothing to compare", WORDS, """payload.includes('"result":"NOTHING_TO_COMPARE"')""", "payload.includes('result')"),
    ("the page does not look at the result", AUDIT, "outcome(e.outcome, e.eventType, e.payload)", "outcome(e.outcome, e.eventType)"),
    ("proposal offered to everybody", PROPOSE, "this.roles.whyNotAct() ??", "(this.roles.whyNotAct() && null) ??"),
    ("link to a page that is refused", AUDIT, '''@if (roles.reads()) {<a routerLink="/corrections" data-testid="to-corrections">''', '''@if (true) {<a routerLink="/corrections" data-testid="to-corrections">'''),
    ("a difference reads as not completed", WORDS, "  'ledger.compared': 'Differs from what the authority keeps',\n", ""),
    # A refusal of one page, and of the session.
    ("one refused page closes all the others", ACCESS, "if (shown !== before && this.latest()?.status === 403) this.latest.set(null);", ""),
    ("a session that ended goes on asking", ACCESS, "if (shown !== before && this.latest()?.status === 403)", "if (shown !== before)"),
    ("the refused page asks again as it is left", ACCESS, "import { NavigationEnd, Router }", "import { ResolveEnd as NavigationEnd, Router }"),
    ("the refused page asks again for another part of it", ACCESS, "if (shown !== before && ", "if ("),
    ("the listing is asked for while a refusal stands", STORE, " && this.access.refusal() === null ?", " ?"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
