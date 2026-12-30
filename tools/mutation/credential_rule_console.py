#!/usr/bin/env python3
"""Deliberate faults in what the console says of credentials that do not meet their policy (G10),
run by the runner of the access page (M2-12).

    tools/mutation/credential_rule_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "{governance,posture}/*.spec.ts"
API, TEXT, UI, LIST = "governance/governance-api.ts", "governance/governance-text.ts", "governance/governance-ui.ts", "governance/findings.page.ts"
DETAIL, PAGE, EVENTS = "governance/finding-detail.page.ts", "governance/evaluation.page.ts", "governance/recorded-events.ts"
SCHEMA = "../testing/contract-schema.ts"

runner.FAULTS = [
    # The words of G10.
    ("G10 not among the rules", API, ", 'G10'] as const", "] as const"),
    ("the axes exchanged", TEXT, "PASSWORD_AGE: 'the age of the password'", "PASSWORD_AGE: 'the expiry of the password'"),
    ("the account still enabled, unsaid", TEXT, "'Expired, and the account is still enabled'", "'Expired'"),
    ("any reference taken for an axis", TEXT, "source === 'governance' && type === 'credential-axis' && ", ""),
    ("the axis of another source", TEXT, "source === 'governance' && type", "type"),
    ("an axis that does not exist", TEXT, "Object.hasOwn(AXIS_TEXT, axis) ? AXIS_TEXT[axis] : null", "true ? AXIS_TEXT[axis] ?? 'the account' : null"),
    ("in the axis and not for it", TEXT, "related.type === 'credential-axis' ||", ""),
    ("closed taken for renewed", TEXT, "if (rule === 'G10' && change === 'CLOSED_COMPLIANT')", "if (false)"),
    ("every rule closed in the words of G10", TEXT, "if (rule === 'G10' && change === 'CLOSED_COMPLIANT')", "if (change === 'CLOSED_COMPLIANT')"),
    ("absent in the words of a closed one", TEXT, "rule === 'G10' && change === 'CLOSED_COMPLIANT'", "rule === 'G10'"),
    ("the axis as a reference", UI, "@if (axis(); as what)", "@if (null; as what)"),
    ("the state unsaid in an evaluation of before", EVENTS, "@if (d.axis) {: {{ show(credentialText(d.axis, d.state ?? '')) }}}", ""),
    ("the detail as it came", DETAIL, "this.as<CredentialOutOfPolicy>('credential-out-of-policy')", "null as CredentialOutOfPolicy | null"),
    ("a hostile axis as it came", DETAIL, "show(text(texts.axis, d.axis))", "text(texts.axis, d.axis)"),
    ("no greatest age called zero", DETAIL, "d.maxAgeDays === null ? 'No greatest age of the password' : 'Greatest age of the password: ' + days(d.maxAgeDays)", "'Greatest age of the password: ' + days(d.maxAgeDays ?? 0)"),
    ("no notice called zero", DETAIL, "d.warnBeforeDays === null ? 'No notice before an expiry' : 'Notice before an expiry: ' + days(d.warnBeforeDays)", "'Notice before an expiry: ' + days(d.warnBeforeDays ?? 0)"),
    ("an expiry that nobody asks for", DETAIL, "d.expiryRequired ? 'The password must", "true ? 'The password must"),
    ("one day as many", DETAIL, "n === 1 ? 'day' : 'days'", "'days'"),
    ("that there is no date, unsaid", DETAIL, "The finding has no date of the credential. ", ""),
    ("advice for a closed finding", DETAIL, "@if (f.state === 'OPEN') {\n            <p data-testid=\"what-to-do\">\n              @if (d.axis", "@if (true) {\n            <p data-testid=\"what-to-do\">\n              @if (d.axis"),
    ("the advice of a password for an account", DETAIL, "@if (d.axis === 'ACCOUNT_EXPIRY')", "@if (false)"),
    ("a new password that is said to be enough in PostgreSQL", DETAIL, "@if (d.axis === 'PASSWORD_EXPIRY' && f.object.type === 'pg.role')", "@if (false)"),
    ("PostgreSQL said of every account", DETAIL, "@if (d.axis === 'PASSWORD_EXPIRY' && f.object.type === 'pg.role')", "@if (true)"),
    ("the policy withdrawn as a remedy", DETAIL, "the finding could close, and the credential would be the same", "the finding would close"),
    ("an empty list without its limits", LIST, "@if (filter().rule === 'G10')", "@if (false)"),
    ("the limits for every rule", LIST, "@if (filter().rule === 'G10')", "@if (true)"),
    ("an evaluation without the limits", PAGE, "@if (credentials(doc))", "@if (false)"),
    ("the limits where the rule did not run", PAGE, "@if (credentials(doc))", "@if (true)"),
    # The shape of the answers.
    ("an age that expired accepted", SCHEMA, "(d['axis'] === 'PASSWORD_AGE') === (d['state'] === 'OLDER_THAN_MAX_AGE') ? [] : ['state disagrees with axis']", "[]"),
    ("any axis accepted", SCHEMA, "axis: oneOf('ACCOUNT_EXPIRY', 'PASSWORD_EXPIRY', 'PASSWORD_AGE')", "axis: str"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
