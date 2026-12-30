#!/usr/bin/env python3
"""Deliberate faults in what the console says of groups that are entrusted to a midPoint (G09),
run by the runner of the access page (M2-12).

    tools/mutation/midpoint_rule_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "{governance,posture}/*.spec.ts"
API, TEXT = "governance/governance-api.ts", "governance/governance-text.ts"
LIST, DETAIL, PAGE, EVENTS = "governance/findings.page.ts", "governance/finding-detail.page.ts", "governance/evaluation.page.ts", "governance/recorded-events.ts"
UI, PAST, SCHEMA = "governance/governance-ui.ts", "governance/history-api.ts", "../testing/contract-schema.ts"

runner.FAULTS = [
    ("G09 not among the rules", API, ", 'G09', 'G10'] as const", ", 'G10'] as const"),
    ("absent called gone from what is read", TEXT, "if (rule === 'G09' && change === 'CLOSED_ABSENT')", "if (false)"),
    ("every absence in the words of G09", TEXT, "if (rule === 'G09' && change === 'CLOSED_ABSENT')", "if (change === 'CLOSED_ABSENT')"),
    ("compliant in the words of an absence", TEXT, "rule === 'G09' && change === 'CLOSED_ABSENT'", "rule === 'G09'"),
    ("a copy taken for a decision", TEXT, "'midPoint has the role only because it copied the membership from the directory'", "'midPoint gives the role'"),
    ("enabled and disabled exchanged", TEXT, "ENABLED_AGAINST_MIDPOINT: 'it is enabled, and midPoint recorded it as disabled',\n  DIS", "ENABLED_AGAINST_MIDPOINT: 'it is disabled, and midPoint recorded it as enabled',\n  DIS"),
    ("an entrusted group taken for an observed one", TEXT, "  'governance.midpoint-group': 'a group that the declarations entrust to midPoint, not an observed object',\n", ""),
    ("a withdrawal taken for a solution", TEXT, " Nothing was put right by this.'", "'"),
    ("who is missing said to be in the group", UI, "missing() ? 'for' : ", ""),
    ("everybody said to be missing", UI, "this.finding().problem === 'GIVEN_BUT_MISSING'", "true"),
    ("the membership as it came", DETAIL, "this.as<EntrustedMembership>('entrusted-membership')", "null as EntrustedMembership | null"),
    ("the account as it came", DETAIL, "this.as<EntrustedAccount>('entrusted-account')", "null as EntrustedAccount | null"),
    ("no account, unsaid", DETAIL, "None was found for this person", ""),
    ("nobody, unsaid", DETAIL, "midPoint does not say whose the account is", ""),
    ("the role unsaid", DETAIL, "<dd><idv-object-ref [ref]=\"d.role\" /></dd>", "<dd></dd>"),
    ("advice for a closed membership", DETAIL, "@if (f.state === 'OPEN') {\n            <p data-testid=\"what-to-do\">\n              Decide first who is right.\n", "@if (true) {\n            <p data-testid=\"what-to-do\">\n              Decide first who is right.\n"),
    ("advice for a closed account", DETAIL, "@if (f.state === 'OPEN') {\n            <p data-testid=\"what-to-do\">\n              Decide first who is right, then", "@if (true) {\n            <p data-testid=\"what-to-do\">\n              Decide first who is right, then"),
    ("a copy to take away in the directory", DETAIL, "@else if (d.problem === 'COPIED_FROM_DIRECTORY')", "@else if (d.problem === '?')"),
    ("the rule that copies left on, unsaid", DETAIL, "The rule that copies has to be switched off too", "It stays"),
    ("a missing member without advice", DETAIL, "@else if (d.problem === 'GIVEN_BUT_MISSING')", "@else if (d.problem === '?')"),
    ("what is not given to take away in midPoint", DETAIL, "@if (d.problem === 'NOT_GIVEN_BY_MIDPOINT')", "@if (d.problem === '?')"),
    ("the digest without an account", DETAIL, "@if (d.answerDigest) {\n            <p class=\"digest\">Digest of the answer about the membership: {{ d.answerDigest }}", "@if (true) {\n            <p class=\"digest\">Digest of the answer about the membership: {{ d.answerDigest }}"),
    ("the state of the person", DETAIL, ", and not that of the person", ""),
    ("an empty list without its limits", LIST, "@if (filter().rule === 'G09')", "@if (false)"),
    ("the limits for every rule", LIST, "@if (filter().rule === 'G09')", "@if (true)"),
    ("an evaluation without the limits", PAGE, "@if (entrusted(doc))", "@if (false)"),
    ("the limits where the rule did not run", PAGE, "@if (entrusted(doc))", "@if (true)"),
    ("the group unsaid in an evaluation of before", EVENTS, "for the entrusted group <idv-object-ref [ref]=\"g\" />", ""),
    ("an evaluation of before that G09 makes unreadable", PAST, ", 'entrusted-membership']", "]"),
    ("a digest without an account accepted", SCHEMA, "(d['account'] === null) === (d['answerDigest'] === null) ? [] : ['answerDigest disagrees with account']", "[]"),
    ("one entry for one object of G09", SCHEMA, "['G08', 'G09', 'G10'].includes(n['rule'] as string)", "n['rule'] !== 'G09'"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
