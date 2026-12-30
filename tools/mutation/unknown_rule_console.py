#!/usr/bin/env python3
"""Deliberate faults in what the console says of a rule that it does not know,
run by the runner of the access page (M2-12).

    tools/mutation/unknown_rule_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "{governance,posture}/*.spec.ts"
API, TEXT, LIST = "governance/governance-api.ts", "governance/governance-text.ts", "governance/findings.page.ts"
PAST = "governance/history-api.ts"
COUNT, POSTURE = "posture/posture.ts", "posture/posture.page.ts"

runner.FAULTS = [
    ("no address for a later rule", API, "/^G(?!00)\\d{2}:", "/^G(0[1-9]|10):"),
    ("a rule zero", API, "const RULE = /^G(?!00)", "const RULE = /^G"),
    ("a later rule never asked for", API, "f.rule === '' || isRule(f.rule)", "f.rule === '' || isKnownRule(f.rule)"),
    ("a rule without a name shown as its number", TEXT, ": 'Rule that this console does not know'", ": rule"),
    ("an inherited name", TEXT, "Object.hasOwn(RULE_TEXT, rule) ? RULE_TEXT[rule]", "RULE_TEXT[rule] ? RULE_TEXT[rule]"),
    ("not among the filters after it was seen", LIST, "...seen.filter(isRule)", ""),
    ("anything among the filters", LIST, "...seen.filter(isRule)", "...seen"),
    ("the rule of the address not chosen", LIST, "isRule(this.rule()) ? this.rule() : ''", "''"),
    ("a later rule not asked for by the posture", COUNT, "isRule(rule) && !isKnownRule(rule)", "false"),
    ("a known rule asked for twice", COUNT, "isRule(rule) && !isKnownRule(rule)", "isRule(rule)"),
    ("anything asked for as a rule", COUNT, "isRule(rule) && !isKnownRule(rule)", "!isKnownRule(rule)"),
    ("a rule asked for once for each control", COUNT, "[...new Set(named.filter((rule) => isRule(rule) && !isKnownRule(rule)))]", "named.filter((rule) => isRule(rule) && !isKnownRule(rule))"),
    ("the rest taken for none when an answer is a part", COUNT, "? counted - listed : null", "? counted - listed : 0"),
    ("the rest never whole", COUNT, "whole || listed === counted ? counted", "listed === counted ? counted"),
    ("the posture does not wait for the evaluation", POSTURE, "(this.evaluation.error() || this.evaluation.resource.hasValue()) && ", ""),
    ("the posture waits for an evaluation that failed", POSTURE, "(this.evaluation.error() || this.evaluation.resource.hasValue())", "this.evaluation.resource.hasValue()"),
    ("a later rule read again with the others only", POSTURE, "this.asked().filter((f) => unread", "this.findings.filter((f) => unread"),
    ("an evaluation of before that a later rule makes unreadable", PAST, "!isKnownRule(String(rule)) ||", "false ||"),
    ("the detail of a known rule not judged", PAST, "!isKnownRule(String(rule)) ||", "String(rule) !== '' ||"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
