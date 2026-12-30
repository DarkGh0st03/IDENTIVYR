"""Deliberate faults around G10 in the core: which accounts reach the rule, and how what it cannot judge is written.

Run: mutate_module.py apps/core-app credential_rule_core.py   # it starts one PostgreSQL per test class
"""

P = "io.identivyr.app.core."
FAST = [P + "projection.CredentialFactsIT"]
SLOW = [P + "projection.CredentialRuleLiveIT", P + "projection.GovernanceApiIT", P + "projection.CredentialRuleUpgradeIT", P + "projection.EntrustedGroupsIT",
        P + "remediation.RemediationApiIT"]

O, D, G, C, R, A, V = ("ObservedFacts.java", "GovernanceDocuments.java", "GovernanceReader.java", "GovernanceController.java",
                       "RemediationController.java", "AdminApiEndpoints.java", "V16__credential_rule.sql")
K = "killed"

FAULTS = [
    ("two types with one identifier are one account", O, 'return type + "\\u0000" + nativeId;', "return nativeId;", K),
    # The rule leaves these out again: only the facts show it.
    ("what is gone counts whatever its type", O, "if (!covered.contains(o.type()) || observed(o)", "if (observed(o)", K),
    ("an account that is there and was not read counts for itself", O, "|| observed(o).standing() == io.identivyr.governance.Observed.Standing.CURRENT\n", "\n", K),
    ("what is gone is forgotten", O, "            absentSweep(sf, covered, emitted);\n", "", K),
    ("one entry for every account of G10", D, " || a.rule() == Rule.G10", "", K),
    ("V16: G10 is not accepted", V, "'G09', 'G10'))", "'G09'))", K),
    ("V16: G09 is forgotten", V, "'G08', 'G09', 'G10'", "'G08', 'G10'", K),
    ("V16: the key may be of another rule", V, " AND left(finding_key, 3) = rule", "", K),
    ("api: the axis of a finding is not said", G, 'detail.has("axis") ? axis(detail)\n                : ', "", K),
    ("api: G10 cannot be asked for", C, 'compile("G(0[1-9]|10)")', 'compile("G(0[1-9])")', K),
    ("api: a finding of G10 cannot be read", C, 'compile("G(0[1-9]|10):', 'compile("G(0[1-9]):', K),
    ("remediation: a finding of G10 is a malformed request", R, "G(0[1-9]|10)", "G(0[1-9])", K),
    ("audit: a finding of G10 is unmapped", A, "G(0[1-9]|10)", "G(0[1-9])", K),
]
