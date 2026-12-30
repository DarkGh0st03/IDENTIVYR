"""Deliberate faults around midPoint and G09 in the core: the facts, the documents, V15, the policy of the ingestion and the API.

Run: mutate_module.py apps/core-app midpoint_core.py   # it starts one PostgreSQL per test class
"""

P = "io.identivyr.app.core."
FAST = [P + "projection.EntrustedGroupsIT", P + "projection.GovernanceApiIT"]
SLOW = [P + "projection.MidpointRuleUpgradeIT", P + "projection.GovernanceFindingsIT", P + "remediation.RemediationApiIT", P + "persistence.PlatformDatabaseIT"]

O, D, V, E, Q, C, R, A, B = ("ObservedFacts.java", "GovernanceDocuments.java", "V15__midpoint_rule.sql", "GovernanceEvaluator.java", "MidpointsProperties.java",
                             "GovernanceController.java", "RemediationController.java", "AdminApiEndpoints.java", "ConnectorTypeRules.java")
K = "killed"

FAULTS = [
    ("facts: a copied assignment was given", O, 'case "from-directory" -> MidpointFacts.Origin.FROM_DIRECTORY;', 'case "from-directory" -> MidpointFacts.Origin.GIVEN;', K),
    ("facts: a rule is not known", O, 'case "by-rule" -> MidpointFacts.Origin.BY_RULE;', "", K),
    ("facts: any other origin was given", O, "default -> MidpointFacts.Origin.UNKNOWN;", "default -> MidpointFacts.Origin.GIVEN;", K),
    ("facts: a dead account is there", O, '!"true".equals(values.get("dead")) && ', "", K),
    ("facts: an account still to be made is there", O, ' && !"false".equals(values.get("exists"))', "", K),
    ("facts: archived is not known", O, 'case "disabled", "archived" -> Optional.of(false);', 'case "disabled" -> Optional.of(false);', K),
    ("facts: the first change counts", O, "last = Optional.of(last.filter(at::isBefore).orElse(at));", "last = Optional.of(last.orElse(at));", K),
    ("facts: what somebody decided for the person, not what counts", O, 'item.state("effective_status")', 'item.state("administrative_status")', K),
    ("facts: the state of an account is not read", O, 'remembered(o, item.state("administrative_status"))', "remembered(o, Optional.empty())", K),
    ("document: the problem", D, '"entrusted-membership", "problem", d.problem().name()', '"entrusted-membership", "problem", null', K),
    ("document: the group", D, '"group", ref(d.group()),\n                    "role", ref(d.role())', '"group", null,\n                    "role", ref(d.role())', K),
    ("document: the problem of an account", D, '"entrusted-account", "problem", d.problem().name()', '"entrusted-account", "problem", null', K),
    ("document: the account in midPoint", D, '"midpointAccount", ref(d.midpointAccount())', '"midpointAccount", null', K),
    ("document: one entry for every account", D, "a.rule() == Rule.G08 || a.rule() == Rule.G09", "a.rule() == Rule.G08", K),
    ("one load: midPoint is not read", E, "all ? declared.midpoints() : Set.of(), midpointBounds", "Set.of(), midpointBounds", K),
    ("load: the evaluation does not read midPoint", E, "fitted, declared.midpoints(), midpointBounds", "fitted, Set.of(), midpointBounds", K),
    ("load: the bound of the databases", E, "fitted, declared.midpoints(), midpointBounds", "fitted, declared.midpoints(), databaseBounds", K),
    ("load: the reason names another setting", O, 'declared.midpoints().contains(source) ? "midpoints-"', 'declared.midpoints().contains(source) ? "database-servers-"', K),
    ("load: a midPoint left out is forgotten", E, "leftOut.putAll(more.leftOut());", "", K),
    ("load: any source is a midPoint", E, '        declared.midpoints().forEach(m -> check(session, m, "midpoint"));\n', "", K),
    ("V15: G09 is not accepted", V, "'G08', 'G09'))", "'G08'))", K),
    ("V15: G08 is forgotten", V, "'G07', 'G08', 'G09'", "'G07', 'G09'", K),
    ("V15: the key may be of another rule", V, " AND left(finding_key, 3) = rule", "", K),
    ("api: G09 cannot be asked for", C, 'compile("G(0[1-9]|10)")', 'compile("G(0[1-8]|10)")', K),
    ("api: a finding of G09 cannot be read", C, 'compile("G(0[1-9]|10):', 'compile("G(0[1-8]|10):', K),
    ("remediation: a finding of G09 is a malformed request", R, "G(0[1-9]|10)", "G(0[1-8]|10)", K),
    ("audit: a finding of G09 is unmapped", A, "G(0[1-9]|10)", "G(0[1-8]|10)", K),
]
