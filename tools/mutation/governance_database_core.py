"""Deliberate faults around G08 and the approved members in the core (ADR-051 points 19 and 20): the two readings, the facts, the
documents, V13 and the API.

Run: mutate_module.py apps/core-app governance_database_core.py   # it starts one PostgreSQL per test class
"""

P = "io.identivyr.app.core."
FAST = [P + "projection.DatabasePrivilegesIT", P + "projection.GovernanceApiIT"]
SLOW = [P + "projection.DatabaseRuleUpgradeIT", P + "remediation.RemediationApiIT", P + "persistence.PlatformDatabaseIT"]

O, E, D, R, C, A, Q, V = ("ObservedFacts.java", "GovernanceEvaluator.java", "GovernanceDocuments.java", "GovernanceReader.java",
                          "GovernanceController.java", "AdminApiEndpoints.java", "RemediationController.java", "V13__database_rule.sql")


def k(name, file, old, new):
    return (name, file, old, new, "killed")


FAULTS = [
    # --- The two readings
    k("reading: the bound of the servers is that of the other sources", E, "fitted, declared.desiredDatabaseServers(), databaseBounds", "fitted, declared.desiredDatabaseServers(), bounds"),
    k("reading: a limit of the second is one of the first", O, 'contains(source) ? "database-servers-" : ', 'contains(source) ? "" : '),
    k("reading: a server listed in full counts also in the first", E, "declared.databaseServers().stream().filter(s -> !declared.desiredDatabaseServers().contains(s))", "declared.databaseServers().stream()"),
    k("reading: the servers are never read whole", E, "whole.put(s, Selection.EVERYTHING)", "whole.put(s, Selection.only(Set.of(Declarations.DATABASE_ROLE), Set.of()))"),
    # --- The facts
    # Expected to survive: a server that is not listed is loaded with its roles only, so nothing else is there to judge, and the
    # rules refuse the facts of such a server. It is a second barrier.
    ("facts: a server that is not listed is judged", O, "databaseServer(s, declared.desiredDatabaseServers().contains(d))", "databaseServer(s, true)", "survives"),
    k("facts: a grant on a column is one on the table", O, 'Set.of("column", "default")', 'Set.of("default")'),
    k("facts: a grant on objects not made yet is one on an object", O, 'Set.of("column", "default")', 'Set.of("column")'),
    k("facts: an unknown state of the list is one that was written", O, '            item.unusable("acl_state");\n', ""),
    k("facts: no privilege is a privilege", O, "if (granted.isEmpty() || !granted.containsAll(grantable)) {", "if (!granted.containsAll(grantable)) {"),
    k("facts: more can be granted on than was granted", O, "if (granted.isEmpty() || !granted.containsAll(grantable)) {", "if (granted.isEmpty()) {"),
    k("facts: everybody and one role", O, "if (toPublic && grantee.isPresent()) {", "if (false) {"),
    k("facts: of a row that is gone nobody knows what it was about", O, "(o.applicability() == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN ? everFrom : from)", "from"),
    k("facts: an owner of before is a second owner", O, "if (r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN) {", "if (true) {"),
    k("facts: the first of two owners", O, "return all.size() != 1 ?", "return all.isEmpty() ?"),
    k("facts: every list is written", O, 'privileges.equals("default")', "false"),
    k("facts: member and role are exchanged", O, 'links.only("pg.granted-role", o), links.only("pg.member", o)', 'links.only("pg.member", o), links.only("pg.granted-role", o)'),
    k("facts: who gave it is not kept", O, 'links.only("pg.acl-grantor", o)', "Optional.empty()"),
    # --- What is stored and shown
    k("document: what cannot be judged is one entry for each row", D, "if (a.rule() == Rule.G08 || ", "if ("),
    k("document: it is not counted", D, "                                first.merge(\"count\", 2, (n, one) -> (Integer) n + 1);\n", ""),
    k("document: two reasons are one entry", D, "a.object().type(), a.reasons()), map(", "a.object().type()), map("),
    k("document: a role called public is everybody", D, 'role.isEmpty() ? map("public", true, "role", null) : map("public", false, "role", role)', 'map("public", role.isEmpty() || role.equals("public"), "role", role)'),
    k("document: what was approved is not said", D, '"approved", d.approved().map(GovernanceDocuments::privileges).orElse(null)', '"approved", null'),
    k("document: observed and approved are exchanged", D, '"observed", privileges(d.observed()), "approved", privileges(d.approved())', '"observed", privileges(d.approved()), "approved", privileges(d.observed())'),
    k("api: a row has no name", R, '(detail.has("name") ? detail : observed)', "observed"),
    # --- V13 and the API
    k("V13: G08 is not accepted", V, "'G06', 'G07', 'G08'", "'G06', 'G07'"),
    k("V13: its key is not accepted", V, "G0[1-8]", "G0[1-7]"),
    k("V13: any key", V, "finding_key ~ '^G0[1-8]:[0-9a-f]{64}$' AND ", ""),
    k("V13: the key may be of another rule", V, " AND left(finding_key, 3) = rule", ""),
    k("api: G08 cannot be asked for", C, 'compile("G(0[1-9]|10)")', 'compile("G(0[1-79]|10)")'),
    k("api: a finding of G08 cannot be read", C, 'compile("G(0[1-9]|10):', 'compile("G(0[1-79]|10):'),
    k("remediation: a finding of G08 is a malformed request", Q, "G(0[1-9]|10)", "G(0[1-79]|10)"),
    k("audit: a finding of G08 is unmapped", A, "G(0[1-9]|10)", "G(0[1-79]|10)"),
]
