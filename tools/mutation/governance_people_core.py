"""Deliberate faults around G06 and G07 in the core (ADR-051 points 17 and 18): the facts, the documents, V12 and the API.

Run: mutate_module.py apps/core-app governance_people_core.py   # it starts one PostgreSQL per test class
"""

P = "io.identivyr.app.core."
FAST = [P + "projection.PersonRulesIT", P + "projection.GovernanceApiIT", P + "projection.GovernanceFindingsIT"]
SLOW = [P + "projection.PersonRulesUpgradeIT", P + "remediation.RemediationApiIT", P + "persistence.PlatformDatabaseIT"]

G = "GovernanceReader.java"
O, D, C, A, R, V, F = ("ObservedFacts.java", "GovernanceDocuments.java", "GovernanceController.java", "AdminApiEndpoints.java", "RemediationController.java",
                       "V12__person_rules.sql", "GovernanceFindings.java")
T = "killed"

FAULTS = [
    # --- Where the identifiers of an account lead
    ("lead: without a rule an account leads to nobody", O, "a.outcome() == CorrelationOutcome.UNSUPPORTED", "false", T),
    ("lead: nothing is ever determined", O, "return Lead.to(persons, ", "return true ? Lead.UNDETERMINED : Lead.to(persons, ", T),
    ("lead: the candidates are left out", O, "a.candidates().forEach(c -> persons.add(person(c.anchor())));", "", T),
    ("lead: a number of nobody is not said", O, "return Lead.to(persons, !a.unresolvedValues().isEmpty() && !", "return Lead.to(persons, false && !", T),
    ("lead: a number is of nobody although HR was read in part", O, " && !a.reasons().contains(IdentityReason.AUTHORITATIVE_SOURCE_INCOMPLETE)", "", T),
    ("lead: it is not given to the rules", O, "why, lead(a));", "why);", T),
    # --- What is stored and shown
    ("document: the problem of an account is not said", D, '"account-without-person", "problem", d.problem().name()', '"account-without-person", "problem", null', T),
    ("document: the policy is not said", D, '"incompatible-membership", "policy", d.policy()', '"incompatible-membership", "policy", null', T),
    ("document: the account is not said", D, '"account", ref(m.account())', '"account", ref(m.group())', T),
    ("document: the outcome is not said", D, '"outcome", m.answer().outcome().name(), "answerDigest", m.', '"outcome", null, "answerDigest", m.', T),
    # --- V12
    ("api: the pair of a finding is not said", G, 'detail.has("policy") ? pair(r.getString("object_source"), detail)\n                : detail', "detail", T),
    ("V12: G06 is not accepted", V, "'G05', 'G06', 'G07'", "'G05', 'G07'", T),
    # V13 writes the list of the rules again, so in V12 only what the upgrade to it needs would be missed.
    ("V13: G07 is not accepted", "V13__database_rule.sql", "'G06', 'G07', 'G08'", "'G06', 'G08'", T),
    # Not here: a wider list of rules. The check of the key refuses every other rule too, so nothing could tell.
    ("V12: the key may be of another rule", V, " AND left(finding_key, 3) = rule", "", T),
    ("V12: any key", V, "finding_key ~ '^G0[1-7]:[0-9a-f]{64}$' AND ", "", T),
    # --- The API
    ("api: G07 cannot be asked for", C, 'compile("G(0[1-9]|10)")', 'compile("G(0[1-689]|10)")', T),
    ("api: the entries are counted, not the answers", G, 'header.put("objectsNotEvaluable", notEvaluable(document))', 'header.put("objectsNotEvaluable", document.get("notEvaluable").size())', T),
    ("api: a list that stands for more calls itself complete", G, " && notEvaluable.size() == notEvaluable(document)", "", T),
    ("api: a rule that does not exist", C, 'compile("G(0[1-9]|10)")', 'compile("G(0[0-9]|10)")', T),
    ("api: a finding of G07 cannot be read", C, 'compile("G(0[1-9]|10):', 'compile("G(0[1-689]|10):', T),
    ("remediation: a finding of G06 is a malformed request", R, "G(0[1-9]|10)", "G(0[1-57-9]|10)", T),
    ("remediation: a rule that does not exist", R, "G(0[1-9]|10)", "G(0[0-9]|10)", T),
    ("audit: a finding of G07 is unmapped", A, "G(0[1-9]|10)", "G(0[1-689]|10)", T),
]
