"""Faults for the register of owners that an evaluation saves and the API gives (UIR-003), V17 included.

Run: mutate_module.py apps/core-app non_human_identities.py   # it starts one PostgreSQL per test class
"""

FAST = ["io.identivyr.app.core.projection.NonHumanIdentitiesApiIT"]
SLOW = ["io.identivyr.app.core.api.ApiRoutesIT", "io.identivyr.app.core.projection.OwnerRegisterUpgradeIT", "io.identivyr.app.core.persistence.PlatformDatabaseIT"]

W, R, D, C = "SavedOwners.java", "GovernanceReader.java", "OwnersRegisterDocument.java", "GovernanceController.java"
H, O, V = "GovernanceHistory.java", "OwnersReport.java", "V17__owner_register.sql"
S, A = "AdminApiSecurityConfiguration.java", "AdminRoutes.java"
T = "killed"
# The rule of every route is made in one loop from AdminRoutes (ADR-062).
RULE = "if (route.need() == AdminRoutes.Need.ACT) {"
SAME = "e.xmin = pg_current_xact_id()::xid"

FAULTS = [
    # What is saved
    ("save: an evaluation leaves the register of before", H, "if (savesOwners) {", "if (false) {", T),
    ("save: beside that of before", W, 's.executeUpdate("DELETE FROM governance_owner_register"); // and with it its entries', "", T),
    ("save: outside the transaction of the evaluation", H, "SavedOwners.replace(connection, sequence, evaluated.owners());",
     "connection.commit(); SavedOwners.replace(connection, sequence, evaluated.owners());", T),
    ("save: the entries after a full batch are lost", W, "            s.executeBatch();\n        }\n    }", "        }\n    }", T),
    ("save: a person is not somebody declared", W, "e.owner().isPresent() || e.person().isPresent()", "e.owner().isPresent()", T),
    ("save: names as they are written", W, "s.setString(i++, searched(e.name()));", "s.setString(i++, e.name());", T),
    ("save: the names and owners of declarations without an identity", W, 'document.put("without_identity", counted(owners.whole().withoutIdentity()));',
     'document.put("without_identity", owners.whole().withoutIdentity().stream().map(d -> Map.of("source", d.name(), "reason", "x", "count", 1)).toList());', T),
    ("save: such declarations are not counted", W, "merge(OwnersReport.code(d.why()), 1, Integer::sum)", "merge(OwnersReport.code(d.why()), 1, (a, b) -> 1)", T),
    ("save: the discovery on its way is not said", O, "OwnerRegister whole = OwnerRegister.of(declared, facts, evaluation);\n        return new Report(evaluation, whole, whole, "
     "Optional.empty(), inProgress,", "OwnerRegister whole = OwnerRegister.of(declared, facts, evaluation);\n        return new Report(evaluation, whole, whole, "
     "Optional.empty(), List.of(),", T),
    # What is read
    ("read: the source is ignored", W, 'filter.source().ifPresent(v -> condition(where, values, "source = ?", v));', "", T),
    ("read: the type is ignored", W, 'filter.type().ifPresent(v -> condition(where, values, "type = ?", v));', "", T),
    ("read: the outcome is ignored", W, 'filter.outcome().ifPresent(v -> condition(where, values, "outcome = ?", v));', "", T),
    ("read: whether somebody is declared is ignored", W, 'filter.declared().ifPresent(v -> condition(where, values, "declared = ?", v));', "", T),
    ("read: the name is a pattern", W, '"strpos(search_name, ?) > 0", searched(v)', '"search_name LIKE \'%\' || ? || \'%\'", searched(v)', T),
    ("read: only names that begin with it", W, '"strpos(search_name, ?) > 0"', '"strpos(search_name, ?) = 1"', T),
    ("read: the name in the case that was asked", W, '"strpos(search_name, ?) > 0", searched(v)', '"strpos(search_name, ?) > 0", v', T),
    ("read: a page begins again at the last identity", W, '"ordinal > ?"', '"ordinal >= ?"', T),
    ("read: the last page has another one", W, "boolean more = entries.size() > limit;", "boolean more = entries.size() >= limit;", T),
    ("read: how many are left and not how many match", W, "values.add(limit + 1);", "values.add(limit + 1); matching -= after;", T),
    ("read: in no order", W, "ORDER BY ordinal LIMIT ?", "ORDER BY search_name LIMIT ?", T),
    # Of when it is
    ("when: a register of an earlier evaluation is current", D, "owners.evaluation().sequence() != latest", "false", T),
    ("when: a source that changed is not said", D, "if (!changed.isEmpty()) {", "if (false) {", T),
    ("when: an attempt that failed is not said", D, "if (owners.attempt().isPresent()) {", "if (false) {", T),
    ("when: attempts that were not looked at are none", R, "!later.attempts().isEmpty() || later.next().isEmpty()", "true", T),
    ("when: the attempt of the evaluation itself is a later one", R, "ledgerEnd(c) + 1, recorded + 1, 1)", "ledgerEnd(c) + 1, 1, 1)", T),
    ("when: the changes since the last evaluation, not since that of the register", C, "changedSince(o.evaluation().epochs())",
     "changedSince(page.latest().orElseThrow().epochs())", T),
    ("when: the time of the last evaluation, not of that of the register", R, "if (of.sequence() != saved.get().sequence()) {", "if (false) {", T),
    ("when: without a register the list is empty", C, "owners.map(OwnersRegisterDocument::identities).orElse(null)", "owners.map(OwnersRegisterDocument::identities).orElse(List.of())", T),
    # Pages and refusals
    ("page: it goes on over another evaluation", C, 'position.isPresent() && !position.get().epoch().equals(sequence)) {\n            audit.recordFailure(token, EVENT_TYPE, '
     'target, Payload.builder().put("view", "non-human-identities")', 'false) {\n            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", '
     '"non-human-identities")', T),
    ("page: a cursor goes with another name", C, 'filter.declared().map(String::valueOf).orElse(""), filter.name().orElse(""));',
     'filter.declared().map(String::valueOf).orElse(""));', T),
    ("page: a cursor goes with the undeclared", C, 'filter.declared().map(String::valueOf).orElse("")', '""', T),
    ("ask: any length of a name", C, "(?s).{1,256}", "(?s).+", T),
    ("record: the name that was searched", C, 'put("parameters", asked)\n                .put("returned"',
     'put("parameters", asked).put("name", filter.name().orElse(""))\n                .put("returned"', T),
    ("record: the read is not recorded", C, 'audit.recordSuccess(token, EVENT_TYPE, target, Payload.builder().put("view", "non-human-identities")',
     'if (false) audit.recordSuccess(token, EVENT_TYPE, target, Payload.builder().put("view", "non-human-identities")', T),
    ("access: the list needs no role", S, RULE, 'if (route.path().equals("/api/v1/admin/governance/non-human-identities")) { requests.authenticated(); } else ' + RULE, T),
    ("access: the auditor reads the list", A, "get(GovernanceController.NON_HUMAN_IDENTITIES_PATH, Need.READ)", "get(GovernanceController.NON_HUMAN_IDENTITIES_PATH, Need.SESSION)", T),
    ("access: the list is not a route", A, "            get(GovernanceController.NON_HUMAN_IDENTITIES_PATH, Need.READ),\n", "", T),
    # The database
    ("V17: a register of any evaluation", V, "e.evaluation_sequence = NEW.evaluation_sequence AND " + SAME, "true", T),
    ("V17: a register of an evaluation of before", V, " AND " + SAME, "", T),
    ("V17: an entry is added later", V, "r.xmin = pg_current_xact_id()::xid\n                      AND ", "", T),
    ("V17: an entry has any place", V, "\n                      AND NEW.ordinal BETWEEN 1 AND r.entry_count", "", T),
    ("V17: none or two registers", V, "registers <> 1 OR ", "", T),
    ("V17: fewer entries than announced", V, " OR entries <> announced", "", T),
    ("V17: the register can be taken away alone", V, "AFTER INSERT OR DELETE ON governance_owner_register", "AFTER INSERT ON governance_owner_register", T),
    ("V17: the owner may change an entry", V, "CREATE TRIGGER governance_owner_entry_no_update BEFORE UPDATE ON governance_owner_entry\n"
     "    FOR EACH ROW EXECUTE FUNCTION governance_owner_reject_modification();\n", "", T),
    ("V17: the runtime role may delete an entry", V, "GRANT SELECT, INSERT ON TABLE governance_owner_entry", "GRANT SELECT, INSERT, DELETE ON TABLE governance_owner_entry", T),
    ("V17: the runtime role may change the register", V, "GRANT SELECT, INSERT, DELETE ON TABLE governance_owner_register",
     "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE governance_owner_register", T),
    ("V17: any outcome", V, "CHECK (outcome IN ('violation', 'compliant', 'absent', 'not-applicable', 'not-evaluable', 'not-judged'))", "CHECK (true)", T),
]
