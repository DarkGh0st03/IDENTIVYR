"""Faults for the governance adapter, history and migration V9 (M3-B; ADR-051).

Run: mutate_module.py apps/core-app governance_adapter.py   # it starts one PostgreSQL per test class
"""

P = "io.identivyr.app.core."
FAST = [P + "access.DeclarationsFileTest", P + "projection.DirectoryMembersIT", P + "projection.GovernanceEvaluatorIT", P + "projection.LoginRolesIT",
        P + "access.SourceLoaderTest"]
SLOW = [P + "projection.GovernanceHistoryIT", P + "projection.GovernanceEvaluateIT", P + "projection.DesiredClustersIT", P + "projection.ObservedChangesIT",
        P + "projection.SourceBoundsIT", P + "remediation.RemediationApiIT"]

F, G, E, H, D, C, L, V, M, S, J, K, N = ("ObservedFacts.java", "DirectoryMembers.java", "GovernanceEvaluator.java", "GovernanceHistory.java", "GovernanceDocuments.java",
                       "GovernanceEvaluate.java", "DeclarationsFile.java", "V9__governance_findings.sql", "DirectoryMemberships.java", "SourceLoader.java",
                       "GovernanceReader.java", "GovernanceFindings.java", "ObservedChanges.java")
T = "killed"

# Eight faults are expected to survive. Two are about G04: without a configured subtree the objects are already out of scope,
# so the evaluator is a second barrier; and one run reads member lists and primary groups, so either blinds the control.
# One: coverage that was never recorded is blocked already by its result, which is not a complete one.
# One reads other objects as roles, but only roles are loaded.
# One takes away one of the two checks that keep a correction to RoleBindings; without both it is detected.
# The other three: the projection already calls old evidence UNCERTAIN, so each of the two checks on
# age is a second barrier; and an account that no rule looked at does not carry the reason of a missing number.
FAULTS = [
    # The declarations file
    ("file: a repeated key is accepted", L, ".enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)", "", T),
    ("file: a second document is ignored", L, ".enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)",
     ".disable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)", T),
    ("file: no size limit", L, "if (bytes.length > MAX_BYTES)", "if (false)", T),
    ("file: the size limit is one byte short", L, "if (bytes.length > MAX_BYTES)", "if (bytes.length >= MAX_BYTES)", T),
    ("file: a larger file is cut", L, "readNBytes(MAX_BYTES + 1)", "readNBytes(MAX_BYTES)", T),
    ("file: text that is not UTF-8 is repaired", L, "UTF_8.newDecoder()",
     "UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE)", T),

    # What was observed, and how good it is
    ("facts: uncertain is current", F, "case UNCERTAIN -> Standing.QUALIFIED;", "case UNCERTAIN -> Standing.CURRENT;", T),
    ("facts: unknown is current", F, "case UNKNOWN -> Standing.UNKNOWN;", "case UNKNOWN -> Standing.CURRENT;", T),
    ("facts: not observed is unknown", F, "case NOT_OBSERVED_IN_COMPLETE_RUN -> Standing.NOT_OBSERVED;",
     "case NOT_OBSERVED_IN_COMPLETE_RUN -> Standing.UNKNOWN;", T),
    ("facts: old is fresh", F, "case STALE -> Age.STALE;", "case STALE -> Age.FRESH;", "survives"),
    ("facts: old evidence keeps its standing", F, "if (standing == Standing.CURRENT && age != Age.FRESH)", "if (false)", "survives"),
    ("facts: a missing value does not weaken the object", F, "return missing.isEmpty() ? o : weaker(o, missing);", "return o;", T),
    ("facts: a missing value has no reason", F, "        reasons.addAll(why);\n", "", T),
    ("facts: a missing text is empty and fine", F, """            if (v == null) {
                missing.add(new Reason("fact-not-observed", fact));
                return "";""", """            if (v == null) {
                return "";""", T),
    ("facts: a missing flag is false and fine", F, """            if (v.isEmpty()) {
                missing.add(new Reason("fact-not-observed", fact));
            }""", "", T),
    ("facts: a count that is not a number is zero and fine", F, """            }
            missing.add(new Reason("fact-not-observed", fact));
            return 0;""", """            }
            return 0;""", T),
    ("facts: every flag is known", F, 'return "true".equals(v) ? Optional.of(true) : "false".equals(v) ? Optional.of(false) : Optional.empty();',
     'return Optional.of("true".equals(v));', T),

    # People and accounts
    ("facts: an unknown employment state is active", F, "default -> Employment.UNRECOGNIZED;", "default -> Employment.ACTIVE;", T),
    ("facts: a leave is a termination", F, 'case "leave" -> Employment.LEAVE;', 'case "leave" -> Employment.TERMINATED;', T),
    ("facts: a termination is a leave", F, 'case "terminated" -> Employment.TERMINATED;', 'case "terminated" -> Employment.LEAVE;', T),
    ("facts: disabled means enabled", F, ".map(disabled -> !disabled)", "", T),
    ("facts: a service account that is not stated is nothing", F, "if (!Optional.of(false).equals(flag(", "if (Optional.of(true).equals(flag(", T),
    ("facts: a stated service account is nothing", F, "if (!Optional.of(false).equals(flag(", "if (Optional.empty().equals(flag(", T),
    ("facts: an ordinary computer needs an owner", F, 'boolean service = item.bool("managed_service_account");', "boolean service = true;", T),
    ("facts: a managed service account needs no owner", F, 'boolean service = item.bool("managed_service_account");',
     'boolean service = item.bool("managed_service_account") && false;', T),
    ("facts: groups are not translated", F, "groups.add(new Group(ref(o), name, item.observed()));", "", T),
    ("facts: a person that is not definitive is named", F, "if (a.definitiveCurrent()) {", "if (a.anchor() != null) {", T),
    ("facts: no person is ever definitive", F, "if (a.definitiveCurrent()) {", "if (false) {", T),
    ("facts: every unresolved account has no number", F, " && a.reasons().contains(IdentityReason.NO_IDENTIFIER)", "", T),
    ("facts: a missing number is unsettled", F, "return noNumber ? new Association(Link.NO_IDENTIFIER, Optional.empty(), why)\n                : new",
     "return new", T),
    ("facts: a missing number even if none was looked for", F, "a.outcome() == CorrelationOutcome.UNRESOLVED && a.reasons()", "a.reasons()", "survives"),

    # RoleBindings and coverage
    ("facts: the role of a binding is lost", F, 'item.text("role_ref_name"));', '"view");', T),
    ("facts: the kind of the role is lost", F, 'new RoleRef(item.text("role_ref_kind"),', 'new RoleRef("Role",', T),
    ("facts: the subjects of a binding are counted from the links", F, 'int count = item.count("subject_count");',
     "int count = links.getOrDefault(o.nativeId(), List.of()).size();", T),
    ("facts: the subjects of a binding are lost", F, "subjects(links.getOrDefault(o.nativeId(), List.of()), subjects)", "List.of()", T),
    ("facts: occurrences are ignored", F, 'values(o).containsKey("occurrences") ? item.count("occurrences") : 1;', "1;", T),
    ("facts: a subject without a kind is a subject", F, 'String kind = item.text("kind");', 'String kind = values(o).getOrDefault("kind", "ServiceAccount");', T),
    ("facts: a service account without a namespace is a subject", F, 'kind.equals("ServiceAccount") ? item.text("namespace") : ', "", T),
    ("facts: the coverage is not translated", F, "loaded.sources().values().forEach(s -> coverage(s.state(), s.coverage(), Set.of()));", "", T),
    ("facts: a coverage has no obstacle", F, "Set<Reason> blocking = new TreeSet<>(one.blocking());", "Set<Reason> blocking = new TreeSet<>();", T),
    ("facts: an old coverage has no reservation", F, "e.freshness() == null ? Set.of() : one.qualifying();", "Set.of();", T),

    # Who is named as a member of a group
    ("members: one that is gone still counts", G, " && r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN", "", T),
    ("members: only certain ones count", G, "r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN",
     "r.applicability() == Applicability.CONTEMPORARY", T),
    ("members: no primary group", G, 'Set.of("ad.member-of", "ad.primary-group")', 'Set.of("ad.member-of")', T),
    ("members: no nested group", G, "found.add(member) && member.type().equals(Declarations.GROUP)", "found.add(member) && false", T),

    # G04 on the evaluator of M2-8
    ("G04: no evaluator", E, "Optional.of(memberships)", "Optional.empty()", T),
    ("G04: members that nobody observed are not named", M, "return directory(group).members().of(group);", "return Set.of();", T),
    ("G04: a directory without subtrees denies", M, 'unknown(query, d, Reason.of("no-configured-subtree"))',
     'new DirectoryMembershipEvaluator(java.util.List.of("other")).evaluate(query, d.facts(), d.provenance())', "survives"),
    ("G04: an old connector does not blind the control", F, "DirectoryMembershipEvaluator.superseded(e).ifPresent(blocking::add);", "", T),
    ("G04: only primary groups are guarded", F, 'Set.of("ad.member-of", "ad.primary-group")', 'Set.of("ad.primary-group")', "survives"),
    ("G04: a stop at the bound is a failure", M, "unanswered.put(group, e.bound());", "throw e;", T),

    # The evaluation
    ("evaluator: any people source", E, "if (!identity.authoritativeSource().equals(Optional.of(declared.people())))", "if (false)", T),
    ("evaluator: the kind of a source is not checked", E, "if (!connectorType.equals(state.get().connectorType()))", "if (false)", T),
    ("evaluator: the kind of a directory is not checked", E, '        declared.directories().forEach(d -> check(session, d, "active-directory"));\n', "", T),
    ("evaluator: the kind of a cluster is not checked", E, '        declared.clusters().forEach(c -> check(session, c, "kubernetes"));\n', "", T),
    ("evaluator: the sources are read in another session", E, "new SourceLoader(same(session), bounds).loadWhatFits(selections", "new SourceLoader(projection, bounds).loadWhatFits(selections", T),
    ("evaluator: runs on their way are not reported", E, "filter(s -> s.openRun() != null)", "filter(s -> false)", T),
    ("evaluator: every run is COMPLETING", E, "s.openRun().run().status()))", '"COMPLETING"))', T),

    # The history
    ("history: no lock", H, 'if (!lock(connection, "SELECT pg_try_advisory_lock(?)"))', "if (false)", T),
    ("history: the lock is kept", H, """                lock(connection, "SELECT pg_advisory_unlock(?)");""", "", T),
    ("history: committed in pieces", H, "                connection.setAutoCommit(false);\n", "", T),
    ("history: a clock that went back is accepted", H, "if (last != null && evaluatedAt.isBefore(last.evaluatedAt))", "if (false)", T),
    ("history: an equal time is refused", H, "evaluatedAt.isBefore(last.evaluatedAt)", "!evaluatedAt.isAfter(last.evaluatedAt)", T),
    ("history: an altered history is continued", H, 'if (!stored.digest().equals(r.getString("content_digest")))', "if (false)", T),
    ("history: the digest leaves out the document", H, "projectionDigest, identityDigest, document, events.size());",
     "projectionDigest, identityDigest, events.size());", T),
    ("history: the digest leaves out the rules version", H, "sequence, id, evaluatedAt, rulesVersion, declarationsId,", "sequence, id, evaluatedAt, declarationsId,", T),
    ("history: the digest leaves out the severity", H, "e.opened, e.rule, e.severity,", "e.opened, e.rule,", T),
    ("history: the digest leaves out the change", H, "add(digest, e.key, e.change, e.opened,", "add(digest, e.key, e.opened,", T),
    ("history: closed findings are compared again", H, "last.events.stream().filter(Event::open).toList()", "last.events", T),
    ("history: a finding that goes on has a new opening", H, "b == null ? sequence : b.opened, f.rule()", "sequence, f.rule()", T),
    ("history: a finding that cannot be verified loses its condition", H, "b.object, b.condition, GovernanceDocuments",
     'b.object, "0".repeat(64), GovernanceDocuments', T),
    ("history: a closure has no proof", H, ": GovernanceDocuments.notShown(a)",
     ": GovernanceDocuments.notEvaluated(true)", T),
    ("history: no ledger event", H, "        ledger.appendWithin(connection, event);\n", "", T),
    ("history: runs still delivered are named as received", H, '.filter(r -> r.status().equals("COMPLETING"))', "", T),
    ("history: received runs are not named", H, '.filter(r -> r.status().equals("COMPLETING"))', ".filter(r -> false)", T),
    ("history: the open count counts everything", H, "(int) events.stream().filter(Event::open).count();", "events.size();", T),

    # The documents
    ("documents: compliant objects are listed as not evaluable", D, "if (a.outcome() == Outcome.NOT_EVALUABLE) {", "if (true) {", T),
    ("documents: the uid of a binding is its name", D, '"uid", b.ref().nativeId()', '"uid", b.name()+"?"', T),
    ("documents: the subjects of a binding are lost", D, "b.subjects().stream().map(l ->", "b.subjects().stream().limit(1).map(l ->", T),
    ("documents: the proof of a closure is lost", D, 'reasons(a.reasons()), "evidence", evidence(a.evidence()), "coverage", coverage(a.coverage())',
     'reasons(a.reasons()), "evidence", List.of(), "coverage", coverage(a.coverage())', T),
    ("documents: the reading that proves an absence is lost", D,
     'reasons(a.reasons()), "evidence", evidence(a.evidence()), "coverage", coverage(a.coverage())',
     'reasons(a.reasons()), "evidence", evidence(a.evidence()), "coverage", List.of()', T),

    # The command
    ("command: a refusal is a failure", C, "        return 3;", "        return 1;", T),
    ("command: a failure is a success", C, """reason("command-failed");
            return 1;""", """reason("command-failed");
            return 0;""", T),
    ("command: the message of a failure is printed", C, 'e.getClass().getSimpleName());', 'e.getMessage() + " password");', T),
    ("command: a received run is not mentioned", C, "if (!r.notPublished().isEmpty())", "if (false)", T),

    # The database, whatever the application does
    ("V9: any sequence", V, "IF NEW.evaluation_sequence IS DISTINCT FROM coalesce(last_sequence, 0) + 1 THEN", "IF false THEN", T),
    ("V9: an older evaluation", V, "IF NEW.evaluated_at < last_time THEN", "IF false THEN", T),
    ("V9: an event is added later", V, " AND e.xmin = pg_current_xact_id()::xid", "", T),
    ("V9: an event has any place", V, "\n                      AND NEW.ordinal BETWEEN 1 AND e.event_count", "", T),
    ("V9: two events have one place", V, "    CONSTRAINT governance_finding_event_ordinal_uk UNIQUE (evaluation_sequence, ordinal),\n", "", T),
    ("V9: the number of events is not checked", V, "IF events <> NEW.event_count OR opened <> NEW.open_count THEN", "IF false THEN", T),
    ("V9: a finding is passed over", V, "WHERE now.finding_key IS NULL\n        OR (before", "WHERE (before", T),
    ("V9: an invented continuation", V, "OR (before.finding_key IS NULL) <> (now.change = 'OPENED')", "", T),
    ("V9: no ledger event", V, "IF NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l", "IF false AND NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l", T),
    ("V9: the ledger event of another evaluation", V, " AND l.target_id = NEW.evaluation_id::text", "", T),
    ("V9: the evaluation may be changed", V, "CREATE TRIGGER governance_evaluation_no_update_or_delete BEFORE UPDATE OR DELETE",
     "CREATE TRIGGER governance_evaluation_no_update_or_delete BEFORE DELETE", T),
    ("V9: the events may be deleted", V, "CREATE TRIGGER governance_finding_event_no_update_or_delete BEFORE UPDATE OR DELETE",
     "CREATE TRIGGER governance_finding_event_no_update_or_delete BEFORE UPDATE", T),
    ("V9: the runtime role may update", V, "GRANT SELECT, INSERT ON TABLE governance_evaluation, governance_finding_event",
     "GRANT SELECT, INSERT, UPDATE ON TABLE governance_evaluation, governance_finding_event", T),
    ("V9: the runtime role may delete", V, "GRANT SELECT, INSERT ON TABLE governance_evaluation, governance_finding_event",
     "GRANT SELECT, INSERT, DELETE ON TABLE governance_evaluation, governance_finding_event", T),
    ("V9: a closed finding is open", V, "e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT') AS open", "true AS open", T),
    ("V9: the view shows the first event", V, "ORDER BY e.finding_key, e.evaluation_sequence DESC;", "ORDER BY e.finding_key, e.evaluation_sequence;", T),

    # Found by the reviewer of M3-B
    ("review: another opening is accepted", V, "        OR before.opened_sequence <> now.opened_sequence;", ";", T),
    ("review: any opening number", V, "CASE WHEN change = 'OPENED' THEN opened_sequence = evaluation_sequence ELSE opened_sequence < evaluation_sequence END", "true", T),
    ("review: subjects that cannot be told apart count", F, "        out.keySet().removeAll(confused);\n", "", T),
    ("review: the link is as good as its subject", F, "new SubjectLink(subject, occurrences, observed(r), observed)", "new SubjectLink(subject, occurrences, observed, observed)", T),
    ("review: history is current", F, "case HISTORICAL_ONLY -> Standing.OUT_OF_SCOPE;", "case HISTORICAL_ONLY -> Standing.CURRENT;", T),
    ("review: history is absence", F, "case HISTORICAL_ONLY -> Standing.OUT_OF_SCOPE;", "case HISTORICAL_ONLY -> Standing.NOT_OBSERVED;", T),
    ("review: coverage never recorded is fine", F, """                blocking.add(Reason.of("coverage-not-recorded"));""", "", "survives"),
    ("review: the reservations of an association are lost", F, "codes(a.qualifications())", "Set.of()", T),
    # Configured rules (FR-078)
    ("rules: a finding of a disabled rule gives the reason of a lost object", H, "notEvaluated(evaluated.declarations().enabled(Rule.valueOf(b.rule)))", "notEvaluated(true)", T),
    ("rules: a lost object gives the reason of a disabled rule", H, "notEvaluated(evaluated.declarations().enabled(Rule.valueOf(b.rule)))", "notEvaluated(false)", T),
    ("rules: the evaluation does not say that a rule is disabled", D, "if (a.outcome() == Outcome.NOT_APPLICABLE) {", "if (false) {", T),
    ("rules: every control is written as disabled", D, "if (a.outcome() == Outcome.NOT_APPLICABLE) {", "if (true) {", T),
    # The login roles of PostgreSQL (FR-029)
    ("roles: they are not read", F, "        declared.databaseServers().forEach(d -> loaded(d).ifPresent(s -> databaseServer(s, declared.desiredDatabaseServers().contains(d))));\n", "", T),
    ("roles: a missing login attribute is no login", F, 'item.bool("can_login")', '"true".equals(values(o).get("can_login"))', T),
    ("roles: a missing name is an empty name", F, """                String name = item.text("name");
                boolean canLogin""", """                String name = values(o).getOrDefault("name", "");
                boolean canLogin""", T),
    ("roles: the built-in range is left out", F, "if (o.type().equals(Declarations.DATABASE_ROLE)) {", 'if (o.type().equals(Declarations.DATABASE_ROLE) && !"true".equals(values(o).get("predefined"))) {', T),
    ("roles: other objects are roles", F, "if (o.type().equals(Declarations.DATABASE_ROLE)) {", "if (true) {", "survives"),
    ("roles: a server of another kind", E, '        declared.databaseServers().forEach(s -> check(session, s, "postgresql"));\n', "", T),
    ("roles: the whole server is loaded", E, "Selection.only(Set.of(Declarations.DATABASE_ROLE), Set.of())", "Selection.EVERYTHING", T),
    ("roles: another type is loaded", E, "Selection.only(Set.of(Declarations.DATABASE_ROLE), Set.of())", 'Selection.only(Set.of("pg.database"), Set.of())', T),
    ("roles: a run of a server on its way is not reported", E, "filter(s -> s.openRun() != null)",
     'filter(s -> s.openRun() != null && !"postgresql".equals(s.connectorType()))', T),
    ("load: the last type is not the end", S, "            if (kept.size() < next.size()) {\n                return count;\n            }\n", "", T),
    ("load: the start is after the first item", S, 'new ObjectKey(t, "")', 'new ObjectKey(t, "1")', T),
    ("load: relationships are read too", S, "types(only.map(ItemTypes::relationships))", "types(Optional.<SortedSet<String>>empty())", T),
    ("load: what is not kept counts", S, "count += kept.size();", "count += next.size();", T),
    # All the bindings of a cluster (FR-094)
    ("desired: the ClusterRoleBindings are not read", F, "declared.desiredClusters().contains(c))", "false)", T),
    ("desired: they are read for every cluster", F, "declared.desiredClusters().contains(c))", "true)", T),
    ("desired: their subjects are not read", F, "binding(r.from().type(), wide)", "binding(r.from().type(), false)", T),
    ("desired: a RoleBinding without its namespace", F, 'o.type().equals(Declarations.ROLE_BINDING) ? item.text("namespace") : ""', '""', T),
    ("desired: a ClusterRoleBinding lacks a namespace", F, 'o.type().equals(Declarations.ROLE_BINDING) ? item.text("namespace") : ""', 'item.text("namespace")', T),
    ("desired: one kind for both bindings", D, '? "cluster-binding-divergence" : "binding-divergence"', '? "binding-divergence" : "binding-divergence"', T),
    ("desired: the kinds are swapped", D, '? "cluster-binding-divergence" : "binding-divergence"', '? "binding-divergence" : "cluster-binding-divergence"', T),
    ("desired: a withdrawn approval is not looked for", H, "before.stream().map(e -> new OpenFinding(new FindingKey(e.key), e.object)).toList()", "List.of()", T),
    ("desired: the document is written without the withdrawal", H, "new Evaluated(judged.declarations(), now, judged", "new Evaluated(judged.declarations(), judged.evaluation(), judged", T),
    ("desired: a missing binding has no name in the list", J, 'detail.has("expected") ? "expected" : "observed"', '"observed"', T),
    ("desired: only the kind of the detail stops a correction", K, " AND f.object_type = 'k8s.role-binding'", "", "survives"),
    ("desired: a correction for any finding of G03", K, """ AND f.object_type = 'k8s.role-binding'
                              AND f.change IN ('OPENED', 'UNCHANGED', 'CHANGED')
                              AND f.evaluation_sequence = (SELECT max(e.evaluation_sequence) FROM identivyr.governance_evaluation e))
            SELECT document #>> '{detail,problem}', document #>> '{detail,observed,source}', document #>> '{detail,observed,uid}',
                   ARRAY(SELECT concat_ws('/', s ->> 'kind', coalesce(s ->> 'namespace', ''), s ->> 'name')
                           FROM jsonb_array_elements(document #> '{detail,observed,subjects}') s)
              FROM shown WHERE document #>> '{detail,kind}' = 'binding-divergence' AND """, """
                              AND f.change IN ('OPENED', 'UNCHANGED', 'CHANGED')
                              AND f.evaluation_sequence = (SELECT max(e.evaluation_sequence) FROM identivyr.governance_evaluation e))
            SELECT document #>> '{detail,problem}', document #>> '{detail,observed,source}', document #>> '{detail,observed,uid}',
                   ARRAY(SELECT concat_ws('/', s ->> 'kind', coalesce(s ->> 'namespace', ''), s ->> 'name')
                           FROM jsonb_array_elements(document #> '{detail,observed,subjects}') s)
              FROM shown WHERE """, T),
    ("desired: what changed shows the other findings of G03", N, " AND e.object_type = 'k8s.role-binding'", "", T),
]
