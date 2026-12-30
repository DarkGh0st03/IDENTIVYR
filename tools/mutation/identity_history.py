"""Faults for the history of the HR data of one identity (FR-026).

Run: mutate_module.py apps/core-app identity_history.py   # it starts one PostgreSQL per test class
"""

FAST = ["io.identivyr.app.core.projection.IdentityHistoryIT"]
SLOW = []

R, C, S = "IdentityHistoryReader.java", "IdentityHistoryController.java", "AdminApiSecurityConfiguration.java"
T = "killed"
# The rule of every route is made in one loop from AdminRoutes (ADR-062).
RULE = "if (route.need() == AdminRoutes.Need.ACT) {"


def anyone(path, rule="authenticated"):
    return f'if (route.path().equals("/api/v1/admin{path}")) {{ requests.{rule}(); }} else ' + RULE


FAULTS = [
    # Order and pages
    ("order: oldest first", R, "oldestFirst.subList(start, end).reversed()", "oldestFirst.subList(start, end)", T),
    ("order: that of the connector's dates", R, "ORDER BY closed_at, run_id", "ORDER BY started_at, run_id", T),
    ("order: by the end of the run", R, "ORDER BY closed_at, run_id", "ORDER BY finished_at DESC, run_id", T),
    ("pages: counted from the newest", R, "before.map(b -> b - 1).orElse(oldestFirst.size())",
     "before.map(b -> oldestFirst.size() - limit).orElse(oldestFirst.size())", T),
    ("pages: the last entry is repeated", R, "before.map(b -> b - 1)", "before.map(b -> b)", T),
    ("pages: one entry is lost", R, "before.map(b -> b - 1)", "before.map(b -> b - 2)", T),
    ("pages: the last page has another one", R, "start > 0 ?", "start >= 0 ?", T),
    ("pages: the end is not said", R, "start > 0 ? Optional.of(start + 1) : Optional.empty()", "Optional.empty()", T),
    ("pages: the cursor of another person", C, 'String view = "history|" + id;', 'String view = "history|";', T),
    ("pages: no largest limit", C, "parsed <= MAX_LIMIT", "parsed <= 999", T),
    # What a step is
    ("a version is skipped", R, "next != null ? Change.CHANGED : null;", "next != null && next.number() != 3 ? Change.CHANGED : null;", T),
    ("an equal run is a step", R, "next != null ? Change.CHANGED : null;", "Change.CHANGED;", T),
    ("the date of the server", R, "SELECT run_id, observation_id, observed_at, partition FROM object_observation \"",
     "SELECT run_id, observation_id, (SELECT b.received_at + interval '1 minute' FROM observation_run b WHERE b.run_id = x.run_id) AS observed_at, "
     "partition FROM object_observation x \"", T),
    ("the date of the end of the run", R, "Optional.of(sighting.observedAt())", "Optional.of(run.finishedAt())", T),
    ("an absence has a date of observation", R, "Change.NOT_OBSERVED, Optional.empty(), Optional.empty()",
     "Change.NOT_OBSERVED, Optional.of(run.finishedAt()), Optional.empty()", T),
    ("a return is a change", R, "!present ? Change.OBSERVED_AGAIN :", "", T),
    ("a return hides what changed", R, "next == null || version == null ? List.of()", "next == null || version == null || !present ? List.of()", T),
    # Absences
    ("absence: another boundary", R, "&& run.boundary() != null && Arrays.equals(run.boundary(), last.boundary())", "", T),
    ("absence: another instance", R, "&& run.instance().equals(last.instance())", "", T),
    ("absence: another type of connector", R, " && run.type().equals(last.type())", "", T),
    ("absence: another source behind the same name", R, "\n                    && Objects.equals(run.sourceIdentity(), last.sourceIdentity())", "", T),
    ("absence: any run", R, "NegativeObservationPolicy.assess(run.mode(), run.outcome(), entry) == Eligibility.ELIGIBLE", "true", T),
    ("absence: a partial sighting does not count", R, "            last = run;\n", "            last = run.outcome() == RunOutcome.PARTIAL && last != null ? last : run;\n", T),
    ("absence: said again by every run", R, "} else if (present && notSeen(run)) {", "} else if (last != null && notSeen(run)) {", T),
    ("absence: runs that were not published", R, "WHERE source_system = ? AND status = 'PUBLISHED'",
     "WHERE source_system = ? AND outcome IS NOT NULL", T),
    ("agreement: read in two snapshots", R, "ISOLATION LEVEL REPEATABLE READ, READ ONLY", "ISOLATION LEVEL READ COMMITTED, READ ONLY", T),
    ("agreement: the refusal is not recorded", C, '''audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history").put("result", "refused")''',
     '''if (false) audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history").put("result", "refused")''', T),
    ("limits: not observed is not said not to be deleted", C, '''            "not-observed-is-not-deleted", ''', "            ", T),
    ("agreement: not checked", R, "        history.mustEndAs(person);\n", "", T),
    ("agreement: the number of the version is not checked", R, "used != person.currentVersion() || ", "", T),
    # Personal data
    ("personal: the name is given", R, 'List.of("employment_status", "hire_date", "termination_date")',
     'List.of("employment_status", "hire_date", "termination_date", "display_name")', T),
    ("personal: every value is given", R, "                values.keySet().retainAll(SHOWN);\n", "", T),
    ("personal: another fact is named", R, "SHOWN.contains(name) || NAMED.contains(name) ? name : OTHER", "name", T),
    ("personal: another fact is ignored", R, "                changed.add(SHOWN.contains(name) || NAMED.contains(name) ? name : OTHER);",
     "                if (SHOWN.contains(name) || NAMED.contains(name)) {\n                    changed.add(name);\n                }", T),
    ("personal: the title is not said to change", R, 'List.of("display_name", "title")', 'List.of("display_name")', T),
    ("personal: the employee number in the message", R, '"the published runs do not give the recorded presence of a person"',
     '"the published runs do not give the recorded presence of a person " + person.nativeId()', T),
    # Who, and what is recorded
    ("access: no role", S, RULE, anyone("/identity/history"), T),
    ("access: not a route", "AdminRoutes.java", "            get(IdentityHistoryController.PATH, Need.READ),\n", "", T),
    ("audit: the read is not recorded", C, "audit.recordSuccess(", "if (false) audit.recordSuccess(", T),
    ("audit: an unknown person is not recorded", C, 'audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history")\n',
     'if (false) audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history")\n', T),
    ("capacity: not used", C, "identity.withCapacity(() ->\n                    history.read(source, id, position.map(p -> Integer.parseInt(p.after().getFirst())), size))",
     "history.read(source, id, position.map(p -> Integer.parseInt(p.after().getFirst())), size)", T),
]
