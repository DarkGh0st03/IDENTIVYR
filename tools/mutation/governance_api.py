"""Faults for the governance API (M3-C).

Run: mutate_module.py apps/core-app governance_api.py   # it starts one PostgreSQL per test class
"""

FAST = ["io.identivyr.app.core.projection.GovernanceApiIT"]
SLOW = []

R, C, S = "GovernanceReader.java", "GovernanceController.java", "AdminApiSecurityConfiguration.java"
T = "killed"

FAULTS = [
    # What is read
    ("list: a finding that is not verifiable is not open", R, "e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT'))",
     "e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT', 'NOT_VERIFIABLE'))", T),
    ("list: closed findings are listed as open", R, "e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT'))", "true)", T),
    ("list: closed also gives the open ones", R, 'where.append(" AND NOT open");', "", T),
    ("list: the rule is ignored", R, 'filter.rule().ifPresent(v -> condition(where, values, "rule = ?", v));', "", T),
    ("list: the severity is ignored", R, 'filter.severity().ifPresent(v -> condition(where, values, "severity = ?", v));', "", T),
    ("list: the source is ignored", R, 'filter.source().ifPresent(v -> condition(where, values, "object_source = ?", v));', "", T),
    ("list: the page starts again at its last finding", R, ') > (?, ?)"', ') >= (?, ?)"', T),
    ("list: the last page has another one", R, "boolean more = out.size() > limit;", "boolean more = out.size() >= limit;", T),
    ("list: a finding is lost between two pages", R, "positions.get(limit - 1)", "positions.get(limit)", T),
    ("list: severity does not order", R, "WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2", "WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 1", T),
    ("finding: a closed one is shown as open", R, 'open ? "OPEN" : "CLOSED"', '"OPEN"', T),
    ("finding: it never came back", R, '"AND o.evaluation_sequence < f.opened_sequence) AS reopened "', '"AND false) AS reopened "', T),
    ("finding: always reopened", R, '"AND o.evaluation_sequence < f.opened_sequence) AS reopened "', '") AS reopened "', T),
    ("finding: last seen in the oldest evaluation", R, "ORDER BY x.evaluation_sequence DESC LIMIT 1", "ORDER BY x.evaluation_sequence LIMIT 1", T),
    ("exception: never expired", R, "!clock.instant().isBefore(", "false && clock.instant().isBefore(", T),
    ("exception: hidden", R, 'exception(JSON.readTree(r.getString("document")).path("exception"))', "null", T),
    ("exception: the one last seen", R, 'exception(JSON.readTree(r.getString("document")).path("exception"))', 'exception(shown.path("exception"))', T),
    ("exception: not looked up when nobody can see", "GovernanceHistory.java", "if (t.change() == Change.NOT_VERIFIABLE)", "if (false)", T),
    ("latest: an older document is an error of the caller", R, 'if (!document.has("controls")) {\n                throw new GovernanceUnav', 'if (false) {\n                throw new GovernanceUnav', T),
    ("audit: an encoded id is unmapped", "AdminApiEndpoints.java", "(?::|%3[Aa])", ":", T),
    ("history: equal evaluations are not grouped", R, "if (now.equals(same) && sequence == previous - 1)", "if (false)", T),
    ("history: different evaluations are grouped", R, "if (now.equals(same) && sequence == previous - 1)", "if (same != null)", T),
    ("latest: every control is evaluable", R, '.filter(x -> !x.get("evaluable").asBoolean())', ".filter(x -> false)", T),
    ("latest: the control does not name its finding", R, "blind.get(List.of(rule, source))", "null", T),
    ("latest: outcomes of every source", R, '''equals(rule)
                    && a.get("source").asString().equals(source))''', "equals(rule))", T),

    # Who may ask, and what
    ("api: a changed source is not reported", C, 'header.put("sourcesChangedSince", changed);', 'header.put("sourcesChangedSince", Set.of());', T),
    ("api: a listing goes on over another evaluation", C, "position.isPresent() && !position.get().epoch().equals(sequence)", "false", T),
    ("api: a cursor of other filters is accepted", C, "decode(cursor, CURSOR_SOURCE, view, ", 'decode(cursor, CURSOR_SOURCE, "", ', T),
    ("api: unknown parameters are ignored", C, "!known.contains(name) || ", "", T),
    ("api: a repeated parameter is accepted", C, " || values.length != 1", "", T),
    ("api: an invalid value is accepted", C, "value != null && !valid.matcher(value).matches()", "false", T),
    ("api: a read is not recorded", C, "audit.recordSuccess(token, EVENT_TYPE, target,", "if (false) audit.recordSuccess(token, EVENT_TYPE, target,", T),
    # Configured rules (FR-078)
    ("latest: no control is disabled", R, '!control.has("enabled") || control.get("enabled").asBoolean()', "true", T),
    ("latest: a control that does not say it is disabled", R, '!control.has("enabled") || control.get("enabled").asBoolean()', 'control.has("enabled")', T),
    ("latest: the disabled controls are not counted", R, ".filter(x -> !enabled(x)).count()", ".filter(x -> false).count()", T),
    # The evaluations of before (FR-103)
    ("past: the oldest first", R, "ORDER BY e.evaluation_sequence DESC", "ORDER BY e.evaluation_sequence", T),
    ("past: the first page has the oldest", R, "< ? ORDER BY evaluation_sequence DESC LIMIT ?) AS e", "< ? ORDER BY evaluation_sequence LIMIT ?) AS e", T),
    ("past: a page repeats the last row of the one before", R, "WHERE evaluation_sequence < ? ", "WHERE evaluation_sequence <= ? ", T),
    ("past: a row is lost between two pages", R, 'out.get(limit - 1).get("sequence")', 'out.get(limit).get("sequence")', T),
    ("past: the last page has another one", R, "if (out.size() <= limit) {", "if (out.size() < limit) {", T),
    ("past: the list is cut without saying so", R, "if (out.size() <= limit) {\n                return new Evaluations(latest, out, ", "if (true) {\n                return new Evaluations(latest, out.subList(0, Math.min(limit, out.size())), ", T),
    ("past: every row is the last evaluation", R, "latest.orElseThrow() == sequence", "true", T),
    ("past: an old evaluation says it is the last", R, 'put("latest", last == sequence)', 'put("latest", true)', T),
    ("past: it does not name the last one", R, 'put("latestSequence", last)', 'put("latestSequence", sequence)', T),
    ("past: the last one instead of the one asked", R, 'COLUMNS + "WHERE evaluation_sequence = ?"', 'COLUMNS + "WHERE evaluation_sequence >= ? ORDER BY evaluation_sequence DESC LIMIT 1"', T),
    ("past: one that cannot be read looks readable", R, "d.controls IS NOT NULL AS readable", "true AS readable", T),
    ("past: one that cannot be read has no blind control", R, "CASE WHEN d.controls IS NOT NULL THEN (SELECT count(*) FROM json_array_elements(d.controls) x \"\n                    + \"WHERE NOT (x ->> 'evaluable')", "CASE WHEN true THEN (SELECT count(*) FROM json_array_elements(d.controls) x \"\n                    + \"WHERE NOT (x ->> 'evaluable')", T),
    ("past: one that cannot be read has a count of objects", R, "CASE WHEN d.controls IS NOT NULL THEN json_array_length(d", "CASE WHEN true THEN json_array_length(d", T),
    ("past: one that cannot be read is an outage", C, "HttpStatus.UNPROCESSABLE_CONTENT", "HttpStatus.SERVICE_UNAVAILABLE", T),
    ("past: the list says every control is evaluable", R, "WHERE NOT (x ->> 'evaluable')::boolean)", "WHERE false)", T),
    ("past: the list hides disabled controls", R, "WHERE NOT coalesce((x ->> 'enabled')::boolean, true))", "WHERE false)", T),
    ("past: a control that does not say it is counts as disabled", R, "coalesce((x ->> 'enabled')::boolean, true)", "coalesce((x ->> 'enabled')::boolean, false)", T),
    ("events: in no order", R, "ORDER BY ordinal LIMIT ?", "ORDER BY ordinal DESC LIMIT ?", T),
    ("events: a page repeats the last of the one before", R, "AND ordinal > ? ", "AND ordinal >= ? ", T),
    ("events: the list is cut without saying so", R, "reached < events ? Optional.of(reached) : Optional.empty()", "Optional.empty()", T),
    ("events: the last page has another one", R, "reached < events ?", "reached <= events ?", T),
    ("events: those of every evaluation", R, "WHERE evaluation_sequence = ? \"\n                    + \"AND ordinal", "WHERE evaluation_sequence >= ? \"\n                    + \"AND ordinal", T),
    ("past: the list is not recorded", C, 'audit.recordSuccess(token, EVENT_TYPE, new Target("governance", "evaluations")', 'if (false) audit.recordSuccess(token, EVENT_TYPE, new Target("governance", "evaluations")', T),
    ("past: a refused read is not recorded", C, 'audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "evaluation")', 'if (false) audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "evaluation")', T),
    ("past: a cursor of another evaluation", C, 'String view = "evaluation|" + sequence;', 'String view = "evaluation|";', T),
    ("past: any number is asked", C, "!SEQUENCE.matcher(sequence).matches()", 'sequence.equals("x")', T),
    ("access: the list needs no role", S, "GovernanceController.EVALUATIONS_PATH,\n                                GovernanceController.EVALUATION_MATCHER, ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)",
     "GovernanceController.EVALUATION_MATCHER, ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)\n                        .requestMatchers(HttpMethod.GET, GovernanceController.EVALUATIONS_PATH).authenticated()", T),
    ("access: one evaluation needs no role", S, "GovernanceController.EVALUATION_MATCHER, ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)",
     "ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)\n                        .requestMatchers(HttpMethod.GET, GovernanceController.EVALUATION_MATCHER).authenticated()", T),
    ("access: any other method is let through", S, "                        .anyRequest().denyAll())", "                        .anyRequest().permitAll())", T),
    ("access: nobody signs in for the evaluations", S, "GovernanceController.EVALUATIONS_PATH,\n                                GovernanceController.EVALUATION_MATCHER, ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)",
     "ObservedChangesController.PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)\n                        .requestMatchers(HttpMethod.GET, GovernanceController.EVALUATIONS_PATH, GovernanceController.EVALUATION_MATCHER).permitAll()", T),
    ("access: a refusal of the list is unmapped", "AuditConfiguration.java", "GovernanceController.EVALUATIONS_PATH, ", "", T),
    ("access: a refusal of one evaluation is unmapped", "AuditConfiguration.java", "GovernanceController.EVALUATION_PATH,", "", T),
]
