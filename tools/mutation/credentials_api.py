"""Faults for the list of the credentials through the API (UIR-004).

Run: mutate_module.py apps/core-app credentials_api.py   # it starts one PostgreSQL per fault
"""

FAST = ["io.identivyr.app.core.command.ReportNamesTest", "io.identivyr.app.core.projection.CredentialsApiIT"]
SLOW = ["io.identivyr.app.core.api.ApiRoutesIT"]

L, C, N = "CredentialsList.java", "CredentialsController.java", "ReportNames.java"
S, A = "AdminApiSecurityConfiguration.java", "AdminRoutes.java"
T = "killed"
# The rule of every route is made in one loop from AdminRoutes (ADR-062).
RULE = "if (route.need() == AdminRoutes.Need.ACT) {"

FAULTS = [
    # The same as the command
    ("same: the scope of the question is not given to the report", L, "new Options(false, query.source(), query.system(), new String[0])",
     "new Options(false, Optional.empty(), Optional.empty(), new String[0])", T),
    ("same: the page begins again at its last row", L, "wanted.subList(Math.min(from, to), to)", "wanted.subList(Math.min(Math.max(0, from - 1), to), to)", T),
    ("same: the last page has another one", L, "to < wanted.size() ? Optional.of(to)", "to <= wanted.size() ? Optional.of(to)", T),
    ("same: what is missing of an object is said of its source", L, 'missing.get("about") == null || missing.get("about").equals(missing.get("source"))', "true", T),
    ("same: what is missing of a source is not said", L, "missing.stream().filter(CredentialsList::aboutSource)", "missing.stream().filter(m -> false)", T),
    ("same: the objects that were not read are not counted", L, 'unread.put("objects", counted(objects));', 'unread.put("objects", List.of());', T),
    ("same: the whole count is that of the filter", L, 'counts.put("credentials", credentials.size());', 'counts.put("credentials", wanted.size());', T),
    ("same: the limits say that no reading is recorded", L, "Stream.of(TRACE)", "Stream.of(CredentialsReport.NO_TRACE)", T),
    ("same: a field without a name is let through", N, 'if (name.contains("_")) {', "if (false) {", T),
    ("same: a name is not translated", L, 'Map.entry("last_sign_in", "lastSignIn")', 'Map.entry("last_sign_in", "lastSignin")', T),
    # Filters
    ("filter: the expiry of the account is that of the password", L, 'is(query.accountExpiry(), row.get("account_expiry"))',
     'is(query.accountExpiry(), row.get("password_expiry"))', T),
    ("filter: the persistence is ignored", L, 'is(query.persistent(), row.get("persistent"))', "true", T),
    ("filter: a date is part of the word", L, 'String.valueOf(value).split(":", 2)[0]', "String.valueOf(value)", T),
    ("filter: an object of another type has the row", L, 's.get("kind").equals(query.subject().get().type()) && ', "", T),
    ("filter: what is missing is listed for every object", L, "query.subject().isEmpty() || about(query.subject().get()).equals(m.get(\"about\"))", "true", T),
    # Why there is no row
    ("why: a source read in part has not observed the object", L, 'if (!"complete".equals(source.get("reading"))) {', "if (false) {", T),
    ("why: an object that was not read was not observed", L, 'if (missing.stream().anyMatch(m -> about(subject).equals(m.get("about")))) {', "if (false) {", T),
    ("why: dates that were not collected were not observed", L, '"ad-dates-not-collected".equals(m.get("reason"))', "false", T),
    ("why: a ServiceAccount without a row was not observed", L, 'system.equals("kubernetes") ? "names-no-secret-or-not-observed" : "not-observed"', '"not-observed"', T),
    ("why: a row that a filter hides is explained as absent", L, "query.list() == Which.CREDENTIALS && ofSubject.isEmpty()",
     "query.list() == Which.CREDENTIALS && wanted.isEmpty()", T),
    # Pages
    ("page: it goes on over a source that changed", L, "expected.isPresent() && !expected.get().equals(epoch)", "false", T),
    ("page: a discovery of any source ends the list", L, "read.forEach(s -> epochs.put(String.valueOf(s.get(\"source\")), "
     "session.source(String.valueOf(s.get(\"source\"))).map(SourceState::epoch).orElse(\"\")));", "epochs.putAll(session.context().epochs());", T),
    ("page: it is of now and not of the first page", C, "Instant at = position.map(Position::evaluatedAt).orElse(now);", "Instant at = now;", T),
    ("page: a cursor goes with another list", C, "query.persistent().orElse(\"\"), query.list().name(),", "query.persistent().orElse(\"\"), \"\",", T),
    ("page: a cursor goes with another object", C, "query.subject().map(Subject::nativeId).orElse(\"\"));", "\"\");", T),
    # What is asked, and what is recorded
    ("asked: an object without its source", C, "type.isPresent() && source.isEmpty()", "false", T),
    ("asked: a type without an identifier", C, "type.isPresent() != nativeId.isPresent()", "nativeId.isPresent() && type.isEmpty()", T),
    ("record: the read is not recorded", C, "audit.recordSuccess(token, EVENT_TYPE, target,", "if (false) audit.recordSuccess(token, EVENT_TYPE, target,", T),
    ("record: a refusal is not recorded", C, "audit.recordFailure(token, EVENT_TYPE, new Target(", "if (false) audit.recordFailure(token, EVENT_TYPE, new Target(", T),
    ("record: the object that was asked for is in the record", C, '.put("oneObject", query.subject().isPresent());',
     '.put("oneObject", query.subject().map(Subject::nativeId).orElse("false"));', T),
    ("record: a key that is not a source is recorded", C, 'new Target("access", "credentials"), asked(query).put("result", "refused")',
     'new Target("source_system", query.source().orElse("x")), asked(query).put("result", "refused")', T),
    ("access: the list needs no role", S, RULE, 'if (route.path().equals("/api/v1/admin/access/credentials")) { requests.authenticated(); } else ' + RULE, T),
    ("access: the auditor reads the list", A, "get(CredentialsController.PATH, Need.READ)", "get(CredentialsController.PATH, Need.SESSION)", T),
    ("access: the list is not a route", A, "            get(CredentialsController.PATH, Need.READ),\n", "", T),
]
