"""Deliberate faults in the midPoint connector (apps/read-plane-app), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/read-plane-app tools/mutation/midpoint_connector.py

The sources are never modified on disk. Every fault must be KILLED.
"""

P = "io.identivyr.app.readplane.connector.midpoint."
FAST = [P + "ShapeTest", P + "MidpointConnectorTest", P + "MidpointHttpsTest"]
SLOW = []

R, C, A, T, S, U = ("MidpointReader.java", "MidpointConnector.java", "MidpointApi.java", "MidpointTransport.java", "midpoint/Shape.java", "Question.java")
K = "killed"

FAULTS = [
    # The reader's own rights
    ("rights: a second assignment is accepted", R, "assignments.size() == 1 ? role(", "!assignments.isEmpty() ? role(", K),
    ("rights: another role that still works is accepted", R, '!me.objects("roleMembershipRef").stream().allMatch(r -> role(r).filter(role::equals).isPresent())', "false", K),
    ("rights: a role inside the reader's is accepted", R, 'own.has("inducement") || own.has("assignment")', 'own.has("assignment")', K),
    ("rights: an assignment of the reader's role is accepted", R, 'own.has("inducement") || own.has("assignment")', 'own.has("inducement")', K),
    ("rights: only what is missing is refused", R, "if (!rights.equals(RIGHTS) || authorizations.size() != RIGHTS.size()) {", "if (!rights.containsAll(RIGHTS)) {", K),
    ("rights: only what is too much is refused", R, "if (!rights.equals(RIGHTS) || authorizations.size() != RIGHTS.size()) {", "if (!RIGHTS.containsAll(rights)) {", K),
    ("rights: the same authorization twice is accepted", R, "!rights.equals(RIGHTS) || authorizations.size() != RIGHTS.size()", "!rights.equals(RIGHTS)", K),
    ("rights: an unknown field of an authorization is ignored", R, 'if (a.has("*") || ', "if (", K),
    ("rights: an unknown field of its object is ignored", R, ' || object.has("*") || filter.has("*")', ' || filter.has("*")', K),
    ("rights: an unknown condition is ignored", R, ' || object.has("*") || filter.has("*")', ' || object.has("*")', K),
    ("rights: a prohibition counts as a right", R, '                || a.has("decision") && !a.texts("decision").equals(List.of("allow")) || object', "                || object", K),
    ("rights: a condition on another role is accepted", R, ' || object.has("filter") && !of.equals(List.of(role))', "", K),
    ("rights: a reference that is not to a role counts as one", R, 'local(reference.text("type").orElse("")).equals("RoleType")\n                && ', "", K),
    ("rights: managing a role counts as having it", R, '\n                && local(reference.text("relation").orElse("org:default")).equals("default")', "", K),
    ("rights: an empty answer about the reader's role is no reason to stop", R, "if (page.total() != 1 || page.objects().size() != 1 || ", "if (page.objects().size() != 1 || ", K),
    ("rights: another role in the answer passes as the reader's", R, ' || !page.objects().getFirst().text("oid").equals(Optional.of(role))', "", K),
    ("rights: the second reading does not check them", R, "        rights();\n        findings.identity(instance());", "        if (findings.getClass().getSimpleName().equals(\"First\")) {\n            rights();\n        }\n        findings.identity(instance());", K),
    # Which midPoint
    ("identity: the instant is left out", R, '(FOUNDING_ROLE + "|" + made)', '(FOUNDING_ROLE + "|")', K),
    ("identity: another midPoint is accepted", C, "if (expectedIdentity.isPresent() && !expectedIdentity.get().equals(found)) {", "if (false) {", K),
    ("identity: a change between the readings goes unnoticed", C, "if (!first.identity.equals(found)) {", "if (false) {", K),
    # Nothing that was not asked for
    ("fields: one that nobody asked for is skipped", S, "            if (shape == null) {\n                throw new UnexpectedFieldException();\n            }", "            if (shape == null) {\n                p.nextToken();\n                p.skipChildren();\n                continue;\n            }", K),
    ("fields: one that comes twice is accepted", S, "if (out.put(name, values) != null) {", "if (out.put(name, values) == Map.of()) {", K),
    ("fields: what is only noted is kept", S, "out.put(name, List.of(PRESENT));", "out.put(name, List.of(String.valueOf(p.getString())));", K),
    ("fields: a translated name stops the reading", S, "p.currentToken() == JsonToken.START_OBJECT && use == Use.NAME", "false", K),
    ("fields: a translated name without its text is accepted", S, '.text("orig").orElseThrow(UnexpectedFieldException::new)', '.text("orig").orElse("")', K),
    ("fields: any text may be an object", S, "p.currentToken() == JsonToken.START_OBJECT && use == Use.NAME", "p.currentToken() == JsonToken.START_OBJECT", K),
    ("fields: the rest of an answer is ignored", S, "return p.nextToken() == null ? Optional.of(out) : Optional.empty();", "return Optional.of(out);", K),
    # The lists
    ("list: midPoint is let to ask the directory", U, '"&options=noFetch", Optional.of(of(resource, "account"', '"", Optional.of(of(resource, "account"', K),
    ("list: a page advances by what came", A, "offset = Math.addExact(offset, pageSize)", "offset = Math.addExact(offset, 1)", K),
    ("list: a short page is the last", A, "if (read.total() <= (long) offset + pageSize) {", "if (read.total() <= (long) offset + pageSize || read.objects().size() < pageSize) {", K),
    ("list: the count is not compared", R, "if (seen.size() != total) {", "if (false) {", K),
    ("list: an answer without a count is accepted", A, ' || r.total().isEmpty()', "", K),
    ("list: one that comes twice is not noticed", R, "                types.forEach(findings::moved);\n", "", K),
    ("list: accounts of another resource are accepted", R, 'if (!s.object("resourceRef").text("oid").equals(Optional.of(directory)) || ', "if (", K),
    ("list: objects of another kind are accepted", R, '!s.text("kind").equals(Optional.of(kind))', "false", K),
    ("list: objects of another intent are accepted", R, '\n                    || !s.text("intent").equals(Optional.of(intent))', "", K),
    # What is recorded
    ("facts: an identifier that is no GUID is recorded", R, "\n                    .filter(g -> GUID.matcher(g).matches())", "", K),
    ("facts: a deleted account is not marked", R, '.add("dead", s.text("dead"))', "", K),
    ("facts: accounts elsewhere are not counted", R, "elsewhere == 0 ? Optional.empty()", "true ? Optional.empty()", K),
    ("facts: a link to an account elsewhere is recorded", R, "            if (accounts.contains(account)) {", "            if (true) {", K),
    ("facts: a link to a group elsewhere is recorded", R, "            if (groups.contains(group)) {", "            if (true) {", K),
    ("origin: somebody without a channel counts", R, 'somebody && Set.of("rest", "user").contains(channel) ? "given"', 'somebody ? "given"', K),
    ("origin: nobody counts as somebody", R, 'somebody && Set.of("rest", "user").contains(channel) ? "given"', 'Set.of("rest", "user").contains(channel) ? "given"', K),
    ("origin: the directory looks like a rule", R, 'definition.text("oid").filter(directory::equals).isPresent() ? "from-directory" : "by-rule"', '"by-rule"', K),
    ("origin: every resource is the directory", R, 'definition.text("oid").filter(directory::equals).isPresent()', "true", K),
    ("origin: one of two is enough", R, "origins.size() == 1 ? ", "!origins.isEmpty() ? ", K),
    ("origin: what is not known is ignored", R, '                    origins.add("unknown");\n', "", K),
    ("gives: any step of the path counts", R, 'filter(s -> s.text("segmentOrder").equals(Optional.of("1")))', "filter(s -> true)", K),
    ("gives: the path of somebody else counts", R, 'path.object("sourceRef").text("oid").equals(Optional.of(person))', "true", K),
    ("gives: an assignment that does not exist gives a role", R, "by(r, id).filter(numbers::contains)", "by(r, id)", K),
    ("record: what could not be recorded is not said", C, "            plan.partial(Partition.SOURCE, what.type());\n", "", K),
    ("record: the assignments of a person not recorded stay complete", R, "for (ObservedType type : List.of(ASSIGNMENT, HAS_ASSIGNMENT, GIVES, HAS_ROLE, HAS_ACCOUNT)) {", "for (ObservedType type : List.of(ASSIGNMENT)) {", K),
    # Two readings
    ("twice: the first is compared with nothing", C, "        second.differences().forEach(type -> plan.weaken(Partition.SOURCE, type, ConsistencyClass.FUZZY));\n", "", K),
    ("twice: what is gone goes unnoticed", C, "            left.forEach(r -> different.add(r.observed()));\n", "", K),
    ("twice: what is new goes unnoticed", C, "            if (!left.remove(r)) {", "            if (!left.remove(r) && false) {", K),
    ("twice: what came twice in the first goes unnoticed", C, "            different.addAll(first.moved);\n", "", K),
    # Limits and the way there
    ("limit: observations", C, "if (records.size() > maxObservations) {", "if (false) {", K),
    ("limit: requests", A, "if (++requests > maxRequests) {", "if (false) {", K),
    ("limit: the size of an answer", T, "if (body.length > MAX_BODY_BYTES) {", "if (false) {", K),
    ("transport: plain HTTP is accepted", T, 'if (!"https".equals(server.getScheme()) || ', "if (", K),
    ("transport: a path is ignored", T, " || server.getRawPath() != null && !server.getRawPath().isEmpty()", "", K),
    ("transport: TLS 1.2 is accepted", T, 'new String[] {"TLSv1.3"}', 'new String[] {"TLSv1.2", "TLSv1.3"}', K),
    ("transport: redirects are followed", T, "HttpClient.Redirect.NEVER", "HttpClient.Redirect.ALWAYS", K),
    ("transport: a short password is accepted", T, "[!-~]{16,512}", "[!-~]{1,512}", K),
    ("answer: 403 is taken for an empty list", A, 'case 403 -> throw new ConnectorException(ErrorClass.AUTHORIZATION, "midpoint.forbidden");',
     'case 403 -> new Response(200, "{\\"object\\":{}}".getBytes(), java.util.OptionalLong.of(0), Duration.ZERO);', K),
]
