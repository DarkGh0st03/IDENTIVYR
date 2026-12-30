"""UIR-005: deliberate faults of the neighbours of an object, for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/identity_graph.py --workers 3

Needs Docker. The last fault changes nothing and has to survive: if Docker stops, every fault looks detected, and that one too.
"""
ROOT = 'io.identivyr.app.core.projection.'
FAST = [ROOT + 'NeighbourReadingTest']
SLOW = [ROOT + 'NeighboursIT', ROOT + 'NeighbourApiIT', 'io.identivyr.app.core.api.ApiRoutesIT']

STORE, READING, DOCUMENTS, CURSOR = 'JdbcCurrentStateProjection.java', 'NeighbourReading.java', 'ProjectionDocuments.java', 'ProjectionCursor.java'
SESSION, API = 'NeighbourSession.java', 'NeighbourController.java'
# The rule of every route, and the routes that a refusal may name, are made from this table (ADR-062).
ROUTES = 'AdminRoutes.java'
OUT = '"source_system = ? AND from_type = ? AND from_native_id = ? "'
IN = '"source_system = ? AND to_type = ? AND to_native_id = ? "'

FAULTS = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Which relationships
    ('the two directions swapped', STORE, f'Direction.OUT, {OUT},\n            NeighbourSession.Direction.IN, {IN}', f'Direction.OUT, {IN},\n            NeighbourSession.Direction.IN, {OUT}'),
    ('relationships of every source', STORE, IN, '"? <> \'\' AND to_type = ? AND to_native_id = ? "'),
    ('another type with the same identifier', STORE, IN, '"source_system = ? AND ? <> \'\' AND to_native_id = ? "'),
    ('the other end is the object itself', SESSION, 'direction == Direction.IN ? relationship.from() : relationship.to()', 'direction == Direction.OUT ? relationship.from() : relationship.to()'),
    ('the end always the one it goes to', SESSION, 'direction == Direction.IN ? relationship.from() : relationship.to()', 'relationship.to()'),
    ('the filter of the type ignored', STORE, '"AND relationship_type = ? "', '"AND ? <> \'\' "'),
    ('the filter of the direction ignored', STORE, '!filter.direction().map(d::equals).orElse(true)', 'false'),
    ('relationships gone left out', STORE, '"FROM (SELECT * FROM source_relationship WHERE " + NAMED.get(d)', '"FROM (SELECT * FROM source_relationship WHERE presence = \'OBSERVED\' AND " + NAMED.get(d)'),
    # Pages
    ('the last one again on the next page', STORE, '"AND (" + order + ") > (?, ?, ?) "', '"AND (" + order + ") >= (?, ?, ?) "'),
    ('a finished direction starts again', STORE, 'after.get().direction().compareTo(d) > 0', 'false'),
    ('the place kept for the other direction', STORE, 'after.filter(k -> k.direction() == d)', 'after'),
    ('each direction with a page of its own', STORE, 'from, n - result.size())', 'from, n)'),
    ('one too many', STORE, 'from, n - result.size())', 'from, n - result.size() + 1)'),
    ('the place without the type of the other end', STORE, 'set(s, i++, after.get().otherType());', 'set(s, i++, "");'),
    ('the order of the page backwards', STORE, '"ORDER BY s.relationship_type, s." + other + "_type, s." + other + "_native_id"', '"ORDER BY s.relationship_type DESC, s." + other + "_type, s." + other + "_native_id"'),
    ('a page of any relationships, put in order later', STORE, '"ORDER BY " + order + " LIMIT ?) s "', '"LIMIT ?) s "'),
    ('the order of the page without the identifier', STORE, '"ORDER BY " + order + " LIMIT ?) s "', '"ORDER BY relationship_type, " + other + "_type LIMIT ?) s "'),
    # Counts
    ('everything counted as gone', STORE, "count(*) FILTER (WHERE presence <> 'OBSERVED')", 'count(*)'),
    ('what is gone left out of the total', STORE, '"SELECT relationship_type, count(*), count(*)', '"SELECT relationship_type, count(*) FILTER (WHERE presence = \'OBSERVED\'), count(*)'),
    ('the counts filtered', API, 'counts.stream().map(ProjectionDocuments::count)', 'counts.stream().filter(q.filter()::admits).map(ProjectionDocuments::count)'),
    ('the matching without the filters', API, 'counts.stream().filter(q.filter()::admits).mapToLong', 'counts.stream().mapToLong'),
    ('the filter of the counts without the type', SESSION, '&& relationshipType.map(count.relationshipType()::equals).orElse(true)', ''),
    ('what remains counts this page', API, 'body.put("remaining", matching - shown);', 'body.put("remaining", matching - before);'),
    ('nothing before on every page', API, 'body.put("before", before);', 'body.put("before", 0L);'),
    ('the rest cut in silence', API, 'shown == matching ? null : cursors', 'true ? null : cursors'),
    ('a page without an end', API, 'after(neighbours.getLast().key(), shown)', 'after(neighbours.getLast().key(), before)'),
    # What it is an answer to
    ('the cursor of another object', API, 'List.of(object.type(), object.nativeId(),', 'List.of(object.type(), "",'),
    ('the cursor of another direction', API, 'filter.direction().map(NeighbourController::name).orElse("")', '""'),
    ('the cursor of another type', API, 'filter.relationshipType().orElse("")))', '""))'),
    ('two publications in one list', API, 'position.isPresent() && !position.get().epoch().equals(epoch)', 'false'),
    ('each page at its own time', API, 'position.map(Position::evaluatedAt).orElse(now)', 'now'),
    ('the token repeats the question', CURSOR, 'name + ":" + JdbcCurrentStateProjection.digest(JSON.writeValueAsString(parts))', 'name + ":" + JSON.writeValueAsString(parts)'),
    ('an object that nothing names', API, 'object.isEmpty() && counts.isEmpty()', 'false'),
    ('an end never published is unknown', API, 'object.isEmpty() && counts.isEmpty()', 'object.isEmpty()'),
    # Complete, or not read
    ('objects read as relationships', READING, 'e.entry().kind() == Kind.RELATIONSHIP && ', ''),
    ('a type that is not configured', READING, ' && e.inConfiguredScope()', ''),
    ('any result is complete', READING, 'e.latestResult() == EntryResult.COMPLETE_ELIGIBLE && ', ''),
    ('an old reading is complete', READING, ' && e.freshness().state() == FreshnessState.FRESH', ''),
    ('two runs of one instant', READING, 'Reason.RUN_ORDER_AMBIGUOUS::equals', 'r -> false'),
    ('complete although a type is not', READING, 'reasons.isEmpty() && types.stream().allMatch(TypeReading::complete)', 'reasons.isEmpty()'),
    ('complete although the object was never read', READING, 'reasons.isEmpty() && types.stream()', 'types.stream()'),
    ('a source that is no longer configured', READING, 'if (!source.configured()) {', 'if (false) {'),
    ('an identity in question', READING, 'EvidenceCurrency.conflict(source.identityConfidence())', 'false'),
    ('an object that is not there now', READING, 'object.get().applicability() != Applicability.CONTEMPORARY', 'false'),
    ('nothing configured is complete', READING, 'source.configured() && types.isEmpty()', 'false'),
    ('partitions not counted', READING, 'partitions.size(),', '1,'),
    ('reasons without the type they are about', DOCUMENTS, 'd.put("reasons", t.reasons().stream().map(ProjectionDocuments::gap).toList());', 'd.put("reasons", List.of());'),
    ('an object in doubt without the reason', DOCUMENTS, 'm.put("findings", o == null ? List.of() : findings(o.findings()));\n        m.put("evidence", o == null', 'm.put("findings", List.of());\n        m.put("evidence", o == null'),
    # Who it is about
    ('an identity never observed', API, 'return observed && type.equals', 'return type.equals'),
    ('an identity for every type', API, 'type.equals(IdentityConfiguration.ANCHOR_TYPE) && ', ''),
    ('an identity from any source', API, ' && authoritativeSource.filter(source::equals).isPresent()', ''),
    ('facts in the answer', DOCUMENTS, '        m.put("identityConfidence", o == null ? null : o.identityConfidence().name());\n        m.put("identityId", identityId);',
     '        m.put("identityConfidence", o == null ? null : o.identityConfidence().name());\n        m.put("identityId", identityId);\n        m.put("facts", o == null ? null : o.applicableVersion().facts());'),
    ('the other end always observed', DOCUMENTS, 'end.put("observed", other.resolved());', 'end.put("observed", true);'),
    ('the object always observed', DOCUMENTS, 'm.put("observed", o != null);\n        m.put("partition"', 'm.put("observed", true);\n        m.put("partition"'),
    # Record, role and measure
    ('the record says which object', API, '.put("limit", question.limit())', '.put("limit", question.limit()).put("nativeId", question.object().nativeId())'),
    ('the record counts what matches as returned', API, '.put("returned", page.returned())', '.put("returned", page.body().size())'),
    ('the record never says continued', API, '.put("continued", position.isPresent())', '.put("continued", false)'),
    ('a refusal without a record', API, 'audit.recordTellingFailure(token, ProjectionController.EVENT_TYPE, target, Payload.builder().put("view", VIEW)\n                    .put("source", question.source())\n                    .put("result", page.refusal()).build(), request);', ''),
    ('an answer without a record', API, 'audit.recordSuccess(token, ProjectionController.EVENT_TYPE, target, Payload.builder()\n                .put("view", VIEW)\n                .put("source", question.source())\n                .put("limit", question.limit())\n                .put("returned", page.returned())\n                .put("continued", position.isPresent())\n                .put("evaluatedAt", at.toString())\n                .build(), request);', ''),
    ('the route not released', ROUTES, '            get(NeighbourController.PATH, Need.READ),\n', ''),
    ('the auditor of the ledger sees it', ROUTES, 'get(NeighbourController.PATH, Need.READ)', 'get(NeighbourController.PATH, Need.SESSION)'),
    ('a larger page than allowed', API, 'MAX_LIMIT = 200', 'MAX_LIMIT = 500'),
    ('another page when none is asked for', API, 'DEFAULT_LIMIT = 50', 'DEFAULT_LIMIT = 20'),
    ('a longer identifier', API, 'nativeId.length() > NativeId.MAX_LENGTH', 'nativeId.length() > 2 * NativeId.MAX_LENGTH'),
    ('any direction', API, 'throw new InvalidRequestException("direction must be out or in");', 'return Direction.OUT;'),
]] + [('control: nothing is changed', API, 'private static final String VIEW = "neighbours";', 'private static final String VIEW = "neigh" + "bours";', 'survives')]
