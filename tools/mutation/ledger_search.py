"""UIR-013: deliberate faults of the search in the ledger, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/ledger_search.py 3 -pl apps/core-app -am verify -Dtest=NONE \
      '-Dit.test=LedgerSearchIT,JdbcLedgerIT' -Dfailsafe.skipAfterFailureCount=1

Needs Docker.
"""
A, E = 'apps/core-app/src/main/java/io/identivyr/app/core/', 'modules/evidence/src/main/java/io/identivyr/evidence/'
STORE, API, SEARCH, STRETCH = A + 'persistence/JdbcLedger.java', A + 'api/LedgerController.java', E + 'LedgerSearch.java', E + 'LedgerStretch.java'


def ignored(condition):
    return STORE, f'filter(sql, values, "{condition}"', f'filter(new StringBuilder(), new ArrayList<>(), "{condition}"'


M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # What matches
    ('class-ignored', *ignored('record_class = ?')),
    ('type-ignored', *ignored('event_type = ?')),
    ('outcome-ignored', *ignored('outcome = ?')),
    ('actor-ignored', *ignored('actor_id = ?')),
    ('target-type-ignored', STORE, 'filter(sql, values, "target_type = ?", search.targetType()', 'filter(new StringBuilder(), new ArrayList<>(), "target_type = ?", search.targetType()'),
    ('target-ignored', STORE, 'filter(sql, values, "target_id = ?", search.targetId()', 'filter(new StringBuilder(), new ArrayList<>(), "target_id = ?", search.targetId()'),
    ('correlation-ignored', *ignored('correlation_id = ?')),
    ('from-ignored', *ignored('occurred_at >= ?')),
    ('before-ignored', *ignored('occurred_at < ?')),
    ('from-excluded', STORE, '"occurred_at >= ?"', '"occurred_at > ?"'),
    ('before-included', STORE, '"occurred_at < ?"', '"occurred_at <= ?"'),
    ('actor-as-a-pattern', STORE, '"actor_id = ?"', '"actor_id LIKE ?"'),
    ('actor-in-any-case', STORE, '"actor_id = ?"', '"lower(actor_id) = lower(?)"'),
    ('actor-and-target-swapped', API, 'actorId, targetType, targetId, names,', 'targetId, targetType, actorId, names,'),
    ('evidence-by-default', API, 'recordClass == null ? RecordClass.AUDIT', 'recordClass == null ? RecordClass.EVIDENCE'),
    # How far
    ('two-pictures', STORE, 'connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);\n            connection.setReadOnly(true);\n            try (PreparedStatement statement = connection.prepareStatement(sql.toString()))',
     'connection.setReadOnly(true);\n            try (PreparedStatement statement = connection.prepareStatement(sql.toString()))'),
    ('stretch-not-bounded', STORE, 'afterSequence + stretch;', 'last;'),
    ('stretch-longer', API, 'STRETCH = 25_000', 'STRETCH = 50_000'),
    ('stretch-one-short', STORE, 'afterSequence + stretch;', 'afterSequence + stretch - 1;'),
    ('first-event-again', STORE, 'COLUMNS + " FROM ledger_event WHERE sequence > ? AND sequence <= ?', 'COLUMNS + " FROM ledger_event WHERE sequence >= ? AND sequence <= ?'),
    ('last-event-left-out', STORE, 'COLUMNS + " FROM ledger_event WHERE sequence > ? AND sequence <= ?', 'COLUMNS + " FROM ledger_event WHERE sequence > ? AND sequence < ?'),
    ('full-page-skips-the-rest', STORE, 'events.size() == limit ? events.getLast().sequence() : end', 'end'),
    ('through-the-last-event', STORE, 'events.size() == limit ? events.getLast().sequence() : end', 'events.isEmpty() ? end : events.getLast().sequence()'),
    ('after-the-end-goes-back', STORE, 'Math.max(last, afterSequence)', 'last'),
    ('always-complete', STRETCH, 'through >= lastSequence', 'true'),
    ('complete-one-late', STRETCH, 'through >= lastSequence', 'through > lastSequence'),
    ('end-of-the-stretch-as-the-end', STORE, ': end, last);', ': end, end);'),
    ('missing-end-unnoticed', STORE, 'if (row.getLong(1) != last)', 'if (row.getLong(1) > last)'),
    ('another-position-to-go-on', API, 'found.events().stream().map(AuditEventView::of).toList(), found.through(),',
     'found.events().stream().map(AuditEventView::of).toList(), found.lastSequence(),'),
    # What is asked
    ('unknown-parameter-ignored', API, '(SEARCH.contains(name) || PAGE.contains(name)) && ', ''),
    ('repeated-parameter-joined', API, ' && request.getParameterValues(name).length == 1', ''),
    ('position-beyond-what-json-holds', API, 'MAX_POSITION, "after"', 'Long.MAX_VALUE, "after"'),
    ('empty-period', SEARCH, '!from.isBefore(before)', 'from.isAfter(before)'),
    ('actor-not-checked', SEARCH, 'Text.require(actorId, "actor id", 256);', ''),
    ('target-not-checked', SEARCH, 'Text.require(targetId, "target id", 256);', ''),
    ('type-not-checked', SEARCH, 'Text.requireMatch(eventType, LedgerEventDraft.EVENT_TYPE, "event type");', ''),
    ('target-type-not-checked', SEARCH, 'Text.requireMatch(targetType, Target.TYPE, "target type");', ''),
    ('correlation-not-checked', SEARCH, 'Text.requireMatch(correlationId, LedgerEventDraft.CORRELATION_ID, "correlation id");', ''),
    ('time-of-another-zone', API, 'value != null && !INSTANT.matcher(value).matches()', 'false'),
    # What is recorded and said
    ('filters-not-recorded', API, '                .put("filters", filters)\n', ''),
    ('values-recorded', API, '.put("filters", filters)', '.put("filters", filters.stream().map(request::getParameter).toList())'),
    ('class-not-recorded', API, '                .put("recordClass", search.recordClass().name())\n', ''),
    ('through-not-recorded', API, '                .put("through", found.through())\n', ''),
    ('class-among-the-filters', API, ' && !name.equals("recordClass")', ''),
    ('account-without-a-search', API, '@JsonInclude(JsonInclude.Include.NON_NULL) SearchView', 'SearchView'),
    ('list-has-the-evidence', API, 'reader.readAfter(afterSequence, size, RecordClass.AUDIT)', 'reader.readAfter(afterSequence, size, null)'),
]]
