"""Deliberate faults in what the core loads for a question about access (apps/core-app), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/large_reading_core.py

The sources are never modified on disk. Every fault must be KILLED.
"""

L, D, J, P = "SourceLoader.java", "KubernetesDomain.java", "JdbcCurrentStateProjection.java", "PostgresqlDomain.java"
G = "LoadedSession.java"
FAST = ["io.identivyr.app.core.access.SourceLoaderTest", "io.identivyr.app.core.governance.LoadedSessionTest"]
SLOW = [f"io.identivyr.app.core.projection.{t}" for t in ("SourceLoaderIT", "CurrentStateProjectionIT", "AccessApiIT")]

T = "killed"
FAULTS = [
    ('loader: one more item than the bound', L, 'if (count > left) {',
     'if (count > left + 1) {', T),
    ('loader: what is read of the next type counts', L, '            count += kept.size();',
     '            count += next.size();', T),
    ('loader: a load in part is whole', L, '            if (only.isPresent()) {\n                throw new IllegalStateException("the evaluator reads the whole',
     '            if (false) {\n                throw new IllegalStateException("the evaluator reads the whole', T),
    ('loader: a missing type is nothing', L, 'if (only.isPresent() && !only.get().covers(needed)) {',
     'if (false) {', T),
    ('loader: a summary of a load in part', L, '        public CoverageSummary summary() {\n            whole();',
     '        public CoverageSummary summary() {', T),
    ('loader: the lists of a reader are empty', L, '            if (reader.isPresent()) {',
     '            if (false) {', T),
    ('loader: the list ends with a short page', L, '            after = Optional.of(key.apply(next.getLast()));',
     '            if (next.size() < limit) {\n                return count;\n            }\n            after = Optional.of(key.apply(next.getLast()));', T),
    ('loader: the types of the relationships are not limited', L, 'for (Optional<String> type : types(only.map(ItemTypes::relationships))) {',
     'for (Optional<String> type : types(Optional.<SortedSet<String>>empty())) {', T),
    ('projection: values are shared by their text', J, 'Object known = value == null ? null : values.size() < MOST ? values.putIfAbsent(value, value) : values.get(value);',
     'Object known = value == null ? null : value instanceof String t && t.length() == 5 ? values.putIfAbsent(5, value) : values.putIfAbsent(value, value);', T),
    ('projection: the ends of another source', J, '                ends.clear();\n',
     '', T),
    ('closed session: a type of which there is nothing gives the first items', G, '.findFirst().orElse(items.size());',
     '.findFirst().orElse(0);', T),
    ('closed session: any position is the start of a type', G, 'if (after.isPresent() && first.isEmpty() && (from',
     'if (false && (from', T),
    ('loader: what is left out is judged by the whole source', L, 'items = read(session, source, selection.only(), bounds.maxItems(), start, o -> { }, r -> { });',
     'items = read(session, source, Optional.empty(), bounds.maxItems(), start, o -> { }, r -> { });', T),
    ('loader: a source that fits is loaded whole', L, 'read(session, source, sources.get(source).only(), bounds.maxItems(), nanoTime',
     'read(session, source, Optional.empty(), bounds.maxItems(), nanoTime', T),
    ('closed session: a source read in part is taken for whole', G, '        loaded.values().forEach(SourceFacts::whole);\n',
     '', T),
]
