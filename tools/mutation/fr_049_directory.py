"""FR-049: deliberate faults in what a principal of Active Directory reaches, for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/fr_049_directory.py

The rules of access themselves are those of the forward question, whose faults are in m2_8_directory.py. Those of the API are in fr_048_049_api.py.
"""
D = 'DirectoryReach.java'
FAST = ['io.identivyr.access.directory.DirectoryReachTest']
SLOW = ['io.identivyr.access.directory.DirectoryReachPropertiesTest']

FAULTS = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('person-answered', D, 'if (!supports(principal) || !principal.source().equals(facts.source())) {', 'if (!principal.source().equals(facts.source())) {'),
    ('contradicted-principal-listed', D, 'if (facts.contradicts(who)) {', 'if (who == null) {'),
    ('contradicted-group-in-silence', D, '                    cause(new Reason("object-type-contradicted", name(group(g))), Set.of(g));\n', ''),
    ('contradicted-group-listed', D, '                    contradicted.add(g);\n', ''),
    ('open-groups-not-looked-for', D, '                undecided();\n', ''),
    ('doubtful-lines-not-counted', D, '            lines.stream().filter(l -> !l.confirmed()).forEach(l -> open.add(l.group().nativeId()));\n', ''),
    ('confirmed-counted-as-open', D, '            open.removeAll(confirmed);\n', ''),
    ('always-observed', D, 'new Answer(who, facts.knows(who.nativeId()),', 'new Answer(who, true,'),
    ('open-groups-not-named', D, 'open.stream().map(this::group).toList(),', 'List.of(),'),
    ('contemporary-way-not-looked-for', D, '            runs.forEach(r -> tiers.add(e -> premise(e) && e.contemporary() && r.equals(e.run())));\n', ''),
    ('runs-mixed-as-contemporary', D, 'e.contemporary() && r.equals(e.run())', 'e.contemporary()'),
    ('doubtful-membership-certain', D, 'return e.usable() && !facts.contradicts(e.from()) && !facts.contradicts(e.to());', 'return !facts.contradicts(e.from()) && !facts.contradicts(e.to());'),
    ('contradicted-group-on-the-way', D, 'return e.usable() && !facts.contradicts(e.from()) && !facts.contradicts(e.to());', 'return e.usable();'),
    ('doubtful-lines-left-out', D, 'Map<String, Edge> way = up(e -> true);', 'Map<String, Edge> way = up(this::premise);'),
    ('direct-only', D, '                            todo.add(e.to().nativeId());\n                        }\n                    }\n                }\n                first = false;', '                            work.step();\n                        }\n                    }\n                }\n                first = false;'),
    ('primary-group-of-a-group', D, '(first || e.name().equals(DirectoryFacts.MEMBER_OF) && facts.canHaveMembers(e.from()))', '(first || facts.canHaveMembers(e.from()))'),
    ('farthest-first', D, 'String at = todo.remove();\n                for (Edge e : facts.parents(at)) {\n                    work.step();\n                    // The', 'String at = todo.removeLast();\n                for (Edge e : facts.parents(at)) {\n                    work.step();\n                    // The'),
    ('lines-not-bounded', D, 'if (to.size() == maxLines) {', 'if (to.size() == maxLines + 1) {'),
    ('values-not-bounded', D, 'if (values + line.values() > maxValues) {', 'if (values + line.values() > maxValues + 1) {'),
    ('two-runs-in-silence', D, 'findings.add("cross-consistency-scope");', 'findings.size();'),
    ('doubt-without-its-reason', D, 'return new Line(group(group), how(path), false, null, Collections.unmodifiableSet(why), through(path));', 'return new Line(group(group), how(path), false, null, Set.of(), through(path));'),
    ('superseded-as-unknown', D, ': e.superseded() ? ConnectorVersion.SUPERSEDED\n                    : "premise-unknown", name(e))', ': "premise-unknown", name(e))'),
    ('nested-as-direct', D, 'return path.size() > 1 ? How.NESTED :', 'return path.size() > 2 ? How.NESTED :'),
    ('primary-group-as-direct', D, 'path.getFirst().name().equals(DirectoryFacts.PRIMARY_GROUP) ? How.PRIMARY_GROUP : How.DIRECT', 'path.getFirst().name().isEmpty() ? How.PRIMARY_GROUP : How.DIRECT'),
    ('way-left-out', D, 'return path.stream().limit(path.size() - 1).map(Edge::to).toList();', 'return path.stream().limit(0).map(Edge::to).toList();'),
    ('unread-group-in-silence', D, '                    unread.add(id);\n', ''),
    ('unread-group-without-those-above', D, 'Set<String> above = named < MAX_NAMED ? above(Set.of(id)) : Set.of();', 'Set<String> above = named < MAX_NAMED ? Set.of(id) : Set.of();'),
    ('more-unread-groups-in-silence', D, '                cause(new Reason("more-reasons", "member-list-not-observed"), above(more));\n', ''),
    ('containers-that-are-no-group-left-out', D, '            facts.principals().stream().filter(facts::canHaveMembers).forEach(p -> containers.add(p.nativeId()));\n', ''),
    ('coverage-in-silence', D, '                    why.forEach(r -> cause(r, above));\n', ''),
    ('coverage-of-groups-not-looked-at', D, 'List.of(new EntryKey(subtree, Kind.OBJECT, DirectoryFacts.GROUP), new EntryKey(', 'List.of(new EntryKey('),
    ('coverage-of-members-not-looked-at', D, 'DirectoryFacts.GROUP), new EntryKey(subtree, Kind.RELATIONSHIP, DirectoryFacts.MEMBER_OF)));', 'DirectoryFacts.GROUP)));'),
    ('primary-group-not-looked-at', D, '            primaryGroup();\n', ''),
    ('group-has-a-primary-group', D, 'if (who.type().equals(DirectoryFacts.GROUP) && facts.knows(who.nativeId())) {', 'if (who.type().isEmpty()) {'),
    ('unknown-primary-group-in-silence', D, '                why.add(new Reason("primary-group-not-observed", name(who)));\n', ''),
    ('superseded-primary-group-in-silence', D, 'e -> why.add(new Reason(ConnectorVersion.SUPERSEDED, name(e)))', 'e -> why.size()'),
    ('superseded-coverage-in-silence', D, 'entries.stream().filter(facts::superseded)', 'entries.stream().limit(0).filter(facts::superseded)'),
    ('above-one-level-only', D, '&& out.add(e.to().nativeId())) {\n                        todo.add(e.to().nativeId());', '&& out.add(e.to().nativeId())) {\n                        work.step();'),
    ('work-not-counted', D, '            work.steps(facts.principals().size() + facts.entries().size());\n', ''),
]]
# What makes no difference: the provenance of the evaluator refuses another source by itself; and an id that is both an account and a group on
# the way is contradicted, so it can have members.
FAULTS += [
    ('another-source-answered', D, 'if (!supports(principal) || !principal.source().equals(facts.source())) {', 'if (!supports(principal)) {', 'survives'),
    ('account-has-members', D, '(first || e.name().equals(DirectoryFacts.MEMBER_OF) && facts.canHaveMembers(e.from()))', '(first || e.name().equals(DirectoryFacts.MEMBER_OF))', 'survives'),
    ('above-by-an-account', D, 'if (e.name().equals(DirectoryFacts.MEMBER_OF) && facts.canHaveMembers(e.from()) && out', 'if (e.name().equals(DirectoryFacts.MEMBER_OF) && out', 'survives'),
]
