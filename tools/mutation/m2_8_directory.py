"""M2-8: deliberate faults in the Active Directory membership evaluator, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/m2_8_directory.py 3 -o -pl modules/access -am test -DargLine=-Xmx1g -Dsurefire.skipAfterFailureCount=1 \
      -Dtest='GoldenCasesTest,Directory*Test,GeneratedDirectoriesTest'

The first seventeen are the mistakes of the preparation (ad_golden_cases.py), under the names they have there.
"""
D = 'modules/access/src/main/java/io/identivyr/access/directory/'
E, F = D + 'DirectoryMembershipEvaluator.java', D + 'DirectoryFacts.java'
V = D + 'ConnectorVersion.java'
READ_PRIMARY = 'List<Edge> read = all.stream().filter(Edge::usable).toList();'
KEEP = '            if (!present(r.applicability()) || !r.type().equals(MEMBER_OF) && !r.type().equals(PRIMARY_GROUP)) {'
COVERAGE = '        coverage.forEach(c -> entries.add(DependencySet.Entry.of(source, c)));'
ENTRY = 'io.identivyr.observation.projection.Projection.CoverageEntryState'
RESULT = 'io.identivyr.observation.projection.Projection.EntryResult.'


def as_complete(result):
    """Entries with this result are taken as read whole."""
    return ('        coverage.forEach(c -> entries.add(DependencySet.Entry.of(source, c.latestResult() != ' + RESULT + result + ' ? c\n'
            '                : new ' + ENTRY + '(c.entry(), c.inConfiguredScope(), c.requestedByLatestAttempt(), ' + RESULT + 'COMPLETE_ELIGIBLE, c.latestAttempt(),\n'
            '                        c.latestCoverage(), c.latestPositive(), c.latestEligibleForAbsence(), c.latestPositiveEligibility(), c.freshness(), c.findings(), c.scope()))));')


OPEN_LIST = ('                    name(open, new Reason("member-list-not-observed", DirectoryFacts.GROUP + "/" + id));\n'
             '                    membership(residual, id);\n')
OPEN_PRIMARY = ('                name(open, new Reason("primary-group-not-observed", DirectoryMembershipEvaluator.name(who)));\n            }\n'
                '            groups.forEach(id -> membership(residual, id));\n')
NOT_REPRESENTABLE = ('            return unknown(query, provenance, Reason.of(NOT_REPRESENTABLE.get(who.type())));')

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('primary-ignored', F, KEEP, KEEP.replace(' && !r.type().equals(PRIMARY_GROUP)', '')),
    ('primary-of-computers-ignored', F, KEEP, KEEP.replace('!present(r.applicability())',
     '!present(r.applicability()) || r.type().equals(PRIMARY_GROUP) && r.from().type().equals(COMPUTER)')),
    ('distribution-excluded', F, '            type(o.nativeId(), o.type());\n',
     '            if (o.applicableVersion() != null && "false".equals(o.applicableVersion().facts().get("security_enabled"))) {\n'
     '                members.put(o.nativeId(), new ArrayList<>() {\n                    @Override\n                    public boolean add(Edge e) {\n'
     '                        return false;\n                    }\n                });\n            }\n            type(o.nativeId(), o.type());\n'),
    ('unknown-type-has-no-members', F, '!WITHOUT_MEMBERS.contains(ref.type())', 'ref.type().equals(GROUP)'),
    ('contact-may-have-members', F, 'Set.of(USER, COMPUTER, "ad.contact")', 'Set.of(USER, COMPUTER)'),
    ('direct-only', E, '                        todo.add(e.from().nativeId());', '                        todo.size();'),
    ('direction-ignored', F, '            parents.computeIfAbsent(e.from().nativeId(), k -> new ArrayList<>()).add(e);\n',
     '            parents.computeIfAbsent(e.from().nativeId(), k -> new ArrayList<>()).add(e);\n'
     '            Edge back = new Edge(e.name(), e.to(), e.from(), e.partition(), e.applicability(), codes, e.observation(), e.superseded());\n'
     '            members.computeIfAbsent(back.to().nativeId(), k -> new ArrayList<>()).add(back);\n'
     '            parents.computeIfAbsent(back.from().nativeId(), k -> new ArrayList<>()).add(back);\n'),
    ('disabled-excluded', F, '            type(o.nativeId(), o.type());\n',
     '            if (o.applicableVersion() != null && "true".equals(o.applicableVersion().facts().get("account_disabled"))) {\n'
     '                parents.put(o.nativeId(), new ArrayList<>() {\n                    @Override\n                    public boolean add(Edge e) {\n'
     '                        return false;\n                    }\n                });\n            }\n            type(o.nativeId(), o.type());\n'),
    ('foreign-denied', E, '        if (NOT_REPRESENTABLE.containsKey(who.type())) {\n' + NOT_REPRESENTABLE,
     '        if (NOT_REPRESENTABLE.containsKey(who.type())) {\n            Set<EntryKey> k = new TreeSet<>();\n            memberList(k, facts.subtree(group.nativeId()));\n'
     '            return AccessResult.noPath(query, layer(), DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), k)), facts.entries()), provenance);'),
    ('partial-is-complete', F, COVERAGE, as_complete('PARTIAL')),
    ('failed-is-complete', F, COVERAGE, as_complete('FAILED')),
    ('uncovered-is-empty', E, OPEN_LIST, ''),
    ('fuzzy-denies', F, COVERAGE, as_complete('COMPLETE_NOT_ELIGIBLE')),
    ('only-the-target-is-checked', E, 'List<String> groups = leading.keySet().stream().sorted().toList();', 'List<String> groups = List.of(target.nativeId());'),
    ('any-gap-opens-everything', E, '            primaryGroup(groups, open, residual, relied);\n',
     '            primaryGroup(groups, open, residual, relied);\n            subtrees.forEach(s -> memberList(relied, s));\n'),
    ('unread-primary-ignored', E, OPEN_PRIMARY, '            }\n'),
    ('everybody-in-domain-users', E, OPEN_PRIMARY, '            }\n            relied.add(new EntryKey(subtrees.iterator().next(), Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP));\n'),
    ('groups-are-not-subjects', E, 'Set.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP)', 'Set.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER)'),
    ('path-needs-full-coverage', E, '                    return new Confirmed(query, layer(), witness(path), provenance);',
     '                    return DependencySet.resolve(dependencies(query), facts.entries()).blocking().isEmpty()\n'
     '                            ? new Confirmed(query, layer(), witness(path), provenance) : absent(possible, any);'),
    # Others
    ('unknown state is usable', F, 'Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN)', 'Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN, Applicability.UNKNOWN)'),
    ('uncertain is contemporary', F, 'return usable() && applicability == Applicability.CONTEMPORARY;', 'return usable();'),
    ('uncertain is not usable', F, 'Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN)', 'Set.of(Applicability.CONTEMPORARY)'),
    ('unknown is dropped', F, 'return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;', 'return USABLE.contains(a);'),
    ('absent stays', F, 'return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;', 'return true;'),
    ('group of an unknown state counts as read', F, 'o.type().equals(GROUP) && USABLE.contains(o.applicability())', 'o.type().equals(GROUP)'),
    ('type of an end not looked at', F, '    private EntityRef ref(EndpointState e) {\n        type(e.nativeId(), e.type());\n', '    private EntityRef ref(EndpointState e) {\n'),
    ('contradiction unnoticed', F, '            contradicted.add(id);', '            contradicted.size();'),
    ('contradicted object has no members', F, 'return !WITHOUT_MEMBERS.contains(ref.type()) || contradicted.contains(ref.nativeId());', 'return ref.type().equals(GROUP);'),
    ('contradicted end is a premise', E, 'return e.usable() && !facts.contradicts(e.from()) && !facts.contradicts(e.to());', 'return e.usable();'),
    ('contradiction called unknown', E, 'e.usable() ? "object-type-contradicted" : unusable(e)', 'unusable(e)'),
    ('parents unsorted', F, '        parents.values().forEach(l -> l.sort(Edge.ORDER));\n', ''),
    ('other domain ignored', E, '        if (!who.source().equals(group.source())) {', '        if (false) {'),
    ('facts of another source', E, '        if (!group.source().equals(facts.source())) {', '        if (false) {'),
    ('any provenance', E, "        if (!provenance.evaluator().equals(NAME)", "        if (false && !provenance.evaluator().equals(NAME)"),
    ('GUID spelling', E, '        if (!GUID.matcher(who.nativeId()).matches() || !GUID.matcher(group.nativeId()).matches()) {', '        if (false) {'),
    ('any resource', E, '        if (!group.type().equals(DirectoryFacts.GROUP)) {', '        if (false) {'),
    ('any action', E, '        if (!query.action().equals(MEMBER)) {', '        if (false) {'),
    ('any principal', E, '        if (!isPrincipal(who.type())) {', '        if (false) {'),
    ('type of subject and target not checked', E, '            if (facts.contradicts(ref)) {', '            if (false) {'),
    ('one step too many', E, 'if (++steps > maxSteps)', 'if (steps++ > maxSteps)'),
    ('one step too few', E, 'if (++steps > maxSteps)', 'if (++steps >= maxSteps)'),
    ('bound may be zero', E, 'if (maxSteps < 1)', 'if (maxSteps < 0)'),
    ('primary group of a member leads on', E, 'if (!e.name().equals(DirectoryFacts.MEMBER_OF)) {', 'if (false) {'),
    ('longest first', E, '.min(Comparator.comparingInt(', '.max(Comparator.comparingInt('),
    ('distance wrong', E, 'distance.get(group) + 1) == null', '1) == null'),
    ('depth first', E, 'String group = todo.remove();', 'String group = todo.removeLast();'),
    ('runs mixed', E, 'premise(e) && e.contemporary() && r.equals(e.run())', 'premise(e) && e.contemporary()'),
    ('no contemporary tier', E, '            runs.forEach(r -> tiers.add', '            Set.<UUID>of().forEach(r -> tiers.add'),
    ('two runs taken as one', E, 'path.stream().map(Edge::run).distinct().count() == 1;', 'true;'),
    ('two runs not said', E, 'findings.add("cross-consistency-scope");', 'findings.size();'),
    ('findings of a step lost', E, 'new TreeSet<>(e.findings());', 'new TreeSet<>();'),
    ('unknown premise not said', E, '                possible.stream().filter(e -> !premise(e))', '                possible.stream().filter(e -> false)'),
    ('group entry not needed', E, '        out.add(new EntryKey(subtree, Kind.OBJECT, DirectoryFacts.GROUP));\n', ''),
    ('member entry not needed', E, '        out.add(new EntryKey(subtree, Kind.RELATIONSHIP, DirectoryFacts.MEMBER_OF));\n', ''),
    ('primary entry not needed', E, '                read.forEach(e -> relied.add(new EntryKey(e.partition(), Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP)));\n', ''),
    ('primary entry not requested', E, '            keys.add(new EntryKey(s, Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP));\n', ''),
    ('claimed group has no primary', E, 'who.type().equals(DirectoryFacts.GROUP) && facts.knows(who.nativeId())', 'who.type().equals(DirectoryFacts.GROUP)'),
    ('groups have a primary', E, 'if (who.type().equals(DirectoryFacts.GROUP) && facts.knows(who.nativeId())) {', 'if (false) {'),
    ('unknown primary counts as read', E, READ_PRIMARY, 'List<Edge> read = all;'),
    ('coverage not named beside others', E, '                open.addAll(coverage.blocking());', '                coverage.blocking();'),
    ('target named as a condition', E, '            if (!group.equals(target.nativeId())) {', '            if (true) {'),
    ('one name too many', E, 'open.size() < MAX_NAMED', 'open.size() <= MAX_NAMED'),
    ('one condition too many', E, 'residual.size() < MAX_NAMED', 'residual.size() <= MAX_NAMED'),
    # Evidence of a connector that is too old (ADR-050 §7).
    ('old connector believed about a membership', F, ' && observation != null && !superseded;', ' && observation != null;'),
    ('old connector believed about an absence', E, '            relied.stream().filter(facts::superseded).forEach(k ->', '            relied.stream().filter(k -> false).forEach(k ->'),
    ('old membership called unknown', E, 'return e.superseded() ? ConnectorVersion.SUPERSEDED : "premise-unknown";', 'return "premise-unknown";'),
    ('old primary group called not observed', E, 'all.stream().filter(Edge::superseded).forEach(e ->', 'all.stream().filter(e -> false).forEach(e ->'),
    ('unknown reader of an entry believed', F, '                : c.latestResult() == EntryResult.COMPLETE_ELIGIBLE;', '                : false;'),
    ('versions compared as text', V, 'int c = Arrays.compare(new int[] {Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3))}, FIRST);',
     'int c = version.compareTo(FIRST_SOUND);'),
    ('first sound version refused', V, 'return c > 0 || c == 0 && m.group(4) == null;', 'return c > 0;'),
    ('preliminary version believed', V, 'c == 0 && m.group(4) == null', 'c == 0'),
    ('unreadable version believed', V, '        if (!m.matches()) {\n            return false;', '        if (!m.matches()) {\n            return true;'),
]]
