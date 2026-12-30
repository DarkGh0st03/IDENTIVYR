"""FR-049: deliberate faults in what a role of PostgreSQL reaches, for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/fr_049_postgresql.py

The rules of access themselves are those of the forward question, whose faults are in the laboratory of M2-6 (infra/postgresql-lab/privileges/mutations.py). Those of the API are in fr_048_049_api.py.
"""
P = 'PostgresqlReach.java'
FAST = ['io.identivyr.access.postgresql.PostgresqlReachTest']
SLOW = ['io.identivyr.access.postgresql.PostgresqlReachPropertiesTest']

FAULTS = [(n, f, a, b, 'killed') for n, f, a, b in [
    # which objects
    ('within-ignored', P, 'if (within == null || o.partition().equals(within)) {\n                return true;', 'if (within != null || o.partition() != null) {\n                return true;'),
    ('container-of-a-schema-left-out', P, "return o.type().equals(PostgresqlFacts.SCHEMA) && o.partition().equals(\"database:\" + database)", "return o.type().isEmpty() && o.partition().equals(\"database:\" + database)"),
    ('database-of-a-schema-left-out', P, '|| o.type().equals(PostgresqlFacts.DATABASE) && called(o, database);\n', ';\n'),
    ('schemas-of-a-database-left-out', P, 'return o.partition().startsWith("schema:") && database(o.partition()).equals(database(within))\n                    ||', 'return'),
    ('unnamed-container-left-out', P, 'return known == null || known.equals(name);', 'return known != null && known.equals(name);'),
    ('catalogs-listed', P, '|| !request(o, "SELECT", 0).onSystemRelation()', '|| true'),
    ('partition-without-objects-left-out', P, '.filter(p -> p != null && counts(p)).forEach(p -> rest', '.filter(p -> p != null && counts(p)).limit(0).forEach(p -> rest'),
    # what is said of all
    ('boundary-never-missing', P, '                because(new Reason("boundary-not-observed", within));\n', '                because(null == within ? Reason.of("x") : Reason.of("only-configured-databases-and-schemas"));\n'),
    ('all-databases-called-complete', P, '                because(Reason.of("only-configured-databases-and-schemas"));\n', ''),
    ('unknown-subject-in-silence', P, '                everyPartition(new Reason("subject-not-observed", PostgresqlFacts.ROLE + "/" + who.nativeId()));\n', ''),
    ('doubtful-subject-in-silence', P, '                everyPartition(new Reason("premise-unknown", role.item().name()));\n', ''),
    ('unreadable-superuser-in-silence', P, '                everyPartition(new Reason("facts-not-readable", role.item().name()));\n', ''),
    ('other-server-in-silence', P, '                everyPartition(new Reason("out-of-domain", "server-version")); // Not even of a superuser: the forward question says the same.\n', ''),
    ('version-in-doubt-in-silence', P, '                everyPartition(Reason.of("server-version-not-determined"));\n', ''),
    ('work-limit-in-silence', P, '                because(Reason.of("work-limit-reached"));\n', ''),
    ('rest-of-the-work-in-silence', P, '                open(o, Reason.of("work-limit-reached"), null);\n', ''),
    ('coverage-not-looked-at', P, '                    coverage(p).blocking().forEach(r -> open(open, r, null));\n', ''),
    ('coverage-of-a-superuser-not-looked-at', P, '                    coverage(p).omissions().forEach(this::because);\n', ''),
    ('doubts-of-partitions-not-in-the-answer', P, '            rest.values().forEach(open -> open.keySet().forEach(this::because));\n', ''),
    ('doubts-of-rules-not-in-the-answer', P, '            everywhere.values().stream().filter(e -> e.doubt() != null).forEach(e -> because(e.doubt()));\n', ''),
    ('always-complete', P, 'within, reasons.isEmpty(),', 'within, true,'),
    ('owned-not-first', P, 'comparing(l -> l.owner() == null)', 'comparing(l -> l.owner() != null)'),
    ('grant-on-nothing-observed-in-silence', P, 'relationships.stream().filter(this::onNothingObserved)', 'relationships.stream().limit(0).filter(this::onNothingObserved)'),
    # superusers and predefined roles
    ('superuser-examined-as-any-role', P, '} else if (Boolean.TRUE.equals(superuser)) {\n                        everything', '} else if (superuser == null) {\n                        everything'),
    ('unreadable-object-of-a-superuser', P, '            if (decidable(o)) {\n                everywhere("superuser"', '            if (decidable(o) || o != null) {\n                everywhere("superuser"'),
    ('unreadable-not-counted', P, '            unreadable.merge(o.partition(), 1, Integer::sum);\n', ''),
    ('always-contemporary', P, 'return !o.partition().equals(PostgresqlFacts.CLUSTER) ? Currency.UNCERTAIN :', 'return !o.partition().equals(PostgresqlFacts.CLUSTER) ? Currency.CONTEMPORARY :'),
    ('doubtful-predefined-role-left-out', P, 'everywhere(PREDEFINED.get(oid), p, o, reach.possible.get(oid), List.of(), null, otherwise.contains(p));', 'work.step();'),
    ('doubtful-predefined-role-as-certain', P, 'everywhere(PREDEFINED.get(oid), p, o, reach.possible.get(oid), List.of(), null, otherwise.contains(p));', 'everywhere(PREDEFINED.get(oid), p, o, null, List.of(), Currency.UNCERTAIN, otherwise.contains(p));'),
    ('write-all-data-without-schemas', P, 'privilege.equals("USAGE") ? List.of("6181", "6182")', 'privilege.equals("USAGE") ? List.of("6181")'),
    ('write-all-data-reads', P, 'case "SELECT" -> List.of("6181");', 'case "SELECT" -> List.of("6181", "6182");'),
    ('write-all-data-without-delete', P, 'case "INSERT", "UPDATE", "DELETE" ->', 'case "INSERT", "UPDATE" ->'),
    ('maintain-left-out', P, 'case "MAINTAIN" -> List.of("6337");', 'case "MAINTAIN" -> List.of();'),
    ('otherwise-not-said', P, 'currency(o, p), otherwise.contains(p));', 'currency(o, p), false);'),
    ('otherwise-always-said', P, 'currency(o, p), otherwise.contains(p));', 'currency(o, p), true);'),
    ('way-to-the-predefined-role-left-out', P, 'o, null, roles(path.steps()), currency', 'o, null, List.of(), currency'),
    ('given-by-a-rule-listed-again', P, 'if (!given.contains(p)) {', 'if (p != null) {'),
    # candidates
    ('public-left-out', P, 'boolean mine = g.toPublic() || !anybody', 'boolean mine = !g.toPublic() && !anybody'),
    ('inherited-left-out', P, 'return reach.sure.containsKey(role) || reach.possible.containsKey(role);', 'return reach.possible.containsKey(role);'),
    ('possible-role-left-out', P, 'return reach.sure.containsKey(role) || reach.possible.containsKey(role);', 'return reach.sure.containsKey(role);'),
    ('unknown-holder-in-silence', P, 'if (!mine && !anybody && reach.anyRole == null) {', 'if (!mine) {'),
    ('all-privileges-of-a-doubtful-grant-left-out', P, 'of.removeIf(p -> g.usable() && !g.privileges().contains(p));', 'of.removeIf(p -> !g.privileges().contains(p));'),
    ('column-as-the-object', P, 'out.computeIfAbsent(Math.max(g.column(), 0),', 'out.computeIfAbsent(0,'),
    ('doubtful-grant-certain', P, 'if (whole && doubt == null && (', 'if (whole && ('),
    ('doubtful-role-certain', P, '(g.toPublic() || reach.sure.containsKey(Reach.id(g.grantee())))) {\n                        certain', '(g.toPublic() || g.grantee() != null)) {\n                        certain'),
    ('column-grant-certain-for-the-object', P, 'if (whole && doubt == null &&', 'if (doubt == null &&'),
    ('why-of-a-grant-not-said', P, '                    open(o, doubt, of);\n', ''),
    ('why-of-a-holder-not-said', P, 'null : reach.doubt(Reach.id(g.grantee())), of);', 'null : null, of);'),
    ('missing-privileges-in-silence', P, '                open(o, new Reason("explicit".equals(state) ? "facts-incomplete" : "facts-not-readable", item.item().name()), null);\n', ''),
    ('defaults-left-out', P, '                builtInDefaults(o, item, privileges, reach, contradiction, out, certain);\n', ''),
    ('defaults-of-the-owner-left-out', P, '                    out.computeIfAbsent(0, k -> new TreeSet<>()).addAll(privileges);\n', ''),
    ('default-owner-in-doubt-in-silence', P, '            open(o, Reach.noSoleOwner(owners, item.item().name()), null);\n', ''),
    ('any-role-may-own-in-silence', P, '                    open(o, reach.anyRole, null);\n', ''),
    ('default-database-privileges-left-out', P, 'if (o.type().equals(PostgresqlFacts.DATABASE)) {\n                privileges', 'if (o.type().isEmpty()) {\n                privileges'),
    ('first-grant-only', P, 'for (Grant g : facts.grants(item)) {', 'for (Grant g : facts.grants(item).stream().limit(1).toList()) {'),
    # what a line says
    ('doubt-as-confirmed', P, 'return new Held(privilege, false, null, r.reasons(), null, List.of(), null);', 'return new Held(privilege, true, Currency.UNCERTAIN, r.reasons(), "granted", List.of(), null);'),
    ('doubt-left-out', P, 'if (r.outcome() == Outcome.DENIED) {', 'if (r.outcome() != Outcome.CONFIRMED) {'),
    ('public-not-named', P, 's.name().equals("public-is-every-role") ? "granted-to-public" : s.name();', 's.name().equals("public-is-every-role") ? "granted" : s.name();'),
    ('grant-not-named', P, '                    grant = s.from();\n', ''),
    ('way-left-out', P, 'r.reasons(), by, roles(c.witness().steps()), grant);', 'r.reasons(), by, List.of(), grant);'),
    ('owner-left-out', P, 'Owner owner = owner(o, reach);', 'Owner owner = reach == null ? owner(o, reach) : null;'),
    ('doubtful-owner-as-certain', P, 'return new Owner(ref(id), !l.item().usable() ? new Reason("premise-unknown", l.item().name()) : reach.possible.get(id));', 'return new Owner(ref(id), null);'),
    ('columns-left-out', P, 'if (column > 0) {\n                    List<Held>', 'if (column > 1) {\n                    List<Held>'),
    ('column-repeats-the-object', P, 'wanted.stream().filter(p -> !whole.contains(p) && Target', 'wanted.stream().filter(p -> Target'),
    ('lines-not-bounded', P, 'if (lines.size() + found.size() > maxLines) {', 'if (lines.size() + found.size() > maxLines + 1) {'),
    ('values-not-bounded', P, 'if (values > maxValues) {', 'if (values > maxValues + 1) {'),
    ('listed-not-counted', P, '                listed.merge(o.partition(), 1, Integer::sum);\n', ''),
    # other roles
    ('other-roles-left-out', P, '                    others.addAll(others());\n', ''),
    ('inherited-role-as-another', P, '(s.role() == null || !own.sure.containsKey(s.role()))', '(s.role() == null || s.role() != null)'),
    ('self-grant-among-the-switches', P, 's -> s.kind() == Kind.SET_ROLE && (', 's -> s.kind() != null && ('),
    ('doubtful-switch-as-certain', P, 'PostgresqlFacts.bool(item.facts().get("superuser")), s.doubt());', 'PostgresqlFacts.bool(item.facts().get("superuser")), null);'),
    ('any-boundary', P, 'if (within != null && !isBoundary(within)) {', 'if (within != null && within.isEmpty()) {'),
    # found by the review: what tables in one database do not show
    ('usage-of-a-schema-without-read-all', P, 'privilege.equals("USAGE") ? List.of("6181", "6182")', 'privilege.equals("USAGE") ? List.of("6182")'),
    ('unreadable-column-as-the-object', P, 'boolean whole = g.column() == 0;', 'boolean whole = g.column() <= 0;'),
    ('contradictory-grant-in-silence', P, ': whole && !"explicit".equals(state) ? new Reason', ': false ? new Reason'),
    ('contradictory-default-as-certain', P, 'if (owner == sole && contradiction == null &&', 'if (owner == sole &&'),
    ('other-role-in-doubt-as-known', P, 'item == null || !item.item().usable() ? null :', 'item == null ? null :'),
    ('empty-schema-of-a-database-left-out', P, '|| within.startsWith("database:") && partition.startsWith("schema:")', '|| within.startsWith("nothing:") && partition.startsWith("schema:")'),
]]
# What makes no difference: the evaluator refuses a role of another source by itself.
FAULTS.append(('another-source-answered', P, 'if (!supports(role) || !role.source().equals(facts.source())) {', 'if (!supports(role)) {', 'survives'))
