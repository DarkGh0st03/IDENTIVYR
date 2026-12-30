"""Faults for G08 and the approved members of G04 (ADR-051 points 19 and 20). Run: mutate_module.py governance governance_database.py"""

P = "io.identivyr.governance."
FAST = [P + "DatabasePrivilegesTest", P + "ApprovedMembersTest"]
SLOW = []

J, X, N, G, F, A, D = ("DatabasePrivileges.java", "DatabasePartDecoder.java", "DatabaseFacts.java", "GovernanceRules.java", "Finding.java",
                       "ApprovedMembers.java", "DeclarationDecoder.java")


def k(name, file, old, new):
    return (name, file, old, new, "killed")


ROW = "            if (!rules.present(s, m.ref(), m.observed())) {\n                if (m.observed().standing() != Standing.NOT_OBSERVED) {"
GRANT_ROW = "            if (g.observed().standing() == Standing.NOT_OBSERVED && ownsItNow(s, g, approvals) || !rules.present(s, g.ref(), g.observed())) {\n                if (g.observed().standing() != Standing.NOT_OBSERVED) {"

FAULTS = [
    # --- What is there and nobody approved
    k("row: a membership of any size is approved", J, "if (approved != null && approved.covers(m.options())) {", "if (approved != null) {"),
    k("row: no membership needs an approval", J, "if (approved != null && approved.covers(m.options())) {", "if (approved == null || approved.covers(m.options())) {"),
    k("row: a grant of any size is approved", J, "if (approved != null && approved.covers(has)) {", "if (approved != null) {"),
    k("row: no grant needs an approval", J, "if (approved != null && approved.covers(has)) {", "if (approved == null || approved.covers(has)) {"),
    k("row: more than approved is called not approved", J, "GrantProblem problem = approved == null ? GrantProblem.NOT_APPROVED : GrantProblem.MORE_THAN_APPROVED;\n        RoleOptions",
      "GrantProblem problem = GrantProblem.NOT_APPROVED;\n        RoleOptions"),
    k("row: what the membership gives is not a condition", J, "List.of(problem, o.admin(), o.inherit(), o.set())", "List.of(problem)"),
    k("row: what the grant gives is not a condition", J, "        condition.addAll(has.granted());\n", ""),
    k("row: what can be granted on is not a condition", J, "        condition.addAll(has.grantable());\n", ""),
    k("options: admin counts for nothing", N, "(admin || !o.admin) && ", ""),
    k("options: inherit counts for nothing", N, " && (inherit || !o.inherit)", ""),
    k("options: set counts for nothing", N, " && (set || !o.set)", ""),
    k("privileges: the grant option counts for nothing", N, " && grantable.containsAll(o.grantable)", ""),
    # --- What nobody granted
    k("built in: everybody may do anything on a database", J, ".covers(has)) {\n            // The server", " != null) {\n            // The server"),
    k("built in: also on a schema", J, "boolean everybody = g.toPublic() && name.on().kind() == ObjectKind.DATABASE;", "boolean everybody = g.toPublic();"),
    k("built in: also for one role", J, "boolean everybody = g.toPublic() && name.on().kind() == ObjectKind.DATABASE;", "boolean everybody = name.on().kind() == ObjectKind.DATABASE;"),
    k("built in: whoever gave it", J, "if (owner.equals(grantor)) {", "if (true) {"),
    k("built in: never", J, "if (owner.equals(grantor)) {", "if (false) {"),
    k("built in: an approval of more takes it away", J, "approved == null ? GIVEN_TO_EVERYBODY : approved.and(GIVEN_TO_EVERYBODY)", "approved == null ? GIVEN_TO_EVERYBODY : approved"),
    k("built in: an unknown giver is the owner", J, 'if (owner.isEmpty() || grantor.isEmpty()) {\n                s.notEvaluable("grantor-or-owner-not-observed");', 'if (owner.isEmpty() || grantor.isEmpty()) {\n                s.compliant("built-in-default", evidence);'),
    k("built in: CREATE is given to everybody", J, 'Privileges.of(Set.of("CONNECT", "TEMPORARY"), Set.of())', 'Privileges.of(Set.of("CONNECT", "TEMPORARY", "CREATE"), Set.of())'),
    k("gone: what the new owner had been granted is absent", J, "g.observed().standing() == Standing.NOT_OBSERVED && ownsItNow(s, g, approvals) || ", ""),
    k("gone: a row of any age is looked at like one that is gone", J, "g.observed().standing() == Standing.NOT_OBSERVED && ownsItNow", "ownsItNow"),
    k("gone: everybody can become the owner", J, "        if (g.toPublic()) {\n            return false;\n        }\n", ""),
    k("gone: what the row was about need not be known", J, 'if (g.on().isEmpty() || g.grantee().isEmpty()) {\n            s.notEvaluable("reference-not-current");\n            return true;', 'if (g.on().isEmpty() || g.grantee().isEmpty()) {\n            return false;'),
    k("gone: an object that is gone too has an owner", J, "if (on != null && on.observed().standing() == Standing.NOT_OBSERVED) {", "if (false) {"),
    k("gone: an object that nobody can tell is gone", J, 'if (on == null || !on.observed().current() || on.name().isEmpty()) {\n            s.notEvaluable("object-not-current");\n            return true;', 'if (on == null || !on.observed().current() || on.name().isEmpty()) {\n            return false;'),
    k("gone: an approval does not count", J, "if (approved != null && approved.covers(g.privileges())) {\n            return false;", "if (false) {\n            return false;"),
    k("gone: any approval is enough", J, "if (approved != null && approved.covers(g.privileges())) {\n            return false;", "if (approved != null) {\n            return false;"),
    k("gone: an owner that was not read is another role", J, 's.notEvaluable("owner-not-observed");\n            return true;', "return false;"),
    k("gone: whoever owns it", J, "if (owner.get().equals(grantee)) {", "if (true) {"),
    k("owner: its privileges need an approval", J, "if (owner.get().equals(g.grantee().orElseThrow().to())) {", "if (false) {"),
    k("owner: a grantee that becomes the owner closes the finding", J, 's.notApplicable("owner-privilege");\n                return;', 's.compliant("owner-privilege", evidence);\n                return;'),
    k("owner: one that was not read is another role", J, 'if (owner.isEmpty()) {\n                s.notEvaluable("owner-not-observed");\n                return;\n            }', 'if (owner.isEmpty()) {\n                owner = Optional.of(g.ref());\n            }'),
    # --- A privilege that nobody could approve
    k("unknown: a privilege of a later server is too much", J, "if (!unknown.isEmpty() && (approved == null", "if (false && (approved == null"),
    k("unknown: it hides what is too much", J, "if (!unknown.isEmpty() && (approved == null ? Privileges.NONE : approved).covers(only(has, known))) {", "if (!unknown.isEmpty()) {"),
    k("unknown: USAGE of a sequence", J, '"MAINTAIN", "USAGE")', '"MAINTAIN")'),
    # --- What was approved and is not there
    k("missing: a membership of any size is enough", J, "if (!rows.isEmpty() && there.covers(approved)) {", "if (!rows.isEmpty()) {"),
    k("missing: an approval of nothing needs no row", J, "if (!rows.isEmpty() && there.covers(approved)) {", "if (there.covers(approved)) {"),
    k("missing: only one row counts for a membership", J, ".reduce(RoleOptions.NONE, RoleOptions::and)", ".reduce(RoleOptions.NONE, (one, other) -> other)"),
    k("missing: only one row counts for a grant", J, ".reduce(Privileges.NONE, Privileges::and)", ".reduce(Privileges.NONE, (one, other) -> other)"),
    k("missing: a part that is there is not said", J, "rows.isEmpty() ? ShortfallProblem.MISSING : ShortfallProblem.PARTIAL", "ShortfallProblem.MISSING"),
    k("missing: a part of a grant that is there is not said", J, "there.granted().isEmpty() ? ShortfallProblem.MISSING : ShortfallProblem.PARTIAL", "ShortfallProblem.MISSING"),
    k("missing: a list nobody wrote gives nothing", J, "there = name.on().kind() == ObjectKind.DATABASE ? there.and(GIVEN_TO_EVERYBODY) : there;", ""),
    k("missing: a schema nobody wrote a list for gives everybody something", J, "there = name.on().kind() == ObjectKind.DATABASE ? there.and(GIVEN_TO_EVERYBODY) : there;", "there = there.and(GIVEN_TO_EVERYBODY);"),
    k("missing: every list is the one of the server", J, "            if (!o.builtInPrivileges()) {\n                continue;\n            }\n", ""),
    k("missing: the owner of a list nobody wrote needs a row", J, "if (owner.equals(name.grantee())) {", "if (false) {"),
    k("missing: everybody is the owner of a list nobody wrote", J, "if (owner.equals(name.grantee())) {", "if (true) {"),
    # --- What is not known is not missing
    k("doubt: a membership that was not read", J, "if (doubtful.stream().anyMatch(m -> maybe(m.role(), name.role()) && maybe(m.member(), name.member()))) {", "if (false) {"),
    k("doubt: every membership is in doubt", J, "anyMatch(m -> maybe(m.role(), name.role()) && maybe(m.member(), name.member()))", "anyMatch(m -> true)"),
    k("doubt: one that was not read is not kept", J, ROW, ROW.replace("!= Standing", "== Standing")),
    k("doubt: a grant that was not read is not kept", J, GRANT_ROW, GRANT_ROW.replace("!= Standing", "== Standing")),
    k("doubt: a membership of a role that was not read is not kept", J, "                doubtful.add(m);\n                s.notEvaluable(why);", "                s.notEvaluable(why);"),
    k("doubt: a grant without a partition is nowhere", J, "            maybe.addAll(anywhere);\n", ""),
    k("doubt: an object without a name", J, '        if (unnamed) {\n            s.notEvaluable("object-name-not-observed");\n            return;\n        }\n', ""),
    k("doubt: an object that is not current", J, "if (named.stream().anyMatch(o -> !o.observed().current())) {", "if (false) {"),
    k("doubt: a role that is not current has its name", J, "if (role == null || !role.observed().current()) {", "if (role == null) {"),
    k("doubt: a relationship of an earlier reading", J, " && r.link().runId().equals(row.runId())", ""),
    k("coverage: one that is not reported is complete", J, '                    missing.add(new Reason("coverage-not-reported", source + "/" + partition + "/" + type));\n', ""),
    k("coverage: one that blocks", J, "                why.addAll(c.blocking());\n", ""),
    k("coverage: one with a qualification", J, "                why.addAll(c.qualifying());\n", ""),
    k("coverage: the roles are not needed for a grant", J, "            needed.in(CLUSTER, Declarations.DATABASE_ROLE);\n", ""),
    k("coverage: the relationships are not needed for a grant", J, "type(name.on().kind()), OWNED_BY, ACL_ENTRY, ACL_ON, ACL_GRANTEE);", "type(name.on().kind()), OWNED_BY, ACL_ENTRY, ACL_GRANTEE);"),
    # --- Withdrawing, and which servers
    k("withdrawn: an approval of a server that is no longer listed", G, " && declared.desiredDatabaseServers().contains(f.object().source()) && judged", " && judged"),
    k("withdrawn: a row of the server", G, " && Set.of(APPROVED_MEMBERSHIP, APPROVED_GRANT).contains(f.object().type());", ";"),
    k("withdrawn: only the grants", G, "Set.of(APPROVED_MEMBERSHIP, APPROVED_GRANT)", "Set.of(APPROVED_GRANT)"),
    k("withdrawn: a member of a group that is not listed in full", G, "declared.enabled(Rule.G04) && declared.complete(new GroupName(f.object().source(), groupOf(f.object())))", "declared.enabled(Rule.G04)"),
    k("names: a quote ends the name", G, 'name.replace("\\"", "\\"\\"")', "name"),
    k("names: everybody is a role", G, '(grantee.isEmpty() ? "public" : quoted(grantee))', 'quoted(grantee.isEmpty() ? "public" : grantee)'),
    k("control: nothing says that the server was not read", G, "            control(Rule.G08, s, DatabasePrivileges.READ);\n", ""),
    # --- The document
    k("document: a server listed twice", X, "DeclarationDecoder.once(out.put(source, new ApprovedDatabase(memberships, grants)), at);", "out.put(source, new ApprovedDatabase(memberships, grants));"),
    k("document: no privilege", X, "if (granted.isEmpty()) {", "if (false) {"),
    k("document: everybody may grant on", X, "if (name.toPublic() && !grantable.isEmpty()) {", "if (false) {"),
    k("document: any privilege can be granted on", X, 'privileges(f, "grantable", where, granted)', 'privileges(f, "grantable", where, DatabasePrivileges.KNOWN.get(on.kind()))'),
    k("document: the length of a name in characters", X, "s.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES", "s.length() > MAX_NAME_BYTES"),
    k("document: public that is false", X, 'if (!Boolean.TRUE.equals(DeclarationDecoder.object(node, at, "public").get("public"))) {', "if (false) {"),
    k("document: a setting of G08 without a list", D, "case G08 -> databasePart;", "case G08 -> true;"),
    # --- The approved members of a group
    k("member: one that nobody observed is missing", A, '            s.notEvaluable("member-not-observed");\n            return;', '            s.violation(Severity.LOW, new Finding.ApprovedMemberMissing(g.ref(), ref, rules.membership(ref, g.ref())), List.of("MISSING"), List.of(), Set.of());\n            return;'),
    k("member: one observed before is still judged", A, "if (p == null || p.observed().standing() == Observed.Standing.NOT_OBSERVED) {", "if (p == null) {"),
    k("member: one that is not current is judged", A, "        if (!p.observed().current()) {", "        if (false) {"),
    k("member: an answer that is not definitive", A, "        if (!answer.definitive()) {", "        if (false) {"),
    k("member: a coverage that was not reported", A, "if (reading.stream().noneMatch(c -> c.type().equals(type))) {", "if (false) {"),
    k("member: a coverage that blocks", A, "            why.addAll(c.blocking());\n", ""),
    k("member: a coverage with a qualification", A, "            why.addAll(c.qualifying());\n", ""),
    k("member: any group of that name", A, "} else if (current.size() != 1) {", "} else if (current.isEmpty()) {"),
    k("member: without an identifier", D, "if (!identified && complete.contains(group)) {", "if (false) {"),
    k("member: a name with a slash", D, '                segment(o, "name", at);\n                complete.add(group);', "                complete.add(group);"),
    k("member: a group that says it is not complete", D, 'if (chosen && flag(o, "complete", at)) {', "if (chosen) {"),
    k("finding: an absence without a clean reading", F, "if (coverage.isEmpty() || !coverage.stream().allMatch(Facts.Coverage::clean)) {", "if (false) {"),
]
