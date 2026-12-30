#!/usr/bin/env python3
"""IDENTIVYR M2-6 and M2-7: changes the evaluators in one place at a time and expects the unit tests to notice.

  python3 -I mutations.py [name ...]     prints one line for each mutation; exit code 1 if one survives

The first group are the 45 mistakes of pg_golden_cases.py (M2-6 preparation), under the same names: 30 about single privileges
and 15 about login, schemas and row security. Compiles into temporary directories: the
sources are never changed. Needs JDK 25 and the project compiled with its tests (privileges.sh does that).
"""
import concurrent.futures
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

BACKEND = pathlib.Path(__file__).resolve().parents[3] / "backend"
MODULE = BACKEND / "modules/access"
SOURCES = MODULE / "src/main/java/io/identivyr/access"
E, R, F, Q, V, A = ("postgresql/PostgresqlEvaluator.java", "postgresql/Reach.java", "postgresql/PostgresqlFacts.java", "postgresql/PostgresqlRequest.java",
                    "postgresql/ServerVersion.java", "AccessResult.java")
P, S, L, W, B, K, G = (f"postgresql/{n}.java" for n in ("RowPrivilegesEvaluator", "RowSecurityEvaluator", "LoginEvaluator", "RowAccess", "RowLayer", "RowRequest", "LoginAssumption"))
ROWS = (P, S, L, W, B, K, G)
FAST = ["PostgresqlEvaluatorTest", "PostgresqlGoldenCasesTest", "PostgresqlRequestTest"]
SLOW = ["PostgresqlPropertiesTest"]
FAST_ROWS = ["RowAccessTest"]
SLOW_ROWS = ["RowPropertiesTest"]

INHERIT = 'INHERIT(m -> m.option("inherit_option"))'
DATA = 'case "INSERT", "UPDATE", "DELETE" -> Map.of(WRITE_ALL, "pg-write-all-data");'
GRANT = "for (Grant g : facts.grants(object)) {\n                step();"
HERE = "boolean here = g.column() <= 0 || g.column() == request.column();"

MISTAKES = [
    ("public-ignored", F, 'boolean toPublic = Boolean.TRUE.equals(everybody) && grantee == null;', "boolean toPublic = false;"),
    ("inherit-option-ignored", R, INHERIT, "INHERIT(m -> Boolean.TRUE)"),
    ("role-attribute-decides", R, "through.allows.apply(m)) && known(id(m.role()))",
     '(through == Through.INHERIT ? PostgresqlFacts.bool(facts.item(PostgresqlFacts.ROLE, p.role).facts().get("inherit")) : through.allows.apply(m))) && known(id(m.role()))'),
    ("admin-counts", R, INHERIT, 'INHERIT(m -> any(m.option("inherit_option"), m.option("admin_option")))'),
    ("first-membership-only", R, "for (Membership m : facts.memberships(p.role)) {", "for (Membership m : p.before == null ? facts.memberships(p.role) : List.<Membership>of()) {"),
    ("last-grant-of-a-membership-decides", R, "for (Membership m : facts.memberships(p.role)) {",
     "for (Membership m : facts.memberships(p.role).stream().filter(x -> facts.memberships(p.role).stream().noneMatch(y -> x.role() != null && y.role() != null "
     "&& y.role().to().equals(x.role().to()) && y.item().id().compareTo(x.item().id()) < 0)).toList()) {"),
    ("default-acl-ignored", E, 'boolean builtIn = "default".equals(state);', "boolean builtIn = false;"),
    ("owner-always", E, 'boolean builtIn = "default".equals(state);', "boolean builtIn = true;"),
    ("empty-is-default", E, 'boolean builtIn = "default".equals(state);', 'boolean builtIn = "default".equals(state) || "empty".equals(state);'),
    ("database-owner-rule-missing", R, "if (owner != null && id(owner).equals(p.role)", "if (false && id(owner).equals(p.role)"),
    ("database-owner-of-any-database", R, "Link owner = soleOwner(databaseOwners);",
     'Link owner = databaseOwners.isEmpty() ? null : List.of("5", "6").stream().flatMap(d -> facts.owners(PostgresqlFacts.DATABASE, d).stream()).filter(o -> id(o).equals(p.role))'
     ".findFirst().orElse(soleOwner(databaseOwners));"),
    ("database-owner-without-inherit", R, "&& Boolean.TRUE.equals(through.allows.apply(m)) && known(id(m.role()))",
     "&& (Boolean.TRUE.equals(through.allows.apply(m)) || databaseOwners.stream().anyMatch(o -> id(o).equals(id(m.role())))) && known(id(m.role()))"),
    ("superuser-ignored", E, "if (Boolean.TRUE.equals(superuser)) {", "if (false) {"),
    ("superuser-inherited", E, "if (Boolean.TRUE.equals(superuser)) {",
     "if (Boolean.TRUE.equals(superuser) || new Reach(facts, List.of(subject), Through.INHERIT, null, this::step, work).sure.keySet().stream()"
     '.anyMatch(r -> "true".equals(facts.item(PostgresqlFacts.ROLE, r).facts().get("superuser")))) {'),
    ("read-all-ignored", E, 'case "SELECT" -> Map.of(READ_ALL, "pg-read-all-data");', 'case "SELECT" -> Map.of();'),
    ("read-all-writes", E, DATA, 'case "INSERT", "UPDATE", "DELETE" -> Map.of(WRITE_ALL, "pg-write-all-data", READ_ALL, "pg-read-all-data");'),
    ("read-all-without-usage", E, 'return Map.of(READ_ALL, "pg-read-all-data", WRITE_ALL, "pg-write-all-data");', 'return Map.of(WRITE_ALL, "pg-write-all-data");'),
    ("write-all-reads", E, 'case "SELECT" -> Map.of(READ_ALL, "pg-read-all-data");', 'case "SELECT" -> Map.of(READ_ALL, "pg-read-all-data", WRITE_ALL, "pg-write-all-data");'),
    ("write-all-truncates", E, DATA, DATA.replace('"DELETE"', '"DELETE", "TRUNCATE"')),
    ("maintain-ignored", E, 'case "MAINTAIN" -> Map.of(MAINTAIN_ALL, "pg-maintain");', ""),
    ("columns-ignored", E, HERE, "boolean here = g.column() <= 0;"),
    ("column-is-table", E, HERE, "boolean here = true;"),
    ("any-column", E, HERE, "boolean here = g.column() <= 0 || request.column() > 0;"),
    ("set-is-inherit", R, INHERIT, 'INHERIT(m -> m.option("set_option"))'),
    ("set-ignores-option", R, 'SET(m -> m.option("set_option"))', "SET(m -> Boolean.TRUE)"),
    ("database-default-ignored", E, 'if (request.target() == Target.DATABASE && !request.privilege().equals("CREATE")) {', "if (false) {"),
    ("database-default-create", E, 'if (request.target() == Target.DATABASE && !request.privilege().equals("CREATE")) {', "if (request.target() == Target.DATABASE) {"),
    ("partition-inherits", F, 'all.addAll(grants.getOrDefault("? " + object.partition(), List.of()));',
     'if ("true".equals(object.facts().get("is_partition"))) { items.values().stream().filter(i -> "partitioned-table".equals(i.facts().get("kind")))'
     '.forEach(i -> all.addAll(grants.getOrDefault(key(i.item().type(), i.item().id()), List.of()))); }'),
    ("privilege-ignored", E, "|| g.usable() && !g.privileges().contains(request.privilege())) {", ") {"),
    ("create-role-is-everything", E, "if (Boolean.TRUE.equals(superuser)) {", 'if (Boolean.TRUE.equals(superuser) || "true".equals(role.facts().get("create_role"))) {'),
    # Rows (M2-7)
    ("schema-not-required", P, "case Denied d -> {", 'case Denied d when part == parts.get(1) -> { }\n                case Denied d -> {'),
    ("login-ignored", L, 'out.add(Reason.of("role-cannot-log-in"));', "{ }"),
    ("connection-limit-ignored", L, 'limit.equals("0") && Boolean.FALSE.equals(superuser)', "false"),
    ("expiry-decides", L, "LoginAssumption.in(q.provenance.assumptions()).equals(Optional.of(LoginAssumption.PASSWORD)) && expired", "expired"),
    ("rls-ignored", S, "if (Boolean.FALSE.equals(enabled)) {", "if (true) {"),
    ("rls-always-unknown", S, "return q.open.isEmpty() ? q.noPath(limits(q, letting, owners, forced)) : q.undecided();",
     'if (q.open.isEmpty()) { q.open("policy-not-evaluated", relation.item().name()); }\n        return q.undecided();'),
    ("bypass-ignored", S, 'List.of("superuser", "bypass_rls")', 'List.of("superuser")'),
    ("bypass-inherited", S, "if (Boolean.TRUE.equals(q.read(role, attribute))) {",
     'if (Boolean.TRUE.equals(q.read(role, attribute)) || attribute.equals("bypass_rls") && new Reach(facts, List.of(q.who.nativeId()), Through.INHERIT, on.database(), q::step, q.work)'
     '.sure.keySet().stream().anyMatch(r -> "true".equals(facts.item(PostgresqlFacts.ROLE, r).facts().get("bypass_rls")))) {'),
    ("owner-subject-to-rls", S, "if (path != null && Boolean.FALSE.equals(forced)) {", "if (false) {"),
    ("force-ignored", S, "        Boolean forced = PostgresqlFacts.bool(relation.facts().get(\"force_row_security\"));", "        Boolean forced = false;"),
    ("restrictive-is-enough", S, "if (Boolean.FALSE.equals(permissive) || ", "if ("),
    ("policy-command-ignored", S, "&& !command.policy.equals(of)) {", "&& false) {"),
    ("policy-role-ignored", S, "if (!Boolean.FALSE.equals(everybody)) {", "if (true) {"),
    ("read-all-bypasses-rls", S, "if (Boolean.TRUE.equals(q.read(role, attribute))) {",
     'if (Boolean.TRUE.equals(q.read(role, attribute)) || new Reach(facts, List.of(q.who.nativeId()), Through.INHERIT, on.database(), q::step, q.work).sure.containsKey("6181")) {'),
    ("column-grants-forgotten", P, 'Set.of("granted-on-columns", "columns-not-observed")', 'Set.of("columns-not-observed")'),
]

OTHERS = [
    # Requests
    ("no-such-request answered", E, "if (!request.existsFor(kind)) {", "if (false) {"),
    ("unknown kind answered", E, "if (!PostgresqlRequest.knownKind(kind)) {", "if (kind == null) {"),
    ("sequence columns answered", E, 'if (request.target() == Target.COLUMN && kind.equals("sequence")) {', "if (false) {"),
    ("MAINTAIN on 16", E, 'if (request.privilege().equals("MAINTAIN") && !facts.predefined().containsKey(MAINTAIN_ALL)) {', "if (false) {"),
    ("MAINTAIN on an unknown version", E, 'Optional.of(version.isPresent() ? unknown("no-such-request", "server-version/MAINTAIN")', 'Optional.of(true ? unknown("no-such-request", "server-version/MAINTAIN")'),
    ("requests are not about relations only", E, "request.onRelation() ? notARequest(object, version) : Optional.empty()", "Optional.empty()"),
    ("catalogs", E, "if (request.onSystemRelation()) {", "if (false) {"),
    ("catalogs, by one", Q, "indexOf('.') + 1)) < FIRST_USER_OID", "indexOf('.') + 1)) < FIRST_USER_OID - 1"),
    ("first user object is a catalog", Q, "indexOf('.') + 1)) < FIRST_USER_OID", "indexOf('.') + 1)) <= FIRST_USER_OID"),
    ("privileges of a target", Q, "if (!target.privileges.contains(privilege)) {", "if (false) {"),
    ("pg_database_owner as a target", Q, "if (target == Target.ROLE && object.equals(DATABASE_OWNER)) {", "if (false) {"),
    ("roles of another source", Q, "if (!r.source().equals(query.subject().ref().source())) {", "if (false) {"),
    ("names instead of OIDs", Q, "if (!PLAIN.matcher(r.nativeId()).matches()) {", "if (false) {"),
    ("subject by name", Q, " && PLAIN.matcher(role.nativeId()).matches()", ""),
    ("subject of another type", Q, "role.type().equals(PostgresqlFacts.ROLE) && ", ""),
    ("a schema in a schema", Q, '|| m.group(1).startsWith("database:") != (target == Target.SCHEMA)', ""),
    ("a column without number", Q, "|| (m.group(5) != null) != (target == Target.COLUMN)", ""),
    ("one column too many", Q, "if (column > MAX_COLUMN) {", "if (column > MAX_COLUMN + 1) {"),
    ("one column too few", Q, "if (column > MAX_COLUMN) {", "if (column >= MAX_COLUMN) {"),
    # Premises and coverage
    ("subject not observed", E, 'undecidable("subject-not-observed", role, who);', 'if (role == null) { return noPath(Set.of()); }'),
    ("object in another partition", E, "if (object != null && !request.partition().equals(object.partition())) {", "if (false) {"),
    ("premise in doubt", E, "} else if (!item.item().usable()) {", "} else if (false) {"),
    ("superuser not readable", E, "if (superuser == null) {", "if (false) {"),
    ("server version not determined", E, 'if (version.isEmpty()) {\n                open(', 'if (false) {\n                open('),
    ("server version out of the domain", E, "if (!ServerVersion.supports(facts.predefined())) {", "if (false) {"),
    ("renamed predefined role", V, "&& (e.getValue() == null || V18_OR_19.roles.get(e.getKey()).equals(e.getValue()))", ""),
    ("bootstrap role is predefined", V, "!role.equals(BOOTSTRAP) && ", ""),
    ("last predefined OID", V, "< PostgresqlRequest.FIRST_USER_OID", "< PostgresqlRequest.FIRST_USER_OID - 1"),
    ("first user OID is predefined", V, "< PostgresqlRequest.FIRST_USER_OID", "<= PostgresqlRequest.FIRST_USER_OID"),
    ("predefined role in doubt", F, 'item.usable() ? String.valueOf(facts.get("name")) : null', 'String.valueOf(facts.get("name"))'),
    ("roles not a dependency", E, "PostgresqlFacts.ROLE, PostgresqlFacts.MEMBERSHIP);", "PostgresqlFacts.MEMBERSHIP);"),
    ("memberships not a dependency", E, "PostgresqlFacts.ROLE, PostgresqlFacts.MEMBERSHIP);", "PostgresqlFacts.ROLE);"),
    ("members not a dependency", E, "PostgresqlFacts.MEMBER, PostgresqlFacts.GRANTED_ROLE);", "PostgresqlFacts.GRANTED_ROLE);"),
    ("database owner not a dependency", E, "entries(keys, PostgresqlFacts.CLUSTER, Kind.RELATIONSHIP, PostgresqlFacts.OWNED_BY);", ""),
    ("grants not a dependency", E, "q.objectType(), PostgresqlFacts.ACL_ENTRY);", "q.objectType());"),
    ("grantees not a dependency", E, "PostgresqlFacts.ACL_ON, PostgresqlFacts.ACL_GRANTEE);", "PostgresqlFacts.ACL_ON);"),
    ("role questions need the databases", E, "if (q.target() != Target.ROLE) {", "if (true) {"),
    ("any state is usable", F, "USABLE.contains(a) && observation != null", "true"),
    ("absent items kept", F, "return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;", "return true;"),
    ("unknown items dropped", F, "return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;", "return USABLE_NOW.contains(a);\n    }\n\n    private static final Set<Applicability> USABLE_NOW = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);\n\n    private static boolean unused() {\n        return true;"),
    ("a reference in doubt is that one", F, "return link != null && link.item().usable();", "return link != null;"),
    ("two references", F, "return found.size() == 1 ? found.getFirst() : null;", "return found.isEmpty() ? null : found.getFirst();"),
    ("privileges not readable", F, "&& privileges != null && column >= 0;", "&& column >= 0;"),
    ("column not readable", F, "&& privileges != null && column >= 0;", "&& privileges != null;"),
    ("object kind not readable", F, 'facts.get("object_kind") == null ? -1 : 0', "0"),
    ("default privileges are grants", F, 'if ("default".equals(facts.get("object_kind"))) {', "if (false) {"),
    ("entry on no known object", F, 'all.addAll(grants.getOrDefault("? " + object.partition(), List.of()));', ""),
    ("booleans", F, '"false".equals(text) ? Boolean.FALSE : null', "Boolean.FALSE"),
    # Reach
    ("membership of nobody known", R, "facts.anybodysMemberships().forEach(m -> uncertain(m, null, open));", ""),
    ("unusable membership", R, "if (m.usable() && Boolean.FALSE.equals(allows)) {", "if (!m.usable() || Boolean.FALSE.equals(allows)) {"),
    ("option of an unusable membership believed", R, "if (m.usable() && Boolean.FALSE.equals(allows)) {", "if (Boolean.FALSE.equals(allows)) {"),
    ("unusable membership certain", R, "if (m.usable() && Boolean.TRUE", "if (Boolean.TRUE"),
    ("role that is not there", R, "&& known(id(m.role()))\n", "\n"),
    ("any role", R, "|| anyRole != null;", ";"),
    ("possible roles end there", R, "        open.add(role);\n", ""),
    ("no owner of the database", R, "        if (nobody != null) {", "        if (false) {"),
    ("two owners", R, "return usable.size() == 1 ? usable.getFirst() : null;", "return usable.isEmpty() ? null : usable.getFirst();"),
    ("possible owner of the database", R, "if (id(owner).equals(role)) {", "if (false) {"),
    ("shortest before certain", R, "comparingLong(p -> p.uncertain).thenComparingInt(p -> p.length)", "comparingLong(p -> p.length).thenComparingLong(p -> p.uncertain)"),
    ("order of arrival", R, ".thenComparing(p -> p.by).thenComparing(p -> p.role)", ""),
    # Ways
    ("contradictory state", E, 'whole && !"explicit".equals(state) ?', "false ?"),
    ("contradictory default for the owner", E, "Reason contradiction = observed ? new", "Reason contradiction = false ? new"),
    ("explicit without entries", E, '} else if ("explicit".equals(state) && !listed) {', "} else if (false) {"),
    ("state not readable", E, '} else if (!Set.of("explicit", "empty").contains(String.valueOf(state))) {', "} else if (false) {"),
    ("a column grant lists the relation", E, "listed |= whole && g.on() != null;", "listed |= g.on() != null;"),
    ("a column grant contradicts the default", E, "observed |= whole && g.usable();", "observed |= g.usable();"),
    ("no owner of the object", E, "if (nobody != null) {", "if (false) {"),
    ("another owner in doubt", E, "sole == null ? List.<Link>of() : owners", "sole == null ? List.<Link>of() : List.of(sole)"),
    ("doubtful way certain", E, "} else if (certain && w.doubt() == null) {", "} else if (certain) {"),
    ("doubtful way dropped", E, "                    open(w.doubt());\n", ""),
    ("possible holder dropped", E, "open(certain || w.holder() == null ? null : reach.doubt(w.holder()));", ""),
    ("nobody known as the holder", E, "boolean possible = certain || w.holder() == null || ", "boolean possible = certain || w.holder() != null && "),
    ("pg_write_all_data without USAGE", E, 'return Map.of(READ_ALL, "pg-read-all-data", WRITE_ALL, "pg-write-all-data");', 'return Map.of(READ_ALL, "pg-read-all-data");'),
    ("pg_read_all_data creates", E, 'request.target() == Target.SCHEMA && request.privilege().equals("USAGE")', "request.target() == Target.SCHEMA"),
    # Limits and qualifications
    ("limit: indirect paths", E, "new TreeSet<>(Set.of(Reason.of(INDIRECT)));\n            for", "new TreeSet<>();\n            for"),
    ("limit: indirect paths of a role", E, "new TreeSet<>(Set.of(Reason.of(INDIRECT)));\n            otherRoles", "new TreeSet<>();\n            otherRoles"),
    ("limit: SET after a switch", E, "? Through.SET : Through.INHERIT;", "? Through.INHERIT : Through.INHERIT;"),
    ("limit: a change by inheritance first", R, 'any(m.option("inherit_option"), m.option("set_option"), m.option("admin_option"))', 'any(m.option("set_option"), m.option("admin_option"))'),
    ("limit: a change by ADMIN", R, 'any(m.option("inherit_option"), m.option("set_option"), m.option("admin_option"))', 'any(m.option("inherit_option"), m.option("set_option"))'),
    ("limit: an option that is not readable", R, "out = o == null ? null : out;", ""),
    ("limit: owner only if inherited", E, ".filter(any::leadsTo).findFirst()", ".filter(new Reach(facts, List.of(subject), Through.INHERIT, database, this::step, work)::leadsTo).findFirst()"),
    ("pg_database_owner of a database", E, "Reach reach = role == null ? null : new Reach(facts, List.of(subject), Through.INHERIT, request.database(), this::step, work);",
     "Reach reach = new Reach(facts, List.of(subject), Through.INHERIT, request.target() == Target.DATABASE ? null : request.database(), this::step, work);"),
    ("PUBLIC and a role is PUBLIC", F, "&& grantee == null;", ";"),
    ("PUBLIC and a role is the role", F, "Link to = Boolean.FALSE.equals(everybody) ? grantee : null;", "Link to = grantee;"),
    ("limit: scope", E, "limits.add(Reason.of(CROSS_SCOPE));", ""),
    ("limit: scope of a database", E, "if (request.target() != Target.DATABASE) {", "if (true) {"),
    ("limit: columns granted", E, 'limits.add(Reason.of("granted-on-columns"));', ""),
    ("limit: columns of a sequence", E, 'limits.add(Reason.of("columns-not-observed"));', ""),
    ("limit: any privilege of a sequence", E, '&& request.privilege().equals("SELECT")) {', ") {"),
    ("limit: identity switch", E, 'limits.add(new Reason("identity-switch-available", PostgresqlFacts.ROLE + "/" + r))', "{ }"),
    ("limit: role change", E, 'limits.add(new Reason("role-change-available", PostgresqlFacts.ROLE + "/" + r))', "{ }"),
    ("limit: both", E, 'if (session || limits.stream().noneMatch(l -> l.code().equals("identity-switch-available"))) {', "if (true) {"),
    ("limit: CONNECT names the switch only", E, "if (session || limits", "if (limits"),
    ("limit: every database privilege names both", E, ' && request.privilege().equals("CONNECT");', ";"),
    ("limit: owner", E, 'limits.add(new Reason("owner-can-grant", PostgresqlFacts.ROLE + "/" + o))', "{ }"),
    ("limit: superuser to switch to", E, 'if (item == null || !"false".equals(item.facts().get("superuser"))) {', "if (false) {"),
    ("limit: a role in doubt to switch to", E, 'if (item == null || !"false".equals(item.facts().get("superuser"))) {', 'if (item != null && "true".equals(item.facts().get("superuser"))) {'),
    ("limit: roles only possibly switched to", E, "roles.addAll(as.possible.keySet());", ""),
    ("limit: the subject itself", E, "roles.remove(subject);", ""),
    ("limit: the role that has it", E, "? reach.sure.get(h).origin :", "? h :"),
    ("limit: a role that it is not", E, "roles.size() == 1 ? roles.iterator().next()", "true ? roles.iterator().next()"),
    ("mixed scopes", E, "all.add(mixed() || !facts.oneScope(premises) ? qualified(last, CROSS_SCOPE) : last);", "all.add(last);"),
    ("mixed scopes in the cluster", E, "all.add(mixed() || !facts.oneScope(premises) ? qualified(last, CROSS_SCOPE) : last);",
     "all.add(mixed() ? qualified(last, CROSS_SCOPE) : last);"),
    ("no scope is one scope", F, "return found.size() == 1 && !found.contains(null);", "return found.size() == 1;"),
    ("column not observed", E, '? null : "column-not-observed";', "? null : null;"),
    ("column not observed, always", E, "&& g.column() == request.column())\n", "&& false)\n"),
    # "certain witness first" left the list with the limit on the work (M2-9): the search now takes the most certain ways first and stops there,
    # so a change of the comparison alone is not noticed by any test.
    # Bounds and provenance
    ("bound, by one", E, "if (++steps > maxSteps) {", "if (++steps >= maxSteps) {"),
    ("bound, one more", E, "if (++steps > maxSteps) {", "if (steps++ > maxSteps) {"),
    ("grants are free", E, GRANT, "for (Grant g : facts.grants(object)) {"),
    ("memberships are free", R, "for (Membership m : facts.memberships(p.role)) {\n            step.run();", "for (Membership m : facts.memberships(p.role)) {"),
    ("possible memberships are free", R, "        step.run();\n        Boolean allows", "        Boolean allows"),
    ("reasons, by one", E, "open.size() < MAX_NAMED ?", "open.size() <= MAX_NAMED ?"),
    ("reasons without the last", E, "open.size() < MAX_NAMED ?", "open.size() < MAX_NAMED - 1 ?"),
    ("bound of zero", E, "if (maxSteps < 1) {", "if (maxSteps < 0) {"),
    ("provenance: evaluator", E, "!provenance.evaluator().equals(NAME) || ", ""),
    ("provenance: version", E, "!provenance.evaluatorVersion().equals(VERSION) || ", ""),
    ("provenance: domain", E, "|| !provenance.domain().equals(DOMAIN)", ""),
    ("provenance: assumptions", E, "|| !provenance.assumptions().isEmpty()", ""),
    ("facts of another source", E, "if (!query.resource().ref().source().equals(facts.source())) {", "if (false) {"),
    # Rows (M2-7): row security
    ("L2: version", S, "if (!ServerVersion.supports(facts.predefined())) {", "if (false) {"),
    ("L2: catalogs", S, "if (on.onSystemRelation()) {", "if (false) {"),
    ("L2: relation in another partition", S, "if (relation != null && !on.partition().equals(relation.partition())) {", "if (false) {"),
    ("L2: premises in doubt", S, "if (!q.open.isEmpty()) {\n            return q.undecided();", "if (role == null || relation == null) {\n            return q.undecided();"),
    ("L2: a view is a table", S, 'case "view" -> Optional.of("view-definition-not-observed");', 'case "view" -> Optional.empty();'),
    ("L2: a materialized view is a table", S, 'case "table", "partitioned-table" -> Optional.empty();\n            case "view" -> Optional.of("view-definition-not-observed");\n            case "materialized-view" -> Optional.of("materialized-view-state-not-observed");',
     'case "table", "partitioned-table", "materialized-view" -> Optional.empty();\n            case "view" -> Optional.of("view-definition-not-observed");'),
    ("L2: a foreign table is a table", S, 'case "foreign-table" -> Optional.of("foreign-data-not-observed");', 'case "foreign-table" -> Optional.empty();'),
    ("L2: a partitioned table is none", S, 'case "table", "partitioned-table"', 'case "table"'),
    ("L2: scope", S, "all.add(PostgresqlEvaluator.qualified(q.declared(relation.item(), q.ref(relation.item()), q.query.resource().ref()), PostgresqlEvaluator.CROSS_SCOPE));",
     "all.add(q.declared(relation.item(), q.ref(relation.item()), q.query.resource().ref()));"),
    ("L2: forced for all", S, "if (Boolean.TRUE.equals(forced)) {\n            return null;", "if (!Boolean.FALSE.equals(forced)) {\n            return null;"),
    ("L2: FORCE not readable is off", S, "if (path != null && Boolean.FALSE.equals(forced)) {", "if (path != null) {"),
    ("L2: no owner", S, "if (nobody != null) {", "if (false) {"),
    ("L2: possible owner", S, "if (reach.leadsTo(Reach.id(o))) {\n                q.open", "if (false) {\n                q.open"),
    ("L2: policy in doubt", S, "if (!p.item().usable() || p.on()", "if (p.on()"),
    ("L2: relation of a policy in doubt", S, "|| p.on() != null && !p.on().item().usable()) {", ") {"),
    ("L2: policy of no relation", S, 'if (p.on() == null) {\n            return Optional.of(new Reason("facts-incomplete", p.item().name()));', "if (p.on() == null) {\n            return null;"),
    ("L2: policy without expression", S, "|| Boolean.FALSE.equals(expression)", ""),
    ("L2: unknown command is another", S, '&& !command.policy.equals(of)) {', '&& !command.policy.equals(of) || of == null || of.equals("other")) {'),
    ("L2: what is not readable applies", S, 'readable ? "policy-not-evaluated" : "facts-not-readable"', '"policy-not-evaluated"'),
    ("L2: PUBLIC not readable is no", S, "if (!Boolean.FALSE.equals(everybody)) {", "if (Boolean.TRUE.equals(everybody)) {"),
    ("L2: role of a policy in doubt", S, "if (!r.item().usable()) {", "if (false) {"),
    ("L2: certain role of a policy", S, "if (reach.sure.containsKey(Reach.id(r))) {", "if (false) {"),
    ("L2: possible role of a policy", S, "if (reach.leadsTo(Reach.id(r))) {\n                return", "if (false) {\n                return"),
    ("L2: roles that are missing", S, "return p.complete() ? null :", "return true ? null :"),
    ("L2: USING does not count for INSERT", S, "if (command != Command.INSERT_ROWS || Boolean.TRUE.equals(using)) {", "if (command != Command.INSERT_ROWS) {"),
    ("L2: WITH CHECK counts for all", S, "if (command != Command.INSERT_ROWS || Boolean.TRUE.equals(using)) {", "if (Boolean.TRUE.equals(using)) {"),
    ("L2: USING not readable is no", S, "using == null ? null : check;", "check;"),
    ("L2: policies are free", S, "for (Policy p : facts.policies(relation)) {\n            q.step();", "for (Policy p : facts.policies(relation)) {"),
    ("L2: policies not a dependency", S, "List.of(PostgresqlFacts.RELATION, PostgresqlFacts.POLICY)", "List.of(PostgresqlFacts.RELATION)"),
    ("L2: roles of policies not a dependency", S, "PostgresqlFacts.POLICY_ON, PostgresqlFacts.POLICY_ROLE)", "PostgresqlFacts.POLICY_ON)"),
    ("L2: relations of policies not a dependency", S, "PostgresqlFacts.POLICY_ON, PostgresqlFacts.POLICY_ROLE)", "PostgresqlFacts.POLICY_ROLE)"),
    ("L2: owner not a dependency", S, "List.of(PostgresqlFacts.OWNED_BY, PostgresqlFacts.POLICY_ON", "List.of(PostgresqlFacts.POLICY_ON"),
    ("L2: relation not a dependency", S, "List.of(PostgresqlFacts.RELATION, PostgresqlFacts.POLICY)", "List.of(PostgresqlFacts.POLICY)"),
    ("L2: memberships not a dependency", S, "new TreeSet<>(new PostgresqlEvaluator().dependencies(q.connect().askedFor(source, query.subject().ref().nativeId())).entries().get(source))", "new TreeSet<>()"),
    # Rows: what a DENIED leaves open
    ("L2 limit: scope", S, "Set.of(Reason.of(PostgresqlEvaluator.CROSS_SCOPE), Reason.of(", "Set.of(Reason.of("),
    ("L2 limit: indirect paths", S, ", Reason.of(PostgresqlEvaluator.INDIRECT))", ")"),
    ("L3 limit: indirect paths", L, "q.noPath(Set.of(Reason.of(PostgresqlEvaluator.INDIRECT)))", "q.noPath(Set.of())"),
    ("L2 limit: policies of others", S, "forOthers.forEach(p -> p.roles().forEach(r -> seeing.add(Reach.id(r))));", ""),
    ("L2 limit: owner to switch to", S, "owners.forEach(o -> seeing.add(Reach.id(o)));", ""),
    ("L2 limit: owner to switch to, forced", S, "if (!Boolean.TRUE.equals(forced)) {\n            owners.forEach", "if (true) {\n            owners.forEach"),
    ("L2 limit: both", S, "role.isPresent() && !named", "role.isPresent()"),
    ("L2 limit: name of the way", S, 'way == Through.SET ? "identity-switch-available" : "role-change-available"', '"identity-switch-available"'),
    ("L2 limit: owner can change", S, "if (way == Through.ANY_OPTION) {", "if (false) {"),
    ("L2 limit: possible roles", S, "roles.addAll(as.possible.keySet());", ""),
    ("L2 limit: itself", S, "roles.remove(q.who.nativeId());", ""),
    ("L2 limit: superuser to switch to", S, '!"false".equals(item.facts().get("superuser")) || ', ""),
    ("L2 limit: BYPASSRLS to switch to", S, ' || !"false".equals(item.facts().get("bypass_rls"))', ""),
    ("L2 limit: attributes in doubt", S, '!"false".equals(item.facts().get("bypass_rls"))', '"true".equals(item.facts().get("bypass_rls"))'),
    ("L2 limit: a role that it is not", S, 'roles.size() == 1 ? roles.iterator().next() : "any"', "roles.iterator().next()"),
    # Rows: the login
    ("L3: admitted without an assumption", L, "if (assumed == null) {", "if (false) {"),
    ("L3: residual", L, 'q.undecided(Condition.of("login-admitted", PostgresqlFacts.DATABASE + "/" + database))', "q.undecided()"),
    ("L3: expiry without an assumption", L, 'q.open(Reason.of("password-expired"));', ""),
    ("L3: assumption not in the derivation", L, "Step.assumption(LoginAssumption.KEY, q.who, q.ref(in.item()))", 'Step.rule("logged-in", q.who, q.ref(in.item()))'),
    ("L3: version", L, "if (!ServerVersion.supports(q.facts.predefined())) {", "if (false) {"),
    ("L3: database that takes none", L, 'out.add(Reason.of("database-takes-no-connection"));', "{ }"),
    ("L3: invalid database", L, 'if ("-2".equals(', 'if ("-3".equals('),
    ("L3: limit of the role", L, 'noConnection(q, role, superuser, "role-connection-limit-is-zero", out);', ""),
    ("L3: limit of the database", L, 'noConnection(q, db, superuser, "database-connection-limit-is-zero", out);', ""),
    ("L3: limit for a superuser", L, 'limit.equals("0") && Boolean.FALSE.equals(superuser)', 'limit.equals("0")'),
    ("L3: limit not readable", L, 'if (limit == null || !limit.matches("-?[0-9]{1,10}")) {', 'if (limit == null) {\n            return;\n        } else if (false) {'),
    ("L3: limit, SUPERUSER not readable", L, 'limit.equals("0") && superuser == null', "false"),
    ("L3: what is open does not matter", L, "        if (!q.open.isEmpty()) {\n            return q.undecided();\n        }\n        if (assumed", "        if (assumed"),
    ("L3: expired at that moment", L, "Instant.parse(until).isBefore(q.provenance.evaluatedAt())", "!Instant.parse(until).isAfter(q.provenance.evaluatedAt())"),
    ("L3: infinity in the past", L, 'until.equals("-infinity") || ', ""),
    ("L3: infinity", L, '|| until.equals("infinity")', ""),
    ("L3: expiry not readable", L, 'q.open("facts-not-readable", role.item().name());\n            return false;', "return false;"),
    ("L3: role not a dependency", L, "List.of(PostgresqlFacts.ROLE, PostgresqlFacts.DATABASE)", "List.of(PostgresqlFacts.DATABASE)"),
    ("L3: database not a dependency", L, "List.of(PostgresqlFacts.ROLE, PostgresqlFacts.DATABASE)", "List.of(PostgresqlFacts.ROLE)"),
    # Rows: privileges and the whole
    ("domain: settings of roles and databases not said", B, 'all.put("role-and-database-settings", "none that takes an access away");', ""),
    ("domain: state of the server not said", B, 'all.put("server-state", "accepts writes, not in recovery");', ""),
    ("L1: CONNECT not required", P, "case Denied d -> {", "case Denied d when part == parts.getFirst() -> { }\n                case Denied d -> {"),
    ("L1: privilege not required", P, "case Denied d -> {", "case Denied d when part == parts.getLast() -> { }\n                case Denied d -> {"),
    ("L1: UNKNOWN before DENIED", P, "if (denied != null) {", "if (denied != null && open.isEmpty()) {"),
    ("L1: UNKNOWN is enough", P, "default -> open.addAll(part.reasons());", "default -> { }"),
    ("L1: sequence columns", P, 'Set.of("granted-on-columns", "columns-not-observed")', 'Set.of("granted-on-columns")'),
    ("L1: any schema of that name", P, "schemas.size() == 1\n", "!schemas.isEmpty()\n"),
    ("L1: ambiguous schema", P, 'schemas.isEmpty() ? "object-not-observed" : "ambiguous-name"', '"object-not-observed"'),
    ("L1: switch before the session", P, 'part == parts.getFirst() ? without(d.limits(), "identity-switch-available") : d.limits()', "d.limits()"),
    ("L1: switch within the session", P, 'part == parts.getFirst() ? without(d.limits(), "identity-switch-available") : d.limits()', 'without(d.limits(), "identity-switch-available")'),
    ("L2 limit: no owner of the database", S, "way, q.request.privilege().database(), q::step", "way, null, q::step"),
    ("L1: joints of the derivation", P, 'Step.rule("also-needed"', 'Step.rule("and"'),
    ("L1: dependencies of USAGE", P, 'List.of(q.connect(), q.usage(q.privilege().database() + ".1"), q.privilege())', "List.of(q.connect(), q.privilege())"),
    ("L1: dependencies of the privilege", P, 'List.of(q.connect(), q.usage(q.privilege().database() + ".1"), q.privilege())', 'List.of(q.connect(), q.usage(q.privilege().database() + ".1"))'),
    ("L1: bound", P, "this.privileges = new PostgresqlEvaluator(maxSteps);", "this.privileges = new PostgresqlEvaluator();"),
    ("causes: privileges", W, 'causes.add(new Reason("privilege-not-held", p.query().action().name()))', "{ }"),
    ("causes: rows", W, 'causes.add(Reason.of("no-policy-lets-a-row-through"));', ""),
    ("causes: login", W, "causes.addAll(l3.refusals(query, facts, p3));", ""),
    ("rows bound, by one", B, "if (++steps > layer.maxSteps) {", "if (++steps >= layer.maxSteps) {"),
    ("rows bound, one more", B, "if (++steps > layer.maxSteps) {", "if (steps++ > layer.maxSteps) {"),
    ("rows bound of zero", B, "if (maxSteps < 1) {", "if (maxSteps < 0) {"),
    ("rows reasons, by one", B, "open.size() < PostgresqlEvaluator.MAX_NAMED ?", "open.size() <= PostgresqlEvaluator.MAX_NAMED ?"),
    ("rows reasons without the last", B, "open.size() < PostgresqlEvaluator.MAX_NAMED ?", "open.size() < PostgresqlEvaluator.MAX_NAMED - 1 ?"),
    ("rows provenance: evaluator", B, "!provenance.evaluator().equals(name) || ", ""),
    ("rows provenance: version", B, "!provenance.evaluatorVersion().equals(VERSION) || ", ""),
    ("rows provenance: domain", B, " || !provenance.domain().equals(DOMAIN)", ""),
    ("rows provenance: assumptions", B, "        LoginAssumption.in(provenance.assumptions());\n", ""),
    ("rows facts of another source", B, "if (!query.resource().ref().source().equals(facts.source())) {", "if (false) {"),
    ("rows premise in doubt", B, "} else if (!item.item().usable()) {", "} else if (false) {"),
    ("rows attribute not readable", B, "if (value == null) {", "if (false) {"),
    # A session that begins as another role (ALTER ROLE ... SET role is not observed)
    ("settings: not considered", W, "if (why != null) {", "if (false) {"),
    ("settings: privileges on columns", W, "if (role.isEmpty() && part == privileges.get(2)) {", "if (false) {"),
    ("settings: SET FALSE", W, "List.of(q.who.nativeId()), Through.SET,", "List.of(q.who.nativeId()), Through.INHERIT,"),
    ("settings: memberships not known", W, "        roles.addAll(as.possible.keySet());\n", ""),
    ("settings: what the other role inherits", W, "reach.leadsTo(Reach.id(g.grantee()))", "roles.contains(Reach.id(g.grantee()))"),
    ("settings: privileges that were not read", W, "(g.privileges() == null || g.privileges().contains(asked.privilege()))", "g.privileges() != null && g.privileges().contains(asked.privilege())"),
    ("settings: another privilege on columns", W, "(g.privileges() == null || g.privileges().contains(asked.privilege()))", "true"),
    ("settings: CONNECT comes before", W, " && privileges.getFirst().outcome() != Outcome.DENIED", ""),
    ("settings: the login comes before", W, " && login.outcome() != Outcome.DENIED && privileges", " && privileges"),
    ("settings: one part is enough", W, "            if (role.isEmpty()) {\n                return null;", "            if (role.isEmpty()) {\n                continue;"),
    ("settings: USAGE", W, "List.of(privileges.get(1), privileges.get(2), rows)", "List.of(privileges.get(2), rows)"),
    ("settings: row security", W, "List.of(privileges.get(1), privileges.get(2), rows)", "List.of(privileges.get(1), privileges.get(2))"),
    ("settings: a privilege that is UNKNOWN by its columns", W, " || RowPrivilegesEvaluator.perhapsByColumn(part)", ""),
    ("settings: layers that do not deny", W, "return layer.outcome() == Outcome.DENIED ? new Unknown(", "return layer != null ? new Unknown("),
    ("settings: causes of an UNKNOWN", W, "login), Set.of());", 'login), Set.of(Reason.of("no-policy-lets-a-row-through")));'),
    ("settings: which role", W, "reach.sure.get(holder).origin", '"any"'),
    ("rows version", B, 'VERSION = "2"', 'VERSION = "1"'),
    # The limits of a DENIED in the shared type
    ("limits are not reasons", A, "            out.addAll(limits);\n", ""),
    ("limits get lost", A, "new Denied(query, layer, coverage, limits, provenance)", "new Denied(query, layer, coverage, provenance)"),
]

RUNNER = """
import org.junit.platform.launcher.core.*;
import org.junit.platform.launcher.listeners.SummaryGeneratingListener;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;
public class RunTests {
    public static void main(String[] args) {
        var listener = new SummaryGeneratingListener();
        var request = LauncherDiscoveryRequestBuilder.request().selectors(java.util.Arrays.stream(args).map(a -> selectClass(a)).toList()).build();
        LauncherFactory.create().execute(request, listener);
        var s = listener.getSummary();
        System.out.println(s.getTestsStartedCount() + " tests, " + s.getTotalFailureCount() + " failures");
        s.getFailures().stream().limit(1).forEach(f -> System.out.println(f.getTestIdentifier().getDisplayName()));
        System.exit(s.getTotalFailureCount() > 0 ? 3 : 0);
    }
}
"""


def classpath():
    out = MODULE / "target/mutations-classpath.txt"
    subprocess.run([str(BACKEND / "mvnw"), "-q", "test-compile", "dependency:build-classpath", "-Dmdep.includeScope=test", "-Dmdep.outputFile=target/mutations-classpath.txt",
                    "-pl", "modules/access", "-am"], cwd=BACKEND, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cp = out.read_text().strip()
    engine = next(p for p in cp.split(":") if "junit-platform-engine" in p)
    version = pathlib.Path(engine).parent.name
    launcher = pathlib.Path(engine).parents[2] / "junit-platform-launcher" / version / f"junit-platform-launcher-{version}.jar"
    return f"{cp}:{launcher}"


def execute(base, cp, classes, tests, limit):
    work = base / "cwd"
    (work / "target").mkdir(parents=True, exist_ok=True)
    command = ["java", "-XX:TieredStopAtLevel=1", "-cp", f"{classes}:{MODULE}/target/test-classes:{MODULE}/target/classes:{base.parent}:{cp}", "RunTests"]
    try:
        p = subprocess.run(command + ["io.identivyr.access.postgresql." + t if t.startswith(("P", "Row")) else "io.identivyr.access." + t for t in tests], cwd=work,
                           capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return 3, "timeout"
    return p.returncode, " | ".join(p.stdout.splitlines()[-2:])


def mutate(root, cp, limit, mutation):
    name, file, old, new = mutation
    base = pathlib.Path(tempfile.mkdtemp(dir=root))
    try:
        shutil.copytree(SOURCES, base / "src")
        target = base / "src" / file
        text = target.read_text()
        if text.count(old) != 1:
            return name, "NOT APPLIED", f"{text.count(old)} places"
        target.write_text(text.replace(old, new))
        classes = base / "classes"
        p = subprocess.run(["javac", "-nowarn", "-proc:none", "-d", str(classes), "-cp", cp] + [str(f) for f in (base / "src").rglob("*.java")], capture_output=True, text=True)
        if p.returncode:
            return name, "NOT COMPILED", next((line for line in p.stderr.splitlines() if "error" in line), "")
        fast = FAST + (["AccessResultTest"] if file == A else [])
        for tests in (FAST_ROWS, SLOW_ROWS) if file in ROWS else (fast, FAST_ROWS, SLOW, SLOW_ROWS):
            code, what = execute(base, cp, classes, tests, limit)
            if code == 3:
                return name, "detected", what
            if code:
                return name, "BROKEN RUN", what
        return name, "SURVIVED", ""
    finally:
        shutil.rmtree(base)


def main():
    chosen = [m for m in MISTAKES + OTHERS if len(sys.argv) == 1 or m[0] in sys.argv[1:]]
    os.environ.pop("_JAVA_OPTIONS", None)
    cp = classpath()
    os.environ.pop("JAVA_TOOL_OPTIONS", None)
    root = pathlib.Path(tempfile.mkdtemp(prefix="idv-mutations-"))
    try:
        (root / "RunTests.java").write_text(RUNNER)
        subprocess.run(["javac", "-proc:none", "-cp", cp, "-d", str(root), str(root / "RunTests.java")], check=True)
        base = root / "unchanged"
        base.mkdir()
        start = time.monotonic()
        code, what = execute(base, cp, MODULE / "target/classes", FAST + SLOW + FAST_ROWS + SLOW_ROWS + ["AccessResultTest"], 1200)
        if code:
            raise SystemExit(f"the tests fail without any mutation: {what}")
        # A run over the limit counts as detected: the limit is far above what all the tests take here, side by side with others.
        limit = max(180, round(4 * (time.monotonic() - start)))
        print("unchanged:", what, f"(limit {limit} s)")
        with concurrent.futures.ThreadPoolExecutor(max(1, (os.cpu_count() or 2) - 1)) as pool:
            results = []
            for r in pool.map(lambda m: mutate(root, cp, limit, m), chosen):
                print(r[1], *r[::2], sep="\t", flush=True)
                results.append(r)
    finally:
        shutil.rmtree(root)
    mistakes = {m[0] for m in MISTAKES}
    detected = [r[0] for r in results if r[1] == "detected"]
    print(f"{len(detected)} of {len(results)} detected; {sum(n in mistakes for n in detected)} of {sum(m[0] in mistakes for m in chosen)} mistakes of the preparation")
    sys.exit(len(detected) != len(results))


if __name__ == "__main__":
    main()
