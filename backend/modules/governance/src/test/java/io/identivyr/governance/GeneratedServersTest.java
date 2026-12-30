package io.identivyr.governance;

import static io.identivyr.governance.World.observed;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.DatabaseFacts.NamedObject;
import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.PrivilegeGrant;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.DatabaseFacts.RoleMembership;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * G08 on 8,000 generated servers, against answers computed here from plain tables of texts. Two thirds of them are seen through
 * a damaged reading: the rule may then say that it cannot tell, and never something else than the whole server says.
 */
class GeneratedServersTest {

    private static final int SERVERS = 8000;
    private static final String[] ROLES = {"r0", "r1", "r2", "r3"};
    private static final String EVERYBODY = "everybody";
    private static final ObjectName[] OBJECTS = {new ObjectName(ObjectKind.DATABASE, "", "", "crm"), new ObjectName(ObjectKind.SCHEMA, "crm", "", "s"),
        new ObjectName(ObjectKind.RELATION, "crm", "s", "t0"), new ObjectName(ObjectKind.RELATION, "crm", "s", "t1")};
    private static final String[][] PRIVILEGES = {{"CONNECT", "TEMPORARY", "CREATE"}, {"USAGE", "CREATE"}, {"SELECT", "INSERT", "USAGE"}, {"SELECT", "INSERT", "USAGE"}};

    /** One row of the server: whom, by whom, and what, with a star for what can be granted on. */
    private record Row(String to, String by, Set<String> what) {
    }

    private static Set<String> some(Random r, String[] from, boolean star, boolean notEmpty) {
        Set<String> out = new HashSet<>();
        do {
            for (String p : from) {
                if (r.nextInt(2) == 0) {
                    out.add(p);
                    if (star && r.nextInt(4) == 0) {
                        out.add(p + "*");
                    }
                }
            }
        } while (notEmpty && out.isEmpty());
        return out;
    }

    private static String[] texts(Set<String> what) {
        return what.stream().filter(p -> p.endsWith("*") || !what.contains(p + "*")).toArray(String[]::new);
    }

    private static String letters(Set<String> what) {
        return String.join("", what);
    }

    @Test
    void neverAnAnswerAgainstTheTruth() {
        Map<Outcome, Integer> seen = new EnumMap<>(Outcome.class);
        for (int seed = 0; seed < SERVERS; seed++) {
            Random r = new Random(seed);
            int damage = seed % 3 == 0 ? 0 : 3 + r.nextInt(12);
            DatabaseWorld w = new DatabaseWorld();
            w.loginRoles.clear();
            w.databaseObjects.clear();
            w.coverage.replaceAll(c -> c.partition().equals("schema:crm.sales")
                    ? new Facts.Coverage("pg", "schema:crm.s", c.type(), c.runId(), Set.of(), Set.of()) : c);
            Map<EntityRef, Outcome> truth = new HashMap<>();

            // The server.
            Map<Integer, List<Row>> rows = new HashMap<>(); // -1 - r: memberships of role r; o: grants on object o
            String[] owner = new String[OBJECTS.length];
            boolean[] there = new boolean[OBJECTS.length];
            boolean[] untouched = new boolean[OBJECTS.length];
            for (int o = 0; o < OBJECTS.length; o++) {
                owner[o] = ROLES[r.nextInt(ROLES.length)];
                there[o] = o < 2 || r.nextInt(5) > 0;
                untouched[o] = r.nextInt(4) == 0;
                List<Row> list = new ArrayList<>();
                for (int i = there[o] && !untouched[o] ? r.nextInt(5) : 0; i > 0; i--) {
                    boolean all = r.nextInt(4) == 0;
                    Row row = new Row(all ? EVERYBODY : ROLES[r.nextInt(ROLES.length)], ROLES[r.nextInt(ROLES.length)], some(r, PRIVILEGES[o], !all, true));
                    if (list.stream().noneMatch(x -> x.to().equals(row.to()) && x.by().equals(row.by()))) {
                        list.add(row);
                    }
                }
                rows.put(o, list);
            }
            for (int role = 0; role < 2; role++) {
                List<Row> list = new ArrayList<>();
                for (int i = r.nextInt(4); i > 0; i--) {
                    Row row = new Row(ROLES[2 + r.nextInt(2)], ROLES[r.nextInt(ROLES.length)], some(r, new String[] {"a", "i", "s"}, false, false));
                    if (list.stream().noneMatch(x -> x.to().equals(row.to()) && x.by().equals(row.by()))) {
                        list.add(row);
                    }
                }
                rows.put(-1 - role, list);
            }

            // What was approved, and the answers.
            for (Map.Entry<Integer, List<Row>> e : rows.entrySet()) {
                int o = e.getKey();
                Map<String, Set<String>> together = new HashMap<>();
                e.getValue().forEach(x -> together.computeIfAbsent(x.to(), k -> new HashSet<>()).addAll(x.what()));
                Map<String, Set<String>> approved = new HashMap<>();
                for (String to : o < 0 ? List.of("r2", "r3") : List.of("r0", "r1", "r2", "r3", EVERYBODY)) {
                    if (r.nextInt(3) == 0) {
                        continue;
                    }
                    Set<String> what = together.containsKey(to) && r.nextInt(3) > 0 ? together.get(to)
                            : o < 0 ? some(r, new String[] {"a", "i", "s"}, false, false) : some(r, PRIVILEGES[o], !to.equals(EVERYBODY), true);
                    approved.put(to, what);
                    if (o < 0) {
                        w.approveMembership(ROLES[-1 - o], to, letters(what));
                        truth.put(GovernanceRules.approvedMembership("pg", ROLES[-1 - o], to),
                                together.containsKey(to) && together.get(to).containsAll(what) ? Outcome.COMPLIANT : Outcome.VIOLATION);
                    } else {
                        w.approveGrant(OBJECTS[o], to.equals(EVERYBODY) ? null : to, texts(what));
                        Set<String> has = new HashSet<>(together.getOrDefault(to, Set.of()));
                        if (there[o] && untouched[o] && to.equals(owner[o])) {
                            has.addAll(what);
                        }
                        if (there[o] && untouched[o] && o == 0 && to.equals(EVERYBODY)) {
                            has.addAll(Set.of("CONNECT", "TEMPORARY"));
                        }
                        truth.put(GovernanceRules.approvedGrant("pg", OBJECTS[o], to.equals(EVERYBODY) ? "" : to),
                                has.containsAll(what) ? Outcome.COMPLIANT : Outcome.VIOLATION);
                    }
                }
                for (Row x : e.getValue()) {
                    Set<String> allowed = approved.getOrDefault(x.to(), Set.of());
                    boolean fine = approved.containsKey(x.to()) && allowed.containsAll(x.what());
                    if (o < 0) {
                        truth.put(member(ROLES[-1 - o], x).ref(), fine ? Outcome.COMPLIANT : Outcome.VIOLATION);
                        continue;
                    }
                    Set<String> rest = new HashSet<>(x.what());
                    rest.removeAll(allowed);
                    boolean servers = o == 0 && x.to().equals(EVERYBODY) && x.by().equals(owner[o]) && Set.of("CONNECT", "TEMPORARY").containsAll(rest);
                    truth.put(given(OBJECTS[o], x).ref(), fine || servers ? Outcome.COMPLIANT
                            : x.to().equals(owner[o]) ? Outcome.NOT_APPLICABLE : Outcome.VIOLATION);
                }
            }

            observe(w, r, damage, rows, owner, there, untouched);
            Evaluation e = w.shuffled(r.nextLong()).evaluate();
            Map<EntityRef, Outcome> got = e.assessments().stream().filter(a -> a.rule() == Rule.G08)
                    .collect(Collectors.toMap(Assessment::object, Assessment::outcome));
            assertThat(got.keySet()).as("seed " + seed).containsAll(truth.keySet().stream().filter(x -> x.type().startsWith("governance.")).toList());
            if (damage == 0) {
                assertThat(got.keySet()).as("seed " + seed).containsAll(truth.keySet());
            }
            for (Map.Entry<EntityRef, Outcome> a : got.entrySet()) {
                seen.merge(a.getValue(), 1, Integer::sum);
                if (a.getKey().nativeId().startsWith("old") || damage > 0 && a.getValue() == Outcome.NOT_EVALUABLE) {
                    continue;
                }
                assertThat(a.getValue()).as("seed " + seed + " " + a.getKey()).isEqualTo(truth.get(a.getKey()));
            }
            assertThat(e.findings()).filteredOn(f -> f.rule() == Rule.G08).extracting(Finding::key).doesNotHaveDuplicates()
                    .hasSize((int) got.values().stream().filter(o -> o == Outcome.VIOLATION).count());
            assertThat(w.shuffled(~seed).evaluate()).as("seed " + seed).isEqualTo(e);
        }
        assertThat(seen.keySet()).containsExactlyInAnyOrder(Outcome.values());
        assertThat(seen.values()).allMatch(n -> n > 1000);
    }

    private static RoleMembership member(String role, Row x) {
        return DatabaseWorld.membership(role, x.to(), letters(x.what()), x.by());
    }

    private static PrivilegeGrant given(ObjectName on, Row x) {
        return DatabaseWorld.grant(on, x.to().equals(EVERYBODY) ? null : x.to(), x.by(), texts(x.what()));
    }

    private static boolean hit(Random r, int damage) {
        return damage > 0 && r.nextInt(damage) == 0;
    }

    /** What the connector and the projection make of the server. The identifier of a role is here its name. */
    private static void observe(DatabaseWorld w, Random r, int damage, Map<Integer, List<Row>> rows, String[] owner, boolean[] there, boolean[] untouched) {
        for (String role : ROLES) {
            if (hit(r, damage)) {
                // Not seen, or seen without a name: the reading that would have it says that it is not whole.
                w.spoil("pg", "pg.role", r.nextBoolean(), "coverage-partial");
                if (r.nextBoolean()) {
                    w.loginRoles.add(new LoginRole(World.role(role), "", true, observed("cluster", Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
                }
            } else {
                w.loginRoles.add(World.role(role, role, true));
            }
        }
        for (int o = 0; o < OBJECTS.length; o++) {
            if (!there[o]) {
                if (r.nextBoolean()) {
                    w.databaseObjects.add(new NamedObject(DatabaseWorld.ref(OBJECTS[o]), Optional.of(OBJECTS[o]), r.nextBoolean(), Optional.empty(),
                            observed(OBJECTS[o].partition(), Standing.NOT_OBSERVED, Age.STALE)));
                }
                continue;
            }
            NamedObject seen = DatabaseWorld.object(OBJECTS[o], untouched[o], owner[o]);
            String type = DatabasePrivileges.type(OBJECTS[o].kind());
            if (!hit(r, damage)) {
                w.databaseObjects.add(seen);
            } else {
                switch (r.nextInt(4)) {
                    case 0 -> w.spoil("pg", type, r.nextBoolean(), "coverage-partial");
                    case 1 -> w.databaseObjects.add(new NamedObject(seen.ref(), Optional.empty(), untouched[o], seen.owner(),
                            observed(OBJECTS[o].partition(), Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
                    case 2 -> w.databaseObjects.add(new NamedObject(seen.ref(), seen.name(), r.nextBoolean(), seen.owner(),
                            observed(OBJECTS[o].partition(), Standing.UNKNOWN, Age.STALE)));
                    default -> {
                        w.spoil("pg", "pg.owned-by", r.nextBoolean(), "coverage-partial");
                        w.databaseObjects.add(new NamedObject(seen.ref(), seen.name(), untouched[o], Optional.empty(), seen.observed()));
                    }
                }
            }
        }
        rows.forEach((o, list) -> {
            for (Row x : list) {
                if (o < 0) {
                    RoleMembership m = member(ROLES[-1 - o], x);
                    if (hit(r, damage)) {
                        m = damaged(w, r, m);
                    }
                    Optional.ofNullable(m).ifPresent(w.roleMemberships::add);
                } else {
                    PrivilegeGrant g = given(OBJECTS[o], x);
                    if (hit(r, damage)) {
                        g = damaged(w, r, g);
                    }
                    Optional.ofNullable(g).ifPresent(w.privilegeGrants::add);
                }
            }
        });
        if (r.nextBoolean()) {
            // Rows that were revoked before.
            RoleMembership m = DatabaseWorld.membership("r0", "r3", "ais", "r1");
            w.roleMemberships.add(new RoleMembership(DatabaseWorld.ref("pg.membership", "old"), m.role(), m.member(), m.grantor(), m.options(),
                    observed("cluster", Standing.NOT_OBSERVED, Age.STALE)));
            PrivilegeGrant g = DatabaseWorld.grant(OBJECTS[2], "r3", "r1", "SELECT*");
            w.privilegeGrants.add(new PrivilegeGrant(DatabaseWorld.ref("pg.acl-entry", "old"), g.on(), false, g.grantee(), g.grantor(), g.privileges(),
                    observed(OBJECTS[2].partition(), Standing.NOT_OBSERVED, Age.STALE)));
        }
    }

    private static Optional<Reference> lost(DatabaseWorld w, Random r, Optional<Reference> x, String type) {
        w.spoil("pg", type, r.nextBoolean(), "coverage-partial");
        return r.nextBoolean() ? Optional.empty()
                : x.map(y -> new Reference(y.to(), observed("cluster", Standing.UNKNOWN, Age.STALE)));
    }

    private static RoleMembership damaged(DatabaseWorld w, Random r, RoleMembership m) {
        return switch (r.nextInt(4)) {
            case 0 -> {
                w.spoil("pg", "pg.membership", r.nextBoolean(), "coverage-partial");
                yield null;
            }
            case 1 -> DatabaseWorld.seen(new RoleMembership(m.ref(), m.role(), m.member(), m.grantor(), DatabaseWorld.options("ais"), m.observed()),
                    observed("cluster", Standing.UNKNOWN, Age.STALE));
            case 2 -> new RoleMembership(m.ref(), lost(w, r, m.role(), "pg.granted-role"), m.member(), m.grantor(), m.options(), m.observed());
            default -> new RoleMembership(m.ref(), m.role(), lost(w, r, m.member(), "pg.member"), m.grantor(), m.options(), m.observed());
        };
    }

    private static PrivilegeGrant damaged(DatabaseWorld w, Random r, PrivilegeGrant g) {
        return switch (r.nextInt(5)) {
            case 0 -> {
                w.spoil("pg", "pg.acl-entry", r.nextBoolean(), "coverage-partial");
                yield null;
            }
            case 1 -> DatabaseWorld.seen(g, observed(r.nextBoolean() ? g.observed().partition() : null, Standing.UNKNOWN, Age.STALE));
            case 2 -> new PrivilegeGrant(g.ref(), lost(w, r, g.on(), "pg.acl-on"), g.toPublic(), g.grantee(), g.grantor(), g.privileges(), g.observed());
            case 3 -> new PrivilegeGrant(g.ref(), g.on(), g.toPublic(), g.toPublic() ? g.grantee() : lost(w, r, g.grantee(), "pg.acl-grantee"), g.grantor(), g.privileges(), g.observed());
            default -> new PrivilegeGrant(g.ref(), g.on(), g.toPublic(), g.grantee(), Optional.empty(), g.privileges(), g.observed());
        };
    }
}
