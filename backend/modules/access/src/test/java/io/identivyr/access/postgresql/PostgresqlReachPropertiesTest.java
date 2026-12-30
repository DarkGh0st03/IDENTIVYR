package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.ROLES;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.USUAL;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.cluster;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.observe;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlReach.Answer;
import io.identivyr.access.postgresql.PostgresqlReach.Count;
import io.identivyr.access.postgresql.PostgresqlReach.Everywhere;
import io.identivyr.access.postgresql.PostgresqlReach.Held;
import io.identivyr.access.postgresql.PostgresqlReach.Line;
import io.identivyr.access.postgresql.PostgresqlReach.Rest;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The list of what a role has against the question about one object, in both directions (docs/08-engineering/fr-049-reach.md). The
 * criterion: what the list says of a privilege, on a line, for a whole type or by its silence, is what the forward question answers.
 */
class PostgresqlReachPropertiesTest {

    private static final long SEED = PostgresqlPropertiesTest.SEED + 49;
    private static final int CLUSTERS = 400;

    private final Map<String, Integer> seen = new TreeMap<>();
    private String first;

    static Answer list(PgWorld w, String role, String within) {
        return new PostgresqlReach().of(new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ROLE, role), within, w.objects.values(), w.relationships.values(), w.facts(), PgWorld.CONTEXT,
                Work.atMost(20_000_000));
    }

    /** What the list says: an outcome, with what the line gives; or that it is not known of at least one object of the partition. */
    record Said(Outcome outcome, Held held, boolean open, Set<Reason> reasons, Count count) {
    }

    static Said said(Answer a, ObjectState o, PostgresqlRequest q) {
        Rest rest = a.partitions().stream().filter(r -> r.partition().equals(o.partition())).findFirst().orElseThrow();
        Set<Reason> open = new TreeSet<>();
        rest.why().stream().filter(d -> d.privileges().isEmpty() || d.privileges().contains(q.privilege())).forEach(d -> open.add(d.reason()));
        List<Held> held = a.lines().stream().filter(l -> l.object().nativeId().equals(o.nativeId()) && l.object().type().equals(o.type()))
                .filter(l -> l.column() == 0 || l.column() == q.column()).flatMap(l -> l.privileges().stream()).filter(h -> h.privilege().equals(q.privilege())).toList();
        List<Everywhere> all = a.everywhere().stream().filter(e -> e.type().equals(o.type()) && (e.privilege() == null || e.privilege().equals(q.privilege())))
                .filter(e -> e.objects().containsKey(o.partition())).toList();
        for (Held h : held) {
            if (h.confirmed()) {
                return new Said(Outcome.CONFIRMED, h, false, h.reasons(), null);
            }
        }
        for (Everywhere e : all) {
            if (e.doubt() == null) {
                boolean unreadable = open.stream().anyMatch(r -> r.detail().equals(o.type() + "/" + o.nativeId()) && !r.code().equals("facts-incomplete")
                        && !r.code().equals("ambiguous-owner") && !r.code().equals("contradictory-facts"));
                return unreadable && rest.unreadable() > 0 ? new Said(Outcome.UNKNOWN, null, false, open, null)
                        : new Said(Outcome.CONFIRMED, null, false, Set.of(), e.objects().get(o.partition()));
            }
        }
        held.forEach(h -> open.addAll(h.reasons()));
        all.forEach(e -> open.add(e.doubt()));
        return !held.isEmpty() ? new Said(Outcome.UNKNOWN, held.getLast(), false, open, null)
                : !all.isEmpty() ? new Said(Outcome.UNKNOWN, null, false, open, null) : new Said(Outcome.DENIED, null, !open.isEmpty(), open, null);
    }

    static List<PostgresqlRequest> questions(ObjectState o) {
        Target t = o.type().equals(PostgresqlFacts.DATABASE) ? Target.DATABASE : o.type().equals(PostgresqlFacts.SCHEMA) ? Target.SCHEMA : Target.RELATION;
        String database = t == Target.DATABASE ? o.nativeId() : o.nativeId().substring(0, o.nativeId().indexOf('.'));
        List<PostgresqlRequest> out = new ArrayList<>();
        t.privileges.forEach(p -> out.add(new PostgresqlRequest(t, o.partition(), database, o.nativeId(), 0, p)));
        if (t == Target.RELATION) {
            Target.COLUMN.privileges.forEach(p -> List.of(1, 2, 3).forEach(c -> out.add(new PostgresqlRequest(Target.COLUMN, o.partition(), database, o.nativeId(), c, p))));
        }
        return out;
    }

    private int violations(BiFunction<PgWorld, String, Answer> lister, List<PgWorld> worlds) {
        int v = 0;
        for (PgWorld w : worlds) {
            for (String role : ROLES) {
                Answer a = lister.apply(w, role);
                for (ObjectState o : List.copyOf(w.objects.values())) {
                    if (!List.of(PostgresqlFacts.DATABASE, PostgresqlFacts.SCHEMA, PostgresqlFacts.RELATION).contains(o.type())) {
                        continue;
                    }
                    for (PostgresqlRequest q : questions(o)) {
                        AccessResult r = w.ask(role, q);
                        if (r.reasons().stream().anyMatch(x -> x.code().equals("no-such-request"))) {
                            continue; // No statement needs it there: not a doubt, and in no list.
                        }
                        Said s = said(a, o, q);
                        seen.merge(r.outcome() + (s.held() != null ? " on a line" : s.open() ? " in an open partition" : s.outcome() == Outcome.DENIED ? " by silence"
                                : " everywhere"), 1, Integer::sum);
                        boolean same = s.open() ? r.outcome() != Outcome.CONFIRMED : r.outcome() == s.outcome();
                        if (r.outcome() == Outcome.UNKNOWN) { // Every one of its reasons is somewhere, for this privilege.
                            same &= s.reasons().containsAll(r.reasons()) || s.reasons().contains(Reason.of("more-reasons"));
                        } else if (r.outcome() == Outcome.CONFIRMED && same) {
                            Currency c = r.currency().orElseThrow();
                            same = s.held() == null ? (c == Currency.CONTEMPORARY ? s.count().contemporary() : s.count().uncertain()) > 0
                                    : s.held().currency() == c || q.column() > 0;
                        }
                        if (!same) {
                            v++;
                            first = first == null ? role + " " + q + ": the question says " + r.outcome() + r.reasons() + ", the list " + s : first;
                        }
                    }
                }
            }
        }
        return v;
    }

    private static List<PgWorld> worlds(UnaryOperator<PgWorld> change) {
        Random r = new Random(SEED);
        List<PgWorld> out = new ArrayList<>();
        for (int i = 0; i < CLUSTERS; i++) {
            out.add(change.apply(observe(r, cluster(r, 5, 6), USUAL).world()));
        }
        return out;
    }

    @Test
    @DisplayName("The list says of every privilege what the question about it answers, and a list that reads one membership does not")
    void sameAsTheQuestion() {
        List<PgWorld> worlds = worlds(w -> w);
        int violations = violations((w, role) -> list(w, role, null), worlds);
        assertThat(violations).as(first).isZero();
        assertThat(seen.keySet()).contains("CONFIRMED on a line", "UNKNOWN on a line", "CONFIRMED everywhere", "DENIED by silence", "UNKNOWN in an open partition");
        assertThat(violations((w, role) -> {
            PgWorld less = w.copy();
            PostgresqlPropertiesTest.oneMembership(less);
            return list(less, role, null);
        }, worlds)).isPositive();
    }

    @Test
    @DisplayName("The same when a role, a database, a schema or a relation is itself in doubt")
    void objectsInDoubt() {
        Random r = new Random(SEED + 1);
        int violations = violations((w, role) -> list(w, role, null), worlds(w -> {
            List.copyOf(w.objects.keySet()).stream().filter(k -> !k.startsWith("pg.membership") && !k.startsWith("pg.acl")).filter(k -> r.nextInt(8) == 0)
                    .forEach(k -> w.state(k, r.nextBoolean() ? Applicability.UNKNOWN : Applicability.UNCERTAIN));
            return w;
        }));
        assertThat(violations).as(first).isZero();
    }

    // --- Several databases, schemas and kinds of relation, with something of them damaged -------------------------------

    private static final Map<String, String> DATABASES = new TreeMap<>(Map.of("5", "app", "6", "a_b", "7", "s"));
    private static final List<String> SCHEMAS = List.of("s", "x_y");
    private static final List<String> BOUNDARIES = List.of("database:app", "database:a_b", "schema:app.s", "schema:app.x_y", "schema:a_b.s", "schema:s.x_y");
    private static final List<String> KINDS = List.of("table", "view", "sequence", "foreign-table", "materialized-view", "partitioned-table");
    private static final List<String> STATES = List.of("default", "empty", "explicit", "explicit");

    private static <T> T pick(Random r, List<T> of) {
        return of.get(r.nextInt(of.size()));
    }

    /** Three databases with two schemas each, every kind of relation, predefined roles and the owner of the database among those that hold something. */
    private static PgWorld wide(Random r) {
        PgWorld w = PgWorld.cluster();
        ROLES.forEach(w::role);
        List<ObjectState> objects = new ArrayList<>();
        DATABASES.forEach((id, name) -> {
            String database = "database:" + name;
            if (id.equals("5")) {
                w.fact("pg.database 5", "acl_state", pick(r, List.of("default", "explicit")));
            } else {
                w.object("pg.database", id, PgWorld.CLUSTER, pick(r, ROLES), "name", name, "acl_state", pick(r, STATES), "allow_connections", "true", "connection_limit", "-1");
            }
            w.cover(database, List.of("pg.schema", "pg.default-acl", "pg.acl-entry"), List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor"));
            for (int s = 0; s < SCHEMAS.size(); s++) {
                String schema = "schema:" + name + "." + SCHEMAS.get(s);
                w.object("pg.schema", id + "." + (25_000 + s), database, pick(r, ROLES), "name", SCHEMAS.get(s), "acl_state", pick(r, STATES));
                w.cover(schema, List.of("pg.relation", "pg.policy", "pg.acl-entry"),
                        List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor", "pg.policy-on", "pg.policy-role"));
                for (int t = 0; t < 3; t++) {
                    w.object("pg.relation", id + "." + (30_000 + s * 10 + t), schema, r.nextInt(5) == 0 ? "6171" : pick(r, ROLES), "kind", pick(r, KINDS), "acl_state",
                            pick(r, STATES), "row_security", "false", "force_row_security", "false");
                }
            }
        });
        w.objects.values().stream().filter(o -> List.of("pg.database", "pg.schema", "pg.relation").contains(o.type())).forEach(objects::add);
        for (int i = 0; i < 5 + r.nextInt(5); i++) {
            String member = pick(r, ROLES);
            String of = r.nextInt(3) == 0 ? pick(r, List.of("6181", "6182", "6337", "6171")) : pick(r, ROLES);
            if (!member.equals(of)) {
                w.member(member, of, pick(r, List.of("i", "is", "isa", "s", "a", "", "i")));
            }
        }
        for (int i = 0; i < 14; i++) {
            ObjectState o = pick(r, objects);
            int column = o.type().equals("pg.relation") && r.nextInt(2) == 0 ? 1 + r.nextInt(3) : 0;
            if (column == 0 && !"explicit".equals(o.applicableVersion().facts().get("acl_state")) && r.nextInt(12) > 0) {
                continue; // Seldom: a grant where the state says that there is none.
            }
            List<String> privileges = new ArrayList<>(column > 0 ? Target.COLUMN.privileges : questions(o).stream().filter(q -> q.column() == 0)
                    .map(PostgresqlRequest::privilege).toList());
            java.util.Collections.shuffle(privileges, r);
            w.grant(o.type(), o.nativeId(), o.partition(), column, r.nextInt(5) == 0 ? "public" : r.nextInt(6) == 0 ? "6171" : pick(r, ROLES),
                    String.join(",", new TreeSet<>(privileges.subList(0, 1 + r.nextInt(2)))));
        }
        return w;
    }

    private static void damage(PgWorld w, Random r) {
        List<String> objects = w.objects.keySet().stream().filter(k -> !k.startsWith("pg.role") || r.nextInt(3) == 0).toList();
        List<String> links = List.copyOf(w.relationships.keySet());
        String object = pick(r, objects);
        String link = pick(r, links);
        switch (r.nextInt(7)) {
            case 0 -> w.state(object, pick(r, List.of(Applicability.values())));
            case 1 -> w.state(link, pick(r, List.of(Applicability.values())));
            case 2 -> w.objects.remove(object);
            case 3 -> w.relationships.remove(link);
            case 4 -> {
                List<String> facts = List.copyOf(new TreeSet<>(w.objects.get(object).applicableVersion() == null ? Set.of() : w.objects.get(object).applicableVersion().facts().keySet()));
                if (!facts.isEmpty()) {
                    w.fact(object, pick(r, facts), r.nextBoolean() ? null : pick(r, List.of("bogus", "true", "0", "explicit", "empty", "default")));
                }
            }
            case 5 -> w.cover(pick(r, List.copyOf(w.coverage.keySet())), pick(r, List.of(EntryResult.values())));
            default -> { // One owner, holder or object more than there can be.
                var x = w.relationships.get(link);
                w.link(x.type(), x.from().type(), x.from().nativeId(), x.to().type(), x.to().type().equals("pg.role") ? pick(r, ROLES) : x.to().nativeId(), x.partition());
            }
        }
    }

    /** What is in a boundary and what contains it, as the guide says it. One whose name is not known may be meant. */
    private static boolean inside(ObjectState o, String within) {
        String[] names = within.substring(within.indexOf(':') + 1).split("\\.");
        String name = o.applicableVersion() == null ? null : o.applicableVersion().facts().get("name");
        boolean called = name == null || name.equals(names[o.type().equals("pg.schema") && names.length > 1 ? 1 : 0]);
        return o.partition().equals(within) || o.type().equals("pg.database") && called
                || (names.length == 1 ? o.partition().startsWith("schema:" + names[0] + ".") : o.type().equals("pg.schema") && o.partition().equals("database:" + names[0]) && called);
    }

    /** What the list and the question about one object do not agree on, or {@code null}. */
    private String differs(Answer a, ObjectState o, PostgresqlRequest q, AccessResult r) {
        Rest rest = a.partitions().stream().filter(p -> p.partition().equals(o.partition())).findFirst().orElse(null);
        if (rest == null) {
            return "the partition is not named";
        }
        Set<Reason> said = new TreeSet<>();
        rest.why().stream().filter(d -> d.privileges().isEmpty() || d.privileges().contains(q.privilege())).forEach(d -> said.add(d.reason()));
        boolean open = !said.isEmpty();
        List<Held> held = a.lines().stream().filter(l -> l.object().nativeId().equals(o.nativeId()) && l.object().type().equals(o.type()))
                .filter(l -> l.column() == 0 || l.column() == q.column()).flatMap(l -> l.privileges().stream()).filter(h -> h.privilege().equals(q.privilege())).toList();
        List<Everywhere> all = a.everywhere().stream().filter(e -> e.type().equals(o.type()) && (e.privilege() == null || e.privilege().equals(q.privilege()))
                && e.objects().containsKey(o.partition())).toList();
        boolean line = held.stream().anyMatch(Held::confirmed);
        boolean rule = all.stream().anyMatch(e -> e.doubt() == null);
        held.forEach(h -> said.addAll(h.reasons()));
        all.stream().filter(e -> e.doubt() != null).forEach(e -> said.add(e.doubt()));
        seen.merge(o.type() + " " + r.outcome() + (line ? " on a line" : rule ? " everywhere" : !held.isEmpty() || !all.isEmpty() ? " in doubt" : open ? " open" : " by silence"), 1,
                Integer::sum);
        return switch (r.outcome()) {
            case CONFIRMED -> !line && !rule ? "held, and not in the list" : line && q.column() == 0 && held.stream().filter(Held::confirmed)
                    .anyMatch(h -> h.currency() != r.currency().orElseThrow() || !h.reasons().equals(r.reasons())) ? "held in another way" : null;
            case UNKNOWN -> line || rule && rest.unreadable() == 0 ? "not known, and said to be held" : said.isEmpty() ? "not known, and nothing is said"
                    : !said.containsAll(r.reasons()) && !said.contains(Reason.of("more-reasons")) ? "a reason is not said"
                    : held.isEmpty() && a.complete() ? "not known, and the list is complete" : null;
            default -> !held.isEmpty() || !all.isEmpty() ? "denied, and in the list" : null;
        };
    }

    @Test
    @DisplayName("The same with several databases and schemas, every kind of relation, a boundary, and anything of it missing or contradictory")
    void severalDatabases() {
        Random r = new Random(SEED + 2);
        for (int i = 0; i < 300; i++) {
            PgWorld w = wide(r);
            for (int d = List.of(0, 1, 3, 8).get(i % 4); d > 0; d--) {
                damage(w, r);
            }
            PostgresqlFacts facts = w.facts();
            for (String role : List.of(ROLES.get(0), ROLES.get(1), ROLES.getLast(), "6171", "99999", "10")) {
                String within = r.nextInt(3) == 0 ? pick(r, BOUNDARIES) : null;
                Answer a = list(w, role, within);
                for (ObjectState o : w.objects.values()) {
                    if (!List.of("pg.database", "pg.schema", "pg.relation").contains(o.type()) || facts.item(o.type(), o.nativeId()) == null) {
                        continue;
                    }
                    if (within != null && !inside(o, within)) {
                        assertThat(a.lines()).as("cluster %s, %s within %s", i, role, within).noneMatch(l -> l.object().nativeId().equals(o.nativeId()) && l.object().type().equals(o.type()));
                        continue;
                    }
                    for (PostgresqlRequest q : questions(o)) {
                        AccessResult one = PgWorld.ask(facts, role, q);
                        boolean notRead = q.column() > 0 && o.applicableVersion() != null && "sequence".equals(o.applicableVersion().facts().get("kind")); // A limit of the list says so.
                        boolean noVersion = Boolean.TRUE.equals(a.superuser()) && one.reasons().equals(Set.of(Reason.of("server-version-not-determined")));
                        if (!notRead && !noVersion && one.reasons().stream().noneMatch(x -> x.code().equals("no-such-request"))) {
                            assertThat(differs(a, o, q, one)).as("cluster %s, %s within %s, %s: the question says %s %s", i, role, within, q, one.outcome(), one.reasons()).isNull();
                        }
                    }
                }
            }
        }
        for (String type : List.of("pg.database", "pg.schema", "pg.relation")) {
            assertThat(seen.keySet()).contains(type + " CONFIRMED on a line", type + " CONFIRMED everywhere", type + " UNKNOWN in doubt", type + " UNKNOWN open", type + " DENIED by silence");
        }
    }
}
