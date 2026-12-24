package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Loss;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Observed;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** "Which roles have this privilege?" (M2-9), and PUBLIC as a subject of the forward question. */
class PostgresqlSubjectsTest {

    private static final EntityRef PUBLIC = new EntityRef("pg", "pg.public", "PUBLIC");

    private static final EntryKey ROLES = new EntryKey("cluster", Kind.OBJECT, "pg.role");

    private static InverseAnswer whoHas(PgWorld w, PostgresqlRequest q) {
        return whoHas(w, q, IdentityConfidence.CONFIRMED);
    }

    private static InverseAnswer whoHas(PgWorld w, PostgresqlRequest q, IdentityConfidence identity) {
        return whoHas(w, q, identity, InverseEvaluator.MAX_WORK);
    }

    private static InverseAnswer whoHas(PgWorld w, PostgresqlRequest q, IdentityConfidence identity, long work) {
        PostgresqlFacts facts = new PostgresqlFacts(PgWorld.source(identity), w.objects.values(), w.relationships.values(), w.coverage.values());
        AccessQuery asked = q.askedFor(PgWorld.SOURCE, "1");
        return new InverseEvaluator<>(new PostgresqlEvaluator(), new PostgresqlSubjects(PgWorld.source(identity), PgWorld.CONTEXT),
                InverseEvaluator.MAX_CANDIDATES, work).whoCan(asked.action(), asked.resource(), facts);
    }

    private static AccessResult everybody(PgWorld w, PostgresqlRequest q) {
        AccessQuery asked = q.askedFor(PgWorld.SOURCE, "1");
        return PgWorld.ask(w.facts(), new AccessQuery(new Subject(PUBLIC), asked.action(), asked.resource()));
    }

    private static EntityRef role(String oid) {
        return new EntityRef("pg", "pg.role", oid);
    }

    private static PgWorld world() {
        return PgWorld.cluster().role("20000").role("20001").relation("30000", "table", "20000", "explicit").relation("30001", "table", "20000", "empty");
    }

    @Test
    @DisplayName("PUBLIC and every role have a line or are counted; with all roles read, nobody is left out")
    void answer() {
        PgWorld w = world();
        w.grant("30000", 0, "20001", "SELECT");
        InverseAnswer a = whoHas(w, PgWorld.relation("30000", "SELECT"));
        assertThat(a.confirmed()).extracting(Line::subject).as("the superuser, the role of the grant, pg_read_all_data").containsExactly(role("10"), role("20001"),
                role("6181"));
        assertThat(a.unknown()).isEmpty();
        assertThat(a.candidates()).as("16 predefined, the superuser, two, and PUBLIC").isEqualTo(20);
        assertThat(a.enumerable()).isTrue();
        assertThat(a.deniedReasons()).containsEntry("indirect-paths-not-modelled", 17);
        w.grant("30000", 0, "public", "SELECT");
        assertThat(whoHas(w, PgWorld.relation("30000", "SELECT")).confirmed()).extracting(Line::subject).hasSize(20).contains(PUBLIC);
    }

    @Test
    @DisplayName("A role that only a grant names is UNKNOWN, not silent; one that cannot be named is too")
    void onlyNamed() {
        PgWorld w = world();
        w.grant("30000", 0, "20777", "SELECT");
        w.role("x");
        InverseAnswer a = whoHas(w, PgWorld.relation("30000", "SELECT"));
        assertThat(a.unknown()).extracting(l -> l.subject().nativeId() + " " + l.result().reasons().iterator().next().code()).containsExactly(
                "20777 subject-not-observed", "x subject-not-evaluable");
    }

    @Test
    @DisplayName("Roles that were not read whole are reported")
    void gaps() {
        PgWorld w = world();
        w.cover(ROLES, EntryResult.PARTIAL);
        assertThat(whoHas(w, PgWorld.relation("30000", "SELECT")).notEnumerable()).containsExactly(new Reason("coverage-partial", "pg/cluster/pg.role"));
    }

    @Test
    @DisplayName("A list of roles that is not current is reported: a role created since then would be missing without a word")
    void notCurrent() {
        PgWorld w = world();
        w.grant("30000", 0, "public", "SELECT");
        PostgresqlRequest read = PgWorld.relation("30000", "SELECT");
        assertThat(whoHas(w, read, IdentityConfidence.NOT_RECENTLY_CONFIRMED).notEnumerable()).containsExactly(
                new Reason("identity-not-recently-confirmed", "pg/cluster/pg.role"));
        CoverageEntryState c = w.coverage.get(ROLES);
        w.coverage.put(ROLES, new CoverageEntryState(ROLES, true, true, c.latestResult(), null, null, null, null, null,
                new Freshness(FreshnessState.STALE, null, null, null, Duration.ofHours(1)), List.of(), c.scope()));
        InverseAnswer a = whoHas(w, read);
        assertThat(a.confirmed()).as("everybody who is known has it").hasSize(a.candidates());
        assertThat(a.notEnumerable()).containsExactly(new Reason("coverage-not-fresh", "pg/cluster/pg.role"));
    }

    @Test
    @DisplayName("A role of unknown state keeps its line, seen or only named; one that is gone has none")
    void unknownState() {
        PgWorld w = world();
        String grant = w.grant("30000", 0, "20777", "SELECT");
        PostgresqlRequest read = PgWorld.relation("30000", "SELECT");
        w.state("pg.role 20001", Applicability.UNKNOWN);
        w.relationships.keySet().stream().filter(k -> k.endsWith(">20777")).toList().forEach(k -> w.state(k, Applicability.UNKNOWN));
        assertThat(whoHas(w, read).unknown()).as("%s", grant).extracting(Line::subject).contains(role("20001"), role("20777"));
        w.state("pg.role 20001", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        InverseAnswer gone = whoHas(w, read);
        assertThat(InverseChecks.names(InverseChecks.lines(gone), role("20001"))).isFalse();
        assertThat(gone.candidates()).as("18 roles, PUBLIC, and the one that only a grant names").isEqualTo(20);
        assertThat(gone.enumerable()).isTrue();
    }

    @Test
    @DisplayName("Generated clusters with roles that were not seen: a role with the privilege is in a list, or the notice is there")
    void hiddenRoles() {
        Random r = new Random(PostgresqlPropertiesTest.SEED * 31 + 10);
        int covered = 0;
        for (int i = 0; i < 300; i++) {
            Observed o = PostgresqlPropertiesTest.observe(r, PostgresqlPropertiesTest.cluster(r, 2 + r.nextInt(6), r.nextInt(8)), PostgresqlPropertiesTest.USUAL);
            PgWorld w = o.world().copy();
            boolean hidden = false;
            for (String role : PostgresqlPropertiesTest.ROLES) {
                if (r.nextInt(3) > 0) {
                    continue;
                }
                hidden = true;
                if (r.nextBoolean()) {
                    w.objects.remove("pg.role " + role);
                    w.relationships.keySet().removeIf(k -> k.endsWith(">" + role) && r.nextBoolean());
                } else {
                    w.state("pg.role " + role, Applicability.UNKNOWN);
                }
            }
            if (hidden) {
                w.cover(ROLES, List.of(EntryResult.PARTIAL, EntryResult.FAILED, EntryResult.COMPLETE_NOT_ELIGIBLE).get(r.nextInt(3)));
            }
            Set<String> named = new HashSet<>();
            w.objects.values().stream().filter(x -> x.type().equals("pg.role")).forEach(x -> named.add(x.nativeId()));
            w.relationships.values().stream().filter(x -> x.to().type().equals("pg.role")).forEach(x -> named.add(x.to().nativeId()));
            for (PostgresqlRequest q : PostgresqlPropertiesTest.RELATIONS.stream().flatMap(t -> Stream.of(PgWorld.relation(t, "SELECT"), PgWorld.column(t, 1, "INSERT")))
                    .toList()) {
                InverseAnswer a = whoHas(w, q);
                assertThat(a.candidates()).isEqualTo(named.size() + 1);
                for (String role : PostgresqlPropertiesTest.ROLES) {
                    boolean has = o.truth().holds(role, q);
                    assertThat(has || !InverseChecks.names(a.confirmed(), role(role))).as("%s %s", role, q).isTrue();
                    if (has && !InverseChecks.names(InverseChecks.lines(a), role(role))) {
                        assertThat(named).as("%s is named and was denied %s", role, q).doesNotContain(role);
                        assertThat(a.enumerable()).as("%s has %s, is in no list, and nothing says so", role, q).isFalse();
                        covered++;
                    }
                }
            }
        }
        assertThat(covered).isGreaterThan(20);
    }

    @Test
    @DisplayName("PUBLIC has what is given to PUBLIC, and nothing by a role, an owner or a predefined role")
    void everybody() {
        PgWorld w = world();
        w.grant("30000", 0, "20001", "SELECT");
        assertThat(everybody(w, PgWorld.relation("30000", "SELECT")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(everybody(w, PgWorld.relation("30000", "SELECT")).reasons()).extracting(Reason::code).containsExactly("cross-consistency-scope", "indirect-paths-not-modelled");
        w.grant("30000", 0, "public", "SELECT");
        assertThat(everybody(w, PgWorld.relation("30000", "SELECT"))).isInstanceOfSatisfying(AccessResult.Confirmed.class, c ->
                assertThat(c.witness().steps()).noneMatch(s -> s.name().equals("pg.role")).first().satisfies(s -> assertThat(s.name()).isEqualTo("public-is-every-role")));
        assertThat(everybody(w, PgWorld.relation("30000", "INSERT")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(everybody(w, PgWorld.relation("30001", "SELECT")).outcome()).isEqualTo(Outcome.DENIED);
        // The built-in default of a database gives CONNECT and TEMPORARY to everybody.
        assertThat(everybody(w, PgWorld.database("CONNECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(everybody(w, PgWorld.database("CREATE")).outcome()).isEqualTo(Outcome.DENIED);
        w.grant("30001", 2, "public", "SELECT");
        assertThat(everybody(w, PgWorld.column("30001", 2, "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(everybody(w, PgWorld.relation("30001", "SELECT")).reasons()).contains(Reason.of("granted-on-columns"));
        // The server refuses to make PUBLIC a member of a role, and a membership of nobody knows whom is not its own.
        String m = w.member("20001", "20000", "is");
        w.state("pg.member " + m + ">20001", Applicability.UNKNOWN);
        assertThat(everybody(w, PgWorld.toRole("20000", "MEMBER")).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("PUBLIC is UNKNOWN while a grant to PUBLIC, the object or its coverage is in doubt")
    void everybodyInDoubt() {
        PgWorld w = world();
        String id = w.grant("30000", 0, "public", "SELECT");
        PgWorld grant = w.copy().state("pg.acl-entry " + id, Applicability.UNKNOWN);
        assertThat(everybody(grant, PgWorld.relation("30000", "SELECT")).outcome()).isEqualTo(Outcome.UNKNOWN);
        PgWorld grantee = w.copy().fact("pg.acl-entry " + id, "grantee_public", null);
        assertThat(everybody(grantee, PgWorld.relation("30000", "SELECT")).outcome()).as("nobody knows for whom it is").isEqualTo(Outcome.UNKNOWN);
        PgWorld object = w.copy().state("pg.relation 5.30000", Applicability.UNKNOWN);
        assertThat(everybody(object, PgWorld.relation("30000", "SELECT")).outcome()).isEqualTo(Outcome.UNKNOWN);
        PgWorld entries = world();
        entries.cover(new EntryKey(PgWorld.IN_SCHEMA, Kind.OBJECT, "pg.acl-entry"), EntryResult.PARTIAL);
        assertThat(everybody(entries, PgWorld.relation("30001", "SELECT")).outcome()).isEqualTo(Outcome.UNKNOWN);
        PgWorld version = world();
        version.objects.remove("pg.role 6304");
        assertThat(everybody(version, PgWorld.relation("30001", "SELECT")).reasons()).as("no supported version has these roles alone")
                .contains(Reason.of("server-version-not-determined"));
        assertThat(everybody(version, PgWorld.toRole("20000", "MEMBER")).outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThatThrownBy(() -> PgWorld.ask(w.facts(), new AccessQuery(new Subject(new EntityRef("pg", "pg.public", "public")),
                PgWorld.database("CONNECT").askedFor("pg", "1").action(), PgWorld.database("CONNECT").askedFor("pg", "1").resource())))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("A grant of the privilege asked for counts for seven steps more than one of another privilege")
    void weight() {
        PgWorld w = world();
        w.grant("30000", 0, "public", "SELECT");
        w.grant("30000", 0, "20001", "UPDATE");
        PostgresqlFacts facts = w.facts();
        for (String privilege : List.of("SELECT", "DELETE")) {
            AccessQuery asked = PgWorld.relation("30000", privilege).askedFor(PgWorld.SOURCE, "1");
            AccessQuery q = new AccessQuery(new Subject(PUBLIC), asked.action(), asked.resource());
            var provenance = PostgresqlEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE);
            int grants = facts.grants(facts.item(PostgresqlFacts.RELATION, "5.30000")).size();
            int steps = grants + (privilege.equals("SELECT") ? 7 : 0);
            assertThat(new PostgresqlEvaluator().evaluate(q, facts, provenance, Work.atMost(steps)).outcome()).isNotNull();
            assertThatThrownBy(() -> new PostgresqlEvaluator().evaluate(q, facts, provenance, Work.atMost(steps - 1))).as("%s of %s", steps, privilege)
                    .isInstanceOf(Work.ExhaustedException.class);
        }
    }

    private static Confirmed ask(PgWorld w, PostgresqlRequest q) {
        return (Confirmed) PgWorld.ask(w.facts(), q.askedFor(PgWorld.SOURCE, "20100"));
    }

    private static long work(PgWorld w, PostgresqlRequest q) {
        PostgresqlFacts facts = w.facts();
        return InverseChecks.work(work -> new PostgresqlEvaluator().evaluate(q.askedFor(PgWorld.SOURCE, "20100"), facts,
                PostgresqlEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE), work));
    }

    @Test
    @DisplayName("Of many ways only those that can be the best are written out, a derivation counts as long as it is, and the choice is the same")
    void manyWays() {
        PgWorld w = world();
        IntStream.rangeClosed(20100, 20140).forEach(i -> w.role("" + i));
        IntStream.range(20100, 20140).forEach(i -> w.member("" + i, "" + (i + 1), "isa"));
        w.relation("30005", "table", "20140", "explicit").grant("30005", 0, "20140", "SELECT");
        PostgresqlRequest q = PgWorld.relation("30005", "SELECT");
        assertThat(ask(w, q).witness().steps()).hasSize(1 + 40 * 4 + 4);
        // Forty memberships, the grant, and a path of four steps for each membership. The owner has a grant of its own, or none.
        long far = work(w, q);
        assertThat(far).isGreaterThanOrEqualTo(40 * (1 + 14) + 1 + 7 + 40 * 4);
        IntStream.range(20101, 20140).forEach(i -> w.grant("30005", 0, "" + i, "SELECT"));
        assertThat(ask(w, q).witness().steps()).hasSize(1 + 4 + 4);
        assertThat(work(w, q)).as("of forty paths one is written out").isEqualTo(far + 39 * 8 - 39 * 4);
        // The two nearest grants are in doubt: a longer way that is certain is better.
        for (String near : List.of("20101", "20102")) {
            w.state(w.objects.keySet().stream().filter(k -> k.startsWith("pg.acl-entry") && k.contains("/" + near + "/")).findFirst().orElseThrow(), Applicability.UNCERTAIN);
        }
        assertThat(ask(w, q).witness().steps()).hasSize(1 + 3 * 4 + 4);
        // Two ways of one length: the ids of the steps decide, not the order of the grants.
        PgWorld two = world().role("20100").role("20101").role("20102").relation("30005", "table", "20001", "explicit");
        two.member("20100", "20102", "isa");
        two.member("20100", "20101", "isa");
        two.grant("30005", 0, "20101", "SELECT");
        two.grant("30005", 0, "20102", "SELECT");
        assertThat(ask(two, q).witness().steps()).anyMatch(x -> x.to().nativeId().contains("/20102/"));
    }

    @Test
    @DisplayName("Generated clusters: the list equals the forward answers subject by subject, nobody is left out, and PUBLIC is what the oracle says")
    void generated() {
        Random r = new Random(PostgresqlPropertiesTest.SEED * 31 + 9);
        Map<Outcome, Integer> forPublic = new HashMap<>();
        int stopped = 0;
        int holders = 0;
        for (int i = 0; i < 200; i++) {
            boolean whole = i % 2 == 0;
            Observed o = PostgresqlPropertiesTest.observe(r, PostgresqlPropertiesTest.cluster(r, 2 + r.nextInt(6), r.nextInt(8)),
                    whole ? new Loss(0, 0, .2, 0) : PostgresqlPropertiesTest.USUAL);
            List<EntityRef> named = new ArrayList<>(List.of(PUBLIC));
            o.world().objects.values().stream().filter(x -> x.type().equals("pg.role")).forEach(x -> named.add(role(x.nativeId())));
            PostgresqlFacts facts = o.world().facts();
            for (PostgresqlRequest q : PostgresqlPropertiesTest.RELATIONS.stream().flatMap(t -> Stream.of(PgWorld.relation(t, "SELECT"), PgWorld.relation(t, "DELETE"),
                    PgWorld.column(t, 1, "INSERT"))).toList()) {
                InverseAnswer a = whoHas(o.world(), q);
                AccessQuery asked = q.askedFor("pg", "1");
                Map<EntityRef, AccessResult> forward = new HashMap<>();
                named.forEach(who -> forward.put(who, PgWorld.ask(facts, new AccessQuery(new Subject(who), asked.action(), asked.resource()))));
                InverseChecks.equalsForward(a, forward);
                if (i % 10 == 0) {
                    stopped += InverseChecks.stopped(a, work -> whoHas(o.world(), q, IdentityConfidence.CONFIRMED, work));
                }
                assertThat(a.enumerable()).isTrue();
                for (String role : PostgresqlPropertiesTest.ROLES) {
                    boolean has = o.truth().holds(role, q);
                    holders += has ? 1 : 0;
                    assertThat(InverseChecks.names(has ? InverseChecks.lines(a) : a.confirmed(), role(role))).as("%s %s", role, q).isEqualTo(has);
                }
                boolean given = o.truth().grants().stream().anyMatch(g -> q.object().equals("5." + g.oid()) && g.grantee().equals("public")
                        && g.privileges().contains(q.privilege()) && (g.column() == 0 || g.column() == q.column()));
                Outcome everybody = forward.get(PUBLIC).outcome();
                forPublic.merge(everybody, 1, Integer::sum);
                assertThat(everybody).isIn(given ? Outcome.CONFIRMED : Outcome.DENIED, whole ? null : Outcome.UNKNOWN);
            }
        }
        assertThat(holders).isGreaterThan(1_000);
        assertThat(stopped).isGreaterThan(100);
        assertThat(forPublic.keySet()).containsExactlyInAnyOrder(Outcome.CONFIRMED, Outcome.DENIED, Outcome.UNKNOWN);
    }
}
