package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlStepChains.Answer;
import io.identivyr.access.postgresql.PostgresqlStepChains.Line;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class PostgresqlStepChainsTest {

    private final PgWorld world = PgWorld.cluster();

    private PostgresqlStepChainsTest roles(int count) {
        IntStream.range(0, count).forEach(i -> world.role("" + (20000 + i)));
        return this;
    }

    private Answer ask(PostgresqlStepChains chains, Work work) {
        return chains.of(new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ROLE, "20000"), world.facts(), work);
    }

    private Answer ask() {
        return ask(new PostgresqlStepChains(), Work.unlimited());
    }

    private static List<String> codes(Answer a) {
        return a.why().stream().map(Reason::code).toList();
    }

    @Test
    @DisplayName("A switch, then the grant of a role that only the other one administers; the open conditions are named")
    void twoSteps() {
        roles(3);
        world.member("20000", "20001", "s");
        world.member("20001", "20002", "a");
        Answer a = ask();
        assertThat(a.complete()).isTrue();
        assertThat(a.canLogin()).isTrue();
        assertThat(a.lines()).extracting(Line::step).containsExactly("set-role", "admin-self-grant");
        assertThat(a.lines()).extracting(Line::before).containsExactly(-1, 0);
        assertThat(a.lines()).extracting(Line::role).containsExactly("20001", "20002");
        assertThat(a.lines().getFirst().open()).extracting(c -> c.about().code()).containsExactly("session-runs-set-role", "subject-opens-a-session");
        assertThat(a.lines().getLast().open()).extracting(c -> c.about().code()).containsExactly("role-changes-its-memberships");
    }

    @Test
    @DisplayName("A role that is only inherited is no other role to become, and a member that nobody reaches adds nothing")
    void nothingToBecome() {
        roles(3);
        world.member("20000", "20001", "i");
        world.member("20002", "20001", "sa");
        Answer a = ask();
        assertThat(a.lines()).isEmpty();
        assertThat(a.undecided()).isEmpty();
        assertThat(a.complete()).isTrue();
    }

    @Test
    @DisplayName("pg_database_owner can be asked about, although nobody can ask who is it: the server lets it be a member of nothing")
    void databaseOwner() {
        roles(2);
        world.role("6171", "pg_database_owner");
        Answer a = new PostgresqlStepChains().of(new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ROLE, "6171"), world.facts(), Work.unlimited());
        assertThat(a.observed()).isTrue();
        assertThat(a.lines()).isEmpty();
        assertThat(a.complete()).isTrue();
    }

    @Test
    @DisplayName("Of two ways of the same length the one that changes nothing is written")
    void switchBeforeGrant() {
        roles(2);
        world.member("20000", "20001", "sa");
        assertThat(ask().lines()).extracting(Line::step).containsExactly("set-role");
    }

    @Test
    @DisplayName("The chain ends at a superuser, and the answer says that every role is within reach")
    void superuser() {
        roles(3);
        world.fact("pg.role 20001", "superuser", "true").member("20000", "20001", "s");
        world.member("20001", "20002", "s");
        // The way with SET through the superuser is one of the subject itself.
        Answer a = ask();
        assertThat(a.reachesSuperuser()).isTrue();
        assertThat(a.lines()).filteredOn(l -> Boolean.TRUE.equals(l.superuser())).extracting(Line::role).containsExactly("20001");
        assertThat(a.lines()).extracting(Line::before).containsOnly(-1);
        assertThat(a.complete()).isFalse();
        assertThat(codes(a)).containsExactly("superuser-reached");
    }

    @Test
    @DisplayName("Nobody but a superuser grants a superuser, whoever administers it")
    void superuserIsNotGranted() {
        roles(2);
        world.fact("pg.role 20001", "superuser", "true").member("20000", "20001", "a");
        assertThat(ask().lines()).isEmpty();
        assertThat(ask().complete()).isTrue();
        world.fact("pg.role 20001", "superuser", null);
        assertThat(ask().undecided()).extracting(PostgresqlStepChains.Doubt::role).containsExactly("20001");
        assertThat(ask().complete()).isFalse();
    }

    @Test
    @DisplayName("A subject that is a superuser, that cannot log in, that was not observed or whose state is not known")
    void subject() {
        roles(2);
        world.member("20000", "20001", "s");
        world.fact("pg.role 20000", "can_login", "false");
        assertThat(ask().canLogin()).isFalse();
        assertThat(ask().lines()).hasSize(1);
        world.fact("pg.role 20000", "can_login", null);
        assertThat(ask().canLogin()).isNull();
        world.fact("pg.role 20000", "superuser", "true");
        assertThat(codes(ask())).containsExactly("subject-is-a-superuser");
        assertThat(ask().lines()).isEmpty();
        world.state("pg.role 20000", Applicability.UNKNOWN);
        assertThat(codes(ask())).containsExactly("premise-unknown");
        assertThat(ask().superuser()).isNull();
        world.objects.remove("pg.role 20000");
        assertThat(ask().observed()).isFalse();
        assertThat(codes(ask())).containsExactly("subject-not-observed");
    }

    @Test
    @DisplayName("Whether the subject or a role on the way is a superuser is not known: the chains are there and the answer says it")
    void perhapsSuperuser() {
        roles(3);
        world.member("20000", "20001", "s");
        world.member("20001", "20002", "a");
        world.fact("pg.role 20000", "superuser", null);
        assertThat(ask().why()).containsExactly(new Reason("facts-not-readable", "pg.role/20000"));
        assertThat(ask().lines()).hasSize(2);
        world.fact("pg.role 20000", "superuser", "false").fact("pg.role 20001", "superuser", null);
        Answer a = ask();
        assertThat(a.why()).containsExactly(new Reason("facts-not-readable", "pg.role/20001"));
        assertThat(a.lines()).extracting(Line::superuser).containsExactly(null, false);
        assertThat(a.reachesSuperuser()).isFalse();
    }

    @Test
    @DisplayName("A step in doubt says how many could take it and why, with at most fifty reasons, and is gone once somebody is certain to take it")
    void doubts() {
        roles(4);
        world.member("20000", "20001", "s");
        world.state("pg.membership " + world.member("20000", "20002", "a"), Applicability.UNKNOWN);
        world.state("pg.membership " + world.member("20001", "20002", "a"), Applicability.UNKNOWN);
        assertThat(ask().undecided()).hasSize(2).allSatisfy(d -> {
            assertThat(d.role()).isEqualTo("20002");
            assertThat(d.by()).isEqualTo(2);
        });
        assertThat(codes(ask())).containsExactly("step-not-decided");
        world.member("20001", "20003", "s");
        world.member("20003", "20002", "a");
        assertThat(ask().lines()).extracting(Line::role).contains("20002");
        assertThat(ask().undecided()).isEmpty();
        assertThat(ask().complete()).isTrue();
        roles(62);
        IntStream.range(1, 61).forEach(i -> {
            world.member("20000", "" + (20000 + i), "s");
            world.state("pg.membership " + world.member("" + (20000 + i), "20061", "a"), Applicability.UNKNOWN);
        });
        assertThat(ask().undecided()).allSatisfy(d -> assertThat(d.reasons()).extracting(Reason::code).contains("more-reasons"));
    }

    @Test
    @DisplayName("Of a server whose rules are not known nothing is said, and of one whose version is not known it is said")
    void version() {
        roles(2);
        world.member("20000", "20001", "s");
        world.objects.remove("pg.role 6337");
        assertThat(codes(ask())).containsExactly("server-version-not-determined");
        assertThat(ask().lines()).hasSize(1);
        world.role("9999", "pg_something_new");
        assertThat(codes(ask())).containsExactly("out-of-domain");
        assertThat(ask().lines()).isEmpty();
    }

    @Test
    @DisplayName("Six steps and no more: what could follow is said not to have been examined; also on a circle the search ends")
    void length() {
        roles(9);
        IntStream.range(0, 7).forEach(i -> world.member("" + (20000 + i), "" + (20001 + i), "a"));
        Answer a = ask();
        assertThat(a.lines()).extracting(Line::length).containsExactly(1, 2, 3, 4, 5, 6);
        assertThat(a.why()).containsExactly(new Reason("chain-max-length", "6"));
        assertThat(ask(new PostgresqlStepChains(7, 1_000), Work.unlimited()).lines()).hasSize(7);
        assertThat(codes(ask(new PostgresqlStepChains(7, 1_000), Work.unlimited()))).containsExactly("chain-max-length");
        assertThat(ask(new PostgresqlStepChains(8, 1_000), Work.unlimited()).complete()).isTrue();
        world.member("20002", "20000", "a");
        assertThat(ask(new PostgresqlStepChains(8, 1_000), Work.unlimited()).lines()).hasSize(7);
    }

    @Test
    @DisplayName("One line above the bound is refused and never cut; when the work ends the list is said to be incomplete")
    void bounds() {
        roles(6);
        IntStream.range(1, 6).forEach(i -> world.member("20000", "" + (20000 + i), "s"));
        assertThat(ask(new PostgresqlStepChains(6, 5), Work.unlimited()).lines()).hasSize(5);
        assertThatThrownBy(() -> ask(new PostgresqlStepChains(6, 4), Work.unlimited())).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("steps-max-lines");
        for (int work = 1; work < 2_000; work += 7) {
            Answer a = ask(new PostgresqlStepChains(), Work.atMost(work));
            assertThat(a.complete()).isEqualTo(!codes(a).contains("work-limit-reached"));
            assertThat(a.complete()).isEqualTo(a.why().isEmpty());
        }
        assertThat(ask(new PostgresqlStepChains(), Work.atMost(1)).complete()).isFalse();
    }

    @Test
    @DisplayName("PUBLIC, a role of another source and something that is no OID are no subject")
    void notASubject() {
        for (EntityRef who : List.of(new EntityRef(PgWorld.SOURCE, PostgresqlRequest.PUBLIC_TYPE, "public"), new EntityRef("other", PostgresqlFacts.ROLE, "20000"))) {
            assertThatThrownBy(() -> new PostgresqlStepChains().of(who, world.facts(), Work.unlimited())).isInstanceOf(IllegalArgumentException.class);
        }
    }
}
