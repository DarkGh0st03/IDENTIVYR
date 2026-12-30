package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryReach.Answer;
import io.identivyr.access.directory.DirectoryReach.Cause;
import io.identivyr.access.directory.DirectoryReach.How;
import io.identivyr.access.directory.DirectoryReach.Line;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FreshnessState;
import java.util.List;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What the list of the groups of a principal looks like, where it ends and when it refuses. */
class DirectoryReachTest {

    private static final EntityRef ANN = DirectoryWorld.ref("ad.user", "ann");

    private static EntityRef group(String name) {
        return DirectoryWorld.ref("ad.group", name);
    }

    /** ann in a, a in b, b in c; primary group p; d has nobody. */
    private static DirectoryWorld world() {
        DirectoryWorld w = new DirectoryWorld().cover("ou=0", EntryResult.COMPLETE_ELIGIBLE).account("ad.user", "ann", "ou=0");
        List.of("a", "b", "c", "d", "p").forEach(g -> w.group(g, "ou=0", "global", true));
        return w.member("ad.user", "ann", "a", "ou=0", Applicability.CONTEMPORARY).member("ad.group", "a", "b", "ou=0", Applicability.CONTEMPORARY)
                .member("ad.group", "b", "c", "ou=0", Applicability.CONTEMPORARY).primary("ad.user", "ann", "p", "ou=0", Applicability.CONTEMPORARY);
    }

    private static Answer list(DirectoryWorld w, EntityRef who) {
        return DirectoryReachPropertiesTest.list(w.facts(), who);
    }

    @Test
    @DisplayName("Direct, primary and nested groups, each with the groups between")
    void lines() {
        Answer a = list(world(), ANN);
        assertThat(a.lines()).extracting(Line::how).containsExactly(How.DIRECT, How.PRIMARY_GROUP, How.NESTED, How.NESTED);
        assertThat(a.lines()).allSatisfy(l -> {
            assertThat(l.confirmed()).isTrue();
            assertThat(l.currency()).isEqualTo(Currency.CONTEMPORARY);
        });
        assertThat(a.lines()).filteredOn(l -> l.group().equals(group("c"))).singleElement()
                .satisfies(l -> assertThat(l.through()).containsExactly(group("a"), group("b")));
        assertThat(a.groups()).isEqualTo(5);
        assertThat(a.undecided()).isZero();
        assertThat(a.causes()).isEmpty();
        assertThat(a.observed()).isTrue();
    }

    @Test
    @DisplayName("A group is asked about too, a circle ends, and a group in a circle is in itself")
    void circle() {
        Answer a = list(world().member("ad.group", "c", "a", "ou=0", Applicability.CONTEMPORARY), group("a"));
        assertThat(a.lines()).extracting(Line::group).containsExactlyInAnyOrder(group("a"), group("b"), group("c"));
        assertThat(a.undecided()).isZero();
    }

    @Test
    @DisplayName("A list that nobody read leaves open every group that contains it, although nothing about the account says so")
    void unreadFarAway() {
        DirectoryWorld w = world().member("ad.group", "unread", "d", "ou=0", Applicability.CONTEMPORARY);
        Answer a = list(w, ANN);
        assertThat(a.lines()).hasSize(4);
        assertThat(a.undecidedGroups()).containsExactlyInAnyOrder(group("d"), group("unread"));
        assertThat(a.causes()).containsExactly(new Cause(new Reason("member-list-not-observed", "ad.group/" + DirectoryWorld.guid("unread")), 2));
    }

    @Test
    @DisplayName("Without its primary group it cannot be told of any other group")
    void noPrimaryGroup() {
        DirectoryWorld w = world();
        w.relationships.keySet().removeIf(k -> k.startsWith("ad.primary-group"));
        Answer a = list(w, ANN);
        assertThat(a.lines()).hasSize(3);
        assertThat(a.undecidedGroups()).containsExactlyInAnyOrder(group("d"), group("p"));
        assertThat(a.causes()).containsExactly(new Cause(new Reason("primary-group-not-observed", "ad.user/" + ANN.nativeId()), 2));
    }

    @Test
    @DisplayName("An account that nobody observed has no line, and nothing is denied of it")
    void unknownAccount() {
        Answer a = list(world(), DirectoryWorld.ref("ad.user", "nobody"));
        assertThat(a.observed()).isFalse();
        assertThat(a.lines()).isEmpty();
        assertThat(a.undecided()).isEqualTo(5);
    }

    @Test
    @DisplayName("One line, one value or one step too many is a refusal and not a shorter list")
    void limits() {
        DirectoryFacts facts = world().facts();
        assertThat(new DirectoryReach(4, 7).of(ANN, facts, DirectoryWorld.CONTEXT, Work.unlimited()).lines()).hasSize(4);
        assertThatThrownBy(() -> new DirectoryReach(3, 7).of(ANN, facts, DirectoryWorld.CONTEXT, Work.unlimited()))
                .isInstanceOf(EvaluationRefusedException.class).hasMessageContaining("reach-max-lines");
        assertThatThrownBy(() -> new DirectoryReach(4, 6).of(ANN, facts, DirectoryWorld.CONTEXT, Work.unlimited()))
                .isInstanceOf(EvaluationRefusedException.class).hasMessageContaining("reach-max-values");
        assertThatThrownBy(() -> new DirectoryReach().of(ANN, facts, DirectoryWorld.CONTEXT, Work.atMost(15))).isInstanceOf(Work.ExhaustedException.class);
    }

    @Test
    @DisplayName("A person, a contact and a principal of another directory are not asked about")
    void refused() {
        assertThat(DirectoryReach.supports(ANN)).isTrue();
        assertThat(DirectoryReach.supports(DirectoryWorld.ref("ad.contact", "x"))).isFalse();
        assertThat(DirectoryReach.supports(new EntityRef("ad", "person", ANN.nativeId()))).isFalse();
        assertThat(DirectoryReach.supports(new EntityRef("ad", "ad.user", "ann"))).isFalse();
        assertThatThrownBy(() -> list(world(), new EntityRef("other", "ad.user", ANN.nativeId()))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> list(world(), new EntityRef("ad", "person", ANN.nativeId()))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("can be asked about");
    }

    @Test
    @DisplayName("A longer way of one run comes before a shorter one that two runs observed; without it the shorter one is of no one moment")
    void twoRuns() {
        UUID other = new UUID(9, 9);
        DirectoryWorld w = world();
        w.link("ad.member-of", "ad.user", "ann", "d", "ou=0", Applicability.CONTEMPORARY, other);
        w.member("ad.group", "d", "c", "ou=0", Applicability.CONTEMPORARY);
        w.member("ad.group", "d", "e", "ou=0", Applicability.CONTEMPORARY);
        Answer a = list(w.group("e", "ou=0", "global", true), ANN);
        assertThat(a.lines()).filteredOn(l -> l.group().equals(group("c"))).singleElement().satisfies(l -> {
            assertThat(l.currency()).isEqualTo(Currency.CONTEMPORARY);
            assertThat(l.through()).containsExactly(group("a"), group("b"));
        });
        assertThat(a.lines()).filteredOn(l -> l.group().equals(group("e"))).singleElement().satisfies(l -> {
            assertThat(l.currency()).isEqualTo(Currency.UNCERTAIN);
            assertThat(l.reasons()).extracting(Reason::code).contains("cross-consistency-scope");
            assertThat(l.through()).containsExactly(group("d"));
        });
    }

    @Test
    @DisplayName("A list that a connector too old for it called complete supports no absence, and every principal is work")
    void oldConnectorAndWork() {
        DirectoryWorld w = world();
        w.cover(DirectoryWorld.entry("ou=0", "ad.member-of"), EntryResult.COMPLETE_ELIGIBLE, true, true, FreshnessState.FRESH, DirectoryWorld.RUN, "0.1.0");
        assertThat(list(w, ANN).causes()).extracting(c -> c.reason().code()).containsExactly(ConnectorVersion.SUPERSEDED);
        assertThat(list(w, ANN).undecidedGroups()).containsExactly(group("d"));
        DirectoryWorld many = new DirectoryWorld().cover("ou=0", EntryResult.COMPLETE_ELIGIBLE);
        IntStream.range(0, 50).forEach(i -> many.group("g" + i, "ou=0", "global", true));
        assertThatThrownBy(() -> new DirectoryReach().of(group("g0"), many.facts(), DirectoryWorld.CONTEXT, Work.atMost(40))).isInstanceOf(Work.ExhaustedException.class);
    }

    @Test
    @DisplayName("Only an account has a primary group: what says so of a group on the way leads nowhere")
    void primaryGroupOfAGroup() {
        assertThat(list(world().primary("ad.group", "a", "d", "ou=0", Applicability.CONTEMPORARY), ANN).lines()).extracting(Line::group).doesNotContain(group("d"));
    }

    @Test
    @DisplayName("Whoever else is in a group may have members that nobody read, and beyond fifty such lists the rest is said together")
    void unreadLists() {
        DirectoryWorld w = world().member("ad.foreign-principal", "s", "d", "ou=0", Applicability.CONTEMPORARY);
        assertThat(list(w, ANN).undecidedGroups()).containsExactly(group("d"));
        for (int i = 0; i < 60; i++) {
            w.group("g" + i, "ou=0", "global", true).member("ad.group", "unread" + i, "g" + i, "ou=0", Applicability.CONTEMPORARY);
        }
        Answer a = list(w, ANN);
        assertThat(a.undecided()).isEqualTo(121); // d, the sixty that were read and the sixty that were not
        assertThat(a.causes()).filteredOn(c -> c.reason().equals(new Reason("more-reasons", "member-list-not-observed"))).singleElement();
    }
}
