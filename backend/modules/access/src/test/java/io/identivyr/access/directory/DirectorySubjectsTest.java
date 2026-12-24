package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.GeneratedDirectoriesTest.Directory;
import io.identivyr.access.directory.GeneratedDirectoriesTest.Link;
import io.identivyr.access.directory.GeneratedDirectoriesTest.Loss;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** "Who is a member of this group?" (M2-9). */
class DirectorySubjectsTest {

    private static final List<String> PRINCIPALS = List.of("ad.user", "ad.computer", "ad.group", "ad.contact", "ad.foreign-security-principal");

    private static InverseEvaluator<DirectoryFacts> inverse(DirectoryWorld w, int steps, long work) {
        SourceState s = DirectoryWorld.source(IdentityConfidence.CONFIRMED, w.coverage.keySet());
        return new InverseEvaluator<>(new DirectoryMembershipEvaluator(s.configuredBoundary().stream().map(e -> e.partition()).toList(), steps),
                new DirectorySubjects(s, DirectoryWorld.CONTEXT), InverseEvaluator.MAX_CANDIDATES, work);
    }

    private static InverseAnswer whoIsIn(DirectoryWorld w, String group) {
        return whoIsIn(w, group, InverseEvaluator.MAX_WORK);
    }

    private static InverseAnswer whoIsIn(DirectoryWorld w, String group, long work) {
        return inverse(w, 100_000, work).whoCan(DirectoryMembershipEvaluator.MEMBER, new Resource(DirectoryWorld.ref("ad.group", group)), w.facts());
    }

    /** Read from the observation, not from the catalog. */
    private static Set<EntityRef> named(DirectoryWorld w) {
        Set<EntityRef> out = new HashSet<>();
        w.objects.values().stream().filter(o -> o.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN && PRINCIPALS.contains(o.type()))
                .map(DirectorySubjectsTest::ref).forEach(out::add);
        for (RelationshipState r : w.relationships.values()) {
            if (r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN) {
                out.add(new EntityRef(r.source(), r.from().type(), r.from().nativeId()));
                out.add(new EntityRef(r.source(), r.to().type(), r.to().nativeId()));
            }
        }
        return out;
    }

    private static EntityRef ref(ObjectState o) {
        return new EntityRef(o.source(), o.type(), o.nativeId());
    }

    private static DirectoryWorld small() {
        return new DirectoryWorld().cover("ou=a", EntryResult.COMPLETE_ELIGIBLE).group("top", "ou=a", "domain-local", true)
                .group("team", "ou=a", "global", true).group("other", "ou=a", "global", true).account("ad.user", "ann", "ou=a")
                .account("ad.computer", "pc", "ou=a").primary("ad.user", "ann", "other", "ou=a", Applicability.CONTEMPORARY)
                .primary("ad.computer", "pc", "other", "ou=a", Applicability.CONTEMPORARY)
                .member("ad.group", "team", "top", "ou=a", Applicability.CONTEMPORARY).member("ad.user", "ann", "team", "ou=a", Applicability.CONTEMPORARY);
    }

    @Test
    @DisplayName("The members by name, the others in a number, and why an account that nobody read may be a member too")
    void answer() {
        InverseAnswer a = whoIsIn(small(), "top");
        assertThat(a.confirmed()).extracting(l -> l.subject()).containsExactlyInAnyOrder(DirectoryWorld.ref("ad.user", "ann"), DirectoryWorld.ref("ad.group", "team"));
        assertThat(a.unknown()).isEmpty();
        assertThat(a.denied()).isEqualTo(3);
        assertThat(a.notEnumerable()).containsExactly(new Reason("primary-group-not-observed", "ad.user/unlisted"));
    }

    @Test
    @DisplayName("Whoever only a member list names is in the list: a user of no subtree, a contact, a foreign principal, a type nobody expects")
    void onlyNamed() {
        DirectoryWorld w = small().member("ad.user", "far", "team", "ou=b", Applicability.CONTEMPORARY)
                .member("ad.contact", "card", "other", "ou=a", Applicability.CONTEMPORARY)
                .member("ad.foreign-security-principal", "foreign", "other", "ou=a", Applicability.CONTEMPORARY)
                .member("ad.new-kind", "new", "other", "ou=a", Applicability.CONTEMPORARY)
                .object("ad.organizational-unit", "unit", "ou=a", Applicability.CONTEMPORARY, Map.of());
        InverseAnswer a = whoIsIn(w, "top");
        assertThat(InverseChecks.names(a.confirmed(), DirectoryWorld.ref("ad.user", "far"))).isTrue();
        assertThat(a.unknown()).extracting(l -> l.subject().type() + " " + l.result().reasons().iterator().next().code()).containsExactly(
                "ad.contact contact-not-representable", "ad.foreign-security-principal foreign-security-principal-not-representable",
                "ad.new-kind subject-type-not-evaluable");
        assertThat(a.candidates()).as("an organizational unit is not a principal").isEqualTo(9);
    }

    @Test
    @DisplayName("A list of accounts that was not read whole is reported, and so is a member list, for whoever is not named")
    void gaps() {
        DirectoryWorld w = small().cover(DirectoryWorld.entry("ou=a", "ad.computer"), EntryResult.PARTIAL);
        assertThat(whoIsIn(w, "top").notEnumerable()).contains(new Reason("coverage-partial", "ad/ou=a/ad.computer"));
        for (String type : List.of("ad.user", "ad.computer", "ad.group")) {
            EntryKey k = DirectoryWorld.entry("ou=a", type);
            assertThat(whoIsIn(small().cover(k, EntryResult.COMPLETE_ELIGIBLE, true, true, FreshnessState.STALE, DirectoryWorld.RUN), "top").notEnumerable())
                    .contains(new Reason("coverage-not-fresh", "ad/ou=a/" + type));
        }
        // One reason does not hide the other.
        DirectoryWorld both = small().cover(DirectoryWorld.entry("ou=a", "ad.user"), EntryResult.COMPLETE_ELIGIBLE, true, true, FreshnessState.STALE, DirectoryWorld.RUN)
                .cover(DirectoryWorld.entry("ou=a", "ad.computer"), EntryResult.PARTIAL);
        assertThat(whoIsIn(both, "top").notEnumerable()).contains(new Reason("coverage-not-fresh", "ad/ou=a/ad.user"), new Reason("coverage-partial", "ad/ou=a/ad.computer"));
        DirectoryWorld lists = small().memberLists("ou=a", EntryResult.FAILED);
        assertThat(whoIsIn(lists, "top").notEnumerable()).contains(new Reason("coverage-failed", "ad/ou=a/ad.member-of"));
        DirectoryWorld subtree = small().cover(DirectoryWorld.entry("ou=b", "ad.group"), EntryResult.COMPLETE_ELIGIBLE);
        assertThat(whoIsIn(subtree, "top").notEnumerable()).contains(new Reason("coverage-not-reported", "ad/ou=b/ad.user"));
    }

    @Test
    @DisplayName("What a connector before 0.2.0 read names nobody for sure, and its list of accounts may lack somebody")
    void supersededConnector() {
        InverseAnswer old = whoIsIn(small().allBy("0.1.0"), "top");
        assertThat(old.confirmed()).isEmpty();
        assertThat(old.denied()).as("top itself").isLessThanOrEqualTo(1);
        assertThat(old.notEnumerable()).contains(new Reason("evidence-from-superseded-connector", "ad/ou=a/ad.user"));
        DirectoryWorld accounts = small().readBy("0.1.0", DirectoryWorld.entry("ou=a", "ad.user"));
        assertThat(whoIsIn(accounts, "top").confirmed()).hasSize(2);
        assertThat(whoIsIn(accounts, "top").notEnumerable()).contains(new Reason("evidence-from-superseded-connector", "ad/ou=a/ad.user"));
        assertThat(whoIsIn(small(), "top").notEnumerable()).extracting(Reason::code).doesNotContain("evidence-from-superseded-connector");
    }

    @Test
    @DisplayName("The account that nobody observed is not one that somebody did")
    void inventedAccount() {
        String first = "00000000-0000-0000-0000-000000000000";
        DirectoryWorld w = small().account("ad.user", first, "ou=a").primary("ad.user", first, "other", "ou=a", Applicability.CONTEMPORARY);
        assertThat(whoIsIn(w, "top").notEnumerable()).containsExactly(new Reason("primary-group-not-observed", "ad.user/unlisted"));
    }

    @Test
    @DisplayName("One subject above the bound of the evaluator refuses the question")
    void refused() {
        DirectoryWorld w = small();
        assertThatThrownBy(() -> inverse(w, 1, InverseEvaluator.MAX_WORK).whoCan(DirectoryMembershipEvaluator.MEMBER, new Resource(DirectoryWorld.ref("ad.group", "top")), w.facts()))
                .isInstanceOf(EvaluationRefusedException.class);
    }

    @Test
    @DisplayName("Generated directories: the list equals the forward answers subject by subject, and no member goes without a word")
    void generated() {
        Random r = new Random(GeneratedDirectoriesTest.SEED * 31 + 9);
        int questions = 0;
        int members = 0;
        int unnamed = 0;
        int stopped = 0;
        for (int i = 0; i < 150; i++) {
            Directory d = GeneratedDirectoriesTest.directory(r, 6 + r.nextInt(8), 10, 6 + r.nextInt(16), 4, .06);
            DirectoryWorld w = GeneratedDirectoriesTest.observe(r, d, 4, Loss.USUAL, i % 2 == 0);
            if (w.coverage.isEmpty()) {
                continue;
            }
            Set<Link> truth = d.truth();
            DirectoryFacts facts = w.facts();
            Set<EntityRef> named = named(w);
            for (String g : d.groups().keySet()) {
                InverseAnswer a = whoIsIn(w, g);
                Map<EntityRef, AccessResult> forward = new HashMap<>();
                named.forEach(p -> forward.put(p, w.evaluator().evaluate(DirectoryMembershipEvaluator.query(p, DirectoryWorld.ref("ad.group", g)), facts,
                        DirectoryMembershipEvaluator.provenance(DirectoryWorld.CONTEXT, DirectoryWorld.SOURCE))));
                InverseChecks.equalsForward(a, forward);
                if (i % 10 == 0) {
                    stopped += InverseChecks.stopped(a, work -> whoIsIn(w, g, work));
                }
                assertThat(a.enumerable()).isFalse();
                for (String p : d.principals()) {
                    EntityRef who = DirectoryWorld.ref(d.type(p), p);
                    boolean member = truth.contains(new Link(p, g));
                    assertThat(InverseChecks.names(a.confirmed(), who)).as("%s in %s, seed %s", p, g, GeneratedDirectoriesTest.SEED).isIn(member, false);
                    if (member) {
                        members++;
                        if (named.contains(who)) {
                            assertThat(InverseChecks.names(InverseChecks.lines(a), who)).as("%s in %s", p, g).isTrue();
                        } else {
                            unnamed++;
                        }
                    }
                }
                questions++;
            }
        }
        assertThat(questions).isGreaterThan(1_000);
        assertThat(members).isGreaterThan(1_000);
        assertThat(stopped).isGreaterThan(100);
        assertThat(unnamed).as("members that only the notice covers").isPositive();
    }
}
