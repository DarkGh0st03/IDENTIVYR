package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The rules of ADR-050 one by one, and the bounds. */
class DirectoryMembershipEvaluatorTest {

    static final String CORP = "ou=corp";
    static final String IT = "ou=it";
    static final UUID OTHER_RUN = new UUID(9, 9);

    /** ann, whose primary group is everybody, in team in division. lone has no members. */
    private static DirectoryWorld world() {
        return new DirectoryWorld().cover(CORP, EntryResult.COMPLETE_ELIGIBLE).cover(IT, EntryResult.COMPLETE_ELIGIBLE)
                .account("ad.user", "ann", CORP).group("everybody", CORP, "global", true).group("team", CORP, "global", true)
                .group("division", IT, "universal", true).group("lone", CORP, "domain-local", true)
                .primary("ad.user", "ann", "everybody", CORP, Applicability.CONTEMPORARY)
                .member("ad.user", "ann", "team", CORP, Applicability.CONTEMPORARY)
                .member("ad.group", "team", "division", IT, Applicability.CONTEMPORARY);
    }

    private static List<String> codes(AccessResult r) {
        return r.reasons().stream().map(Reason::code).distinct().toList();
    }

    private static List<String> steps(AccessResult r) {
        return ((Confirmed) r).witness().steps().stream().map(Step::name).toList();
    }

    @Test
    @DisplayName("A member has the memberships as its witness, a non-member the entries it rests on")
    void decided() {
        AccessResult yes = world().ask("ad.user", "ann", "division");
        assertThat(yes.definitive()).isTrue();
        assertThat(yes.layer()).isEqualTo(Layer.L1);
        assertThat(steps(yes)).containsExactly("ad.member-of", "ad.member-of");
        AccessResult no = world().ask("ad.user", "ann", "lone");
        assertThat(no.definitive()).isTrue();
        // Only the subtree of the groups that can lead there: nothing about ou=it.
        assertThat(((Denied) no).coverage().entries()).extracting(e -> e.state().entry().partition() + " " + e.state().entry().type())
                .containsExactlyInAnyOrder("ou=corp ad.group", "ou=corp ad.member-of", "ou=corp ad.primary-group");
        assertThat(world().evaluator().dependencies(DirectoryMembershipEvaluator.query(DirectoryWorld.ref("ad.user", "ann"), DirectoryWorld.ref("ad.group", "lone")))
                .entries().get(DirectoryWorld.SOURCE)).containsAll(((Denied) no).coverage().entries().stream().map(e -> e.state().entry()).toList());
    }

    @Test
    @DisplayName("The primary group is a membership, also of a computer, and leads on")
    void primaryGroup() {
        DirectoryWorld w = world().account("ad.computer", "pc", CORP).primary("ad.computer", "pc", "team", CORP, Applicability.CONTEMPORARY);
        assertThat(steps(w.ask("ad.computer", "pc", "division"))).containsExactly("ad.primary-group", "ad.member-of");
        assertThat(w.ask("ad.computer", "pc", "everybody").outcome()).as("no default group is assumed").isEqualTo(Outcome.DENIED);
        assertThat(w.ask("ad.group", "everybody", "team").outcome()).as("a primary group leads from the account only").isEqualTo(Outcome.DENIED);
    }

    /** A Samba server let a universal group become domain-local, and a distribution group, while it was a primary group. */
    @Test
    @DisplayName("Among equally short derivations the identifiers decide, never the order of arrival")
    void sameDerivation() {
        DirectoryWorld w = world();
        for (String way : List.of("way1", "way2", "way3")) {
            w.group(way, CORP, "global", true).member("ad.user", "ann", way, CORP, Applicability.CONTEMPORARY)
                    .member("ad.group", way, "lone", CORP, Applicability.CONTEMPORARY);
        }
        assertThat(w.ask(w.reversed(), "ad.user", "ann", "lone")).isEqualTo(w.ask("ad.user", "ann", "lone"));
    }

    @Test
    @DisplayName("The derivation is the shortest, also if a longer way to one of its groups is found first")
    void shortest() {
        DirectoryWorld w = world();
        List.of("s", "n", "l1", "l2", "l3", "m").forEach(g -> w.group(g, CORP, "global", true));
        for (String link : List.of("s>lone", "n>s", "l1>lone", "l2>l1", "l3>l2", "n>l3", "m>l2")) {
            w.member("ad.group", link.split(">")[0], link.split(">")[1], CORP, Applicability.CONTEMPORARY);
        }
        w.member("ad.user", "ann", "n", CORP, Applicability.CONTEMPORARY).member("ad.user", "ann", "m", CORP, Applicability.CONTEMPORARY);
        assertThat(steps(w.ask("ad.user", "ann", "lone"))).hasSize(3);
        assertThat(steps(w.ask(w.reversed(), "ad.user", "ann", "lone"))).hasSize(3);
    }

    @Test
    @DisplayName("A disabled account is still a member")
    void disabledAccount() {
        assertThat(world().disabled("ad.user", "ann", CORP).ask("ad.user", "ann", "division").definitive()).isTrue();
    }

    @Test
    @DisplayName("An unread primary group can be any group, whatever its scope and kind")
    void unreadPrimaryGroup() {
        DirectoryWorld w = world().account("ad.user", "bob", CORP).group("list", CORP, "domain-local", false);
        for (String g : List.of("lone", "list", "team")) {
            AccessResult r = w.ask("ad.user", "bob", g);
            assertThat(r.outcome()).as(g).isEqualTo(Outcome.UNKNOWN);
            assertThat(codes(r)).contains("primary-group-not-observed");
        }
        AccessResult r = w.ask("ad.user", "bob", "division");
        assertThat(((Unknown) r).residual()).as("being in the target is the question, not a condition").extracting(c -> c.about().code() + " " + c.about().detail())
                .containsExactly("member-of ad.group/" + DirectoryWorld.guid("team"));
        w.primary("ad.user", "bob", "everybody", CORP, Applicability.UNKNOWN);
        assertThat(codes(w.ask("ad.user", "bob", "lone"))).contains("primary-group-not-observed");
        assertThat(w.ask("ad.user", "bob", "everybody").outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("Cycles end; nobody is a member of itself unless the directory says so")
    void cycles() {
        DirectoryWorld w = world();
        assertThat(w.ask("ad.group", "team", "team").outcome()).isEqualTo(Outcome.DENIED);
        w.member("ad.group", "division", "team", CORP, Applicability.CONTEMPORARY);
        assertThat(steps(w.ask("ad.group", "team", "team"))).hasSize(2);
        assertThat(w.ask("ad.user", "ann", "lone").outcome()).isEqualTo(Outcome.DENIED);
        w.member("ad.group", "lone", "lone", CORP, Applicability.CONTEMPORARY);
        assertThat(steps(w.ask("ad.group", "lone", "lone"))).hasSize(1);
    }

    @Test
    @DisplayName("Foreign principals, contacts and principals of another domain are never denied")
    void notRepresentable() {
        assertThat(codes(world().ask("ad.foreign-security-principal", "x", "lone"))).containsExactly("foreign-security-principal-not-representable");
        assertThat(codes(world().ask("ad.contact", "x", "lone"))).containsExactly("contact-not-representable");
        DirectoryWorld w = world();
        AccessResult r = w.evaluator().evaluate(DirectoryMembershipEvaluator.query(new EntityRef("other", "ad.user", DirectoryWorld.guid("ann")),
                DirectoryWorld.ref("ad.group", "team")), w.facts(), DirectoryMembershipEvaluator.provenance(DirectoryWorld.CONTEXT, DirectoryWorld.SOURCE));
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(codes(r)).containsExactly("cross-domain-membership-not-observed");
    }

    @Test
    @DisplayName("A group that nobody read matters if it can lead to the target, and only then")
    void unreadGroup() {
        DirectoryWorld w = world().member("ad.group", "hidden", "division", IT, Applicability.UNCERTAIN).group("other", CORP, "global", true);
        assertThat(w.ask("ad.group", "other", "lone").outcome()).isEqualTo(Outcome.DENIED);
        AccessResult r = w.ask("ad.group", "other", "division");
        assertThat(codes(r)).containsExactly("member-list-not-observed");
        assertThat(r.reasons()).extracting(Reason::detail).containsExactly("ad.group/" + DirectoryWorld.guid("hidden"));
        assertThat(codes(w.ask("ad.group", "other", "hidden"))).containsExactly("member-list-not-observed");
        assertThat(codes(w.copy().memberLists(IT, EntryResult.PARTIAL).ask("ad.group", "other", "division"))).as("every obstacle is named")
                .containsExactlyInAnyOrder("member-list-not-observed", "coverage-partial");
        // It was a group once; whether it still is one, and what it contains, is not known.
        assertThat(world().state("ad.group lone", Applicability.HISTORICAL_ONLY).ask("ad.user", "ann", "lone").outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("Of a principal nobody observed, the query alone says that it is a group: its primary group stays open")
    void unobservedPrincipal() {
        assertThat(codes(world().ask("ad.group", "nobody", "lone"))).containsExactly("primary-group-not-observed");
        assertThat(codes(world().ask("ad.user", "nobody", "lone"))).containsExactly("primary-group-not-observed");
    }

    @Test
    @DisplayName("Each result of an entry but a complete one blocks an absence, and is named with its subtree")
    void coverage() {
        for (EntryResult result : EntryResult.values()) {
            AccessResult r = world().memberLists(CORP, result).ask("ad.user", "ann", "lone");
            assertThat(r.outcome()).as("%s", result).isEqualTo(result == EntryResult.COMPLETE_ELIGIBLE ? Outcome.DENIED : Outcome.UNKNOWN);
            if (r.outcome() == Outcome.UNKNOWN) {
                assertThat(r.reasons()).anyMatch(x -> x.detail().contains(CORP) && x.detail().contains("ad.member-of"));
            }
            assertThat(world().memberLists(IT, result).ask("ad.user", "ann", "lone").outcome()).as("elsewhere, %s", result).isEqualTo(Outcome.DENIED);
            for (String type : List.of("ad.group", "ad.primary-group")) {
                assertThat(world().cover(DirectoryWorld.entry(CORP, type), result).ask("ad.user", "ann", "lone").outcome()).as("%s %s", type, result)
                        .isEqualTo(result == EntryResult.COMPLETE_ELIGIBLE ? Outcome.DENIED : Outcome.UNKNOWN);
            }
        }
        DirectoryWorld w = world();
        w.coverage.remove(DirectoryWorld.entry(CORP, "ad.member-of"));
        assertThat(w.ask("ad.user", "ann", "lone").outcome()).as("no entry at all").isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("Old evidence denies with uncertainty; a source whose identity is in doubt denies nothing")
    void ageAndIdentity() {
        DirectoryWorld w = world();
        w.coverage.keySet().forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE, true, true, FreshnessState.STALE, DirectoryWorld.RUN));
        AccessResult old = w.ask("ad.user", "ann", "lone");
        assertThat(old.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(old.definitive()).isFalse();
        for (IdentityConfidence c : IdentityConfidence.values()) {
            Outcome o = world().ask(world().facts(c), "ad.user", "ann", "lone").outcome();
            if (c == IdentityConfidence.CONFLICTS_WITH_CONFIGURATION) {
                assertThat(o).isEqualTo(Outcome.UNKNOWN);
            }
        }
    }

    @Test
    @DisplayName("Contemporary memberships of one run come before a shorter derivation that is uncertain or of two runs")
    void bestEvidenceFirst() {
        DirectoryWorld uncertain = world().member("ad.user", "ann", "division", IT, Applicability.UNCERTAIN);
        assertThat(uncertain.ask("ad.user", "ann", "division").definitive()).isTrue();
        assertThat(steps(uncertain.ask("ad.user", "ann", "division"))).hasSize(2);
        AccessResult onlyUncertain = world().state("ad.member-of team>division", Applicability.UNCERTAIN).ask("ad.user", "ann", "division");
        assertThat(onlyUncertain.definitive()).isFalse();
        assertThat(((Confirmed) onlyUncertain).witness().steps()).extracting(s -> s.findings().isEmpty()).as("why it is uncertain is kept").containsExactly(true, false);

        DirectoryWorld twoRuns = world();
        twoRuns.relationships.remove("ad.member-of team>division");
        twoRuns.link("ad.member-of", "ad.group", "team", "division", IT, Applicability.CONTEMPORARY, OTHER_RUN);
        AccessResult r = twoRuns.ask("ad.user", "ann", "division");
        assertThat(r.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(r.definitive()).as("no run saw both").isFalse();
        assertThat(((Confirmed) r).witness().steps()).allMatch(s -> s.findings().contains("cross-consistency-scope"));
        // A longer way that one run saw whole is better evidence.
        twoRuns.group("detour", IT, "global", true).member("ad.group", "team", "detour", IT, Applicability.CONTEMPORARY)
                .member("ad.group", "detour", "division", IT, Applicability.CONTEMPORARY);
        assertThat(twoRuns.ask("ad.user", "ann", "division").definitive()).isTrue();
        assertThat(steps(twoRuns.ask("ad.user", "ann", "division"))).hasSize(3);
    }

    @Test
    @DisplayName("A membership whose state is not known confirms nothing and prevents a denial")
    void unknownMembership() {
        DirectoryWorld w = world().member("ad.user", "ann", "lone", CORP, Applicability.UNKNOWN);
        AccessResult r = w.ask("ad.user", "ann", "lone");
        assertThat(codes(r)).containsExactly("premise-unknown");
        assertThat(world().state("ad.member-of ann>team", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN).ask("ad.user", "ann", "team").outcome())
                .isEqualTo(Outcome.DENIED);
        assertThat(world().state("ad.member-of ann>team", Applicability.HISTORICAL_ONLY).ask("ad.user", "ann", "team").outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("An object observed with two types, or asked about with another one, is not matched")
    void contradictedType() {
        assertThat(codes(world().ask("ad.computer", "ann", "team"))).containsExactly("object-type-contradicted");
        assertThat(codes(world().member("ad.computer", "ann", "lone", CORP, Applicability.CONTEMPORARY).ask("ad.user", "ann", "team")))
                .containsExactly("object-type-contradicted");
        assertThat(codes(world().ask("ad.user", "ann", "ann"))).containsExactly("object-type-contradicted");
        // Somewhere on the way: named as a user in one list, but a group with members.
        DirectoryWorld w = world().member("ad.user", "team", "lone", CORP, Applicability.CONTEMPORARY);
        assertThat(codes(w.ask("ad.user", "ann", "lone"))).containsExactly("object-type-contradicted");
    }

    @Test
    @DisplayName("Of an object seen with two types a reason names the same one, however the facts arrive")
    void typeInTheReason() {
        DirectoryWorld w = world().member("ad.something-new", "other", "lone", CORP, Applicability.CONTEMPORARY)
                .member("ad.contact", "other", "team", CORP, Applicability.CONTEMPORARY);
        String id = DirectoryWorld.ref("ad.contact", "other").nativeId();
        assertThat(w.facts().type(id)).isEqualTo("ad.contact");
        assertThat(w.reversed().type(id)).isEqualTo("ad.contact");
    }

    @Test
    @DisplayName("A member of a type that is not known to have no members may hold anyone, a contact nobody")
    void memberOfAnotherType() {
        for (String type : List.of("ad.foreign-security-principal", "ad.something-new")) {
            AccessResult open = world().member(type, "other", "lone", CORP, Applicability.CONTEMPORARY).ask("ad.user", "ann", "lone");
            assertThat(((Unknown) open).reasons()).as(type).singleElement().satisfies(r -> assertThat(r.detail()).startsWith(type + "/"));
            assertThat(codes(open)).as(type).containsExactly("member-list-not-observed");
            assertThat(world().group("free", CORP, "global", true).member(type, "other", "lone", CORP, Applicability.CONTEMPORARY).ask("ad.user", "ann", "free"))
                    .as("a group that the foreign member does not lead to stays decided").isInstanceOf(Denied.class);
        }
        assertThat(world().member("ad.contact", "card", "lone", CORP, Applicability.CONTEMPORARY).ask("ad.user", "ann", "lone"))
                .isInstanceOf(Denied.class);
    }

    @Test
    @DisplayName("What every answer takes as given about the member lists is said in it")
    void premise() {
        assertThat(world().ask("ad.user", "ann", "lone").provenance().domain().get("member-lists")).contains("connector", "0.2.0 or later");
    }

    @Test
    @DisplayName("A question that is not about membership is refused, also another spelling of a GUID")
    void refusedQuestions() {
        EntityRef ann = DirectoryWorld.ref("ad.user", "ann");
        EntityRef team = DirectoryWorld.ref("ad.group", "team");
        DirectoryWorld w = world();
        EvaluationProvenance good = DirectoryMembershipEvaluator.provenance(DirectoryWorld.CONTEXT, DirectoryWorld.SOURCE);
        for (AccessQuery q : List.of(new AccessQuery(new Subject(ann), new Action("read"), new Resource(team)),
                new AccessQuery(new Subject(team), DirectoryMembershipEvaluator.MEMBER, new Resource(ann)),
                new AccessQuery(new Subject(new EntityRef(DirectoryWorld.SOURCE, "ad.organizational-unit", ann.nativeId())), DirectoryMembershipEvaluator.MEMBER,
                        new Resource(team)),
                new AccessQuery(new Subject(new EntityRef(DirectoryWorld.SOURCE, "ad.user", ann.nativeId().toUpperCase(Locale.ROOT))),
                        DirectoryMembershipEvaluator.MEMBER, new Resource(team)),
                new AccessQuery(new Subject(ann), DirectoryMembershipEvaluator.MEMBER,
                        new Resource(new EntityRef(DirectoryWorld.SOURCE, "ad.group", "{" + team.nativeId() + "}"))),
                new AccessQuery(new Subject(new EntityRef("other", "ad.user", ann.nativeId())), DirectoryMembershipEvaluator.MEMBER,
                        new Resource(new EntityRef("other", "ad.group", team.nativeId()))))) {
            assertThatThrownBy(() -> w.evaluator().evaluate(q, w.facts(), good)).as("%s", q).isExactlyInstanceOf(IllegalArgumentException.class)
                    .hasMessageMatching("the only action.*|only a group.*|not a principal.*|a directory object is named.*|the facts are those of another source");
        }
        AccessQuery q = DirectoryMembershipEvaluator.query(ann, team);
        for (EvaluationProvenance p : List.of(
                EvaluationProvenance.of(DirectoryWorld.CONTEXT, List.of(DirectoryWorld.SOURCE), "x", DirectoryMembershipEvaluator.VERSION, DirectoryMembershipEvaluator.DOMAIN, Map.of()),
                EvaluationProvenance.of(DirectoryWorld.CONTEXT, List.of(DirectoryWorld.SOURCE), DirectoryMembershipEvaluator.NAME, "0", DirectoryMembershipEvaluator.DOMAIN, Map.of()),
                EvaluationProvenance.of(DirectoryWorld.CONTEXT, List.of(DirectoryWorld.SOURCE), DirectoryMembershipEvaluator.NAME, DirectoryMembershipEvaluator.VERSION, Map.of(), Map.of()),
                EvaluationProvenance.of(DirectoryWorld.CONTEXT, List.of(DirectoryWorld.SOURCE), DirectoryMembershipEvaluator.NAME, DirectoryMembershipEvaluator.VERSION,
                        DirectoryMembershipEvaluator.DOMAIN, Map.of("a", "b")))) {
            assertThatThrownBy(() -> w.evaluator().evaluate(q, w.facts(), p)).isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> new DirectoryMembershipEvaluator(List.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DirectoryMembershipEvaluator(List.of(CORP), 0)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("The bound on steps: exactly enough answers, one less is refused and says nothing about membership")
    void steps() {
        DirectoryWorld w = world();
        // lone gets three members: one search over three memberships.
        IntStream.range(0, 3).forEach(i -> w.member("ad.user", "x" + i, "lone", CORP, Applicability.CONTEMPORARY));
        assertThat(DirectoryWorld.ask(w.facts(), new DirectoryMembershipEvaluator(List.of(CORP, IT), 3), "ad.user", "ann", "lone").outcome()).isEqualTo(Outcome.DENIED);
        assertThatThrownBy(() -> DirectoryWorld.ask(w.facts(), new DirectoryMembershipEvaluator(List.of(CORP, IT), 2), "ad.user", "ann", "lone"))
                .isInstanceOfSatisfying(EvaluationRefusedException.class, e -> assertThat(e.bound()).isEqualTo("directory-max-steps"));
        // The accounts whose primary group it is are not looked at: they lead nowhere, and can be all accounts of the domain.
        IntStream.range(0, 5).forEach(i -> w.primary("ad.user", "x" + i, "everybody", CORP, Applicability.CONTEMPORARY));
        assertThat(DirectoryWorld.ask(w.facts(), new DirectoryMembershipEvaluator(List.of(CORP, IT), 1), "ad.group", "lone", "everybody").outcome())
                .isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("What a connector before 0.2.0 read supports no answer, neither a membership nor an absence, and the reason says so")
    void supersededConnector() {
        for (String version : List.of("0.1.0", "0.1.10", "0.0.99", "0.2.0-rc1", "0.2", "x")) {
            DirectoryWorld old = world().allBy(version);
            for (String group : List.of("team", "division", "everybody", "lone")) {
                AccessResult r = old.ask("ad.user", "ann", group);
                assertThat(r.outcome()).as("%s, connector %s", group, version).isEqualTo(Outcome.UNKNOWN);
                assertThat(codes(r)).as("%s, connector %s", group, version).containsExactly("evidence-from-superseded-connector");
            }
        }
        // Numbers, not letters.
        for (String version : List.of("0.2.0", "0.2.0+build.1", "0.2.1-rc1", "0.10.0", "1.0.0", "10.0.0")) {
            assertThat(world().allBy(version).ask("ad.user", "ann", "division").definitive()).as(version).isTrue();
            assertThat(world().allBy(version).ask("ad.user", "ann", "lone").definitive()).as(version).isTrue();
        }
    }

    @Test
    @DisplayName("One old membership or one old entry is enough to decide nothing that rests on it, and spoils nothing else")
    void partlySuperseded() {
        DirectoryWorld edge = world().observedBy("0.1.0", "ad.member-of team>division");
        assertThat(edge.ask("ad.user", "ann", "division").reasons()).extracting(Reason::code, Reason::detail).containsExactly(tuple(
                "evidence-from-superseded-connector", "ad.member-of/" + DirectoryWorld.guid("team") + ">" + DirectoryWorld.guid("division")));
        assertThat(edge.ask("ad.user", "ann", "team").definitive()).isTrue();
        assertThat(edge.ask("ad.user", "ann", "lone").definitive()).isTrue();
        DirectoryWorld primary = world().observedBy("0.1.0", "ad.primary-group ann>everybody");
        assertThat(codes(primary.ask("ad.user", "ann", "everybody"))).containsExactly("evidence-from-superseded-connector");
        assertThat(codes(primary.ask("ad.user", "ann", "lone"))).containsExactly("evidence-from-superseded-connector");
        assertThat(primary.ask("ad.user", "ann", "division").definitive()).isTrue();
        for (String type : List.of("ad.group", "ad.member-of", "ad.primary-group")) {
            DirectoryWorld w = world().readBy("0.1.0", DirectoryWorld.entry(CORP, type));
            assertThat(w.ask("ad.user", "ann", "lone").reasons()).as(type).containsExactly(new Reason("evidence-from-superseded-connector", "ad/ou=corp/" + type));
            assertThat(w.ask("ad.user", "ann", "team").definitive()).as("a membership needs no complete list").isTrue();
        }
        // Another way to the same group, that a sound connector saw, is enough.
        assertThat(edge.member("ad.user", "ann", "division", IT, Applicability.CONTEMPORARY).ask("ad.user", "ann", "division").definitive()).isTrue();
        // A complete entry without a recorded coverage does not say who read it.
        assertThat(codes(world().readBy(null, DirectoryWorld.entry(CORP, "ad.member-of")).ask("ad.user", "ann", "lone")))
                .containsExactly("evidence-from-superseded-connector");
    }

    @Test
    @DisplayName("The bound on what an UNKNOWN names: fifty are named, of more it is said that there are more")
    void named() {
        for (int n : new int[] {DirectoryMembershipEvaluator.MAX_NAMED, DirectoryMembershipEvaluator.MAX_NAMED + 1}) {
            DirectoryWorld w = world().group("asker", CORP, "global", true);
            IntStream.range(0, n).forEach(i -> w.member("ad.group", "h" + i, "lone", CORP, Applicability.UNCERTAIN));
            AccessResult r = w.ask("ad.group", "asker", "lone");
            boolean more = n > DirectoryMembershipEvaluator.MAX_NAMED;
            assertThat(r.reasons()).hasSize(more ? DirectoryMembershipEvaluator.MAX_NAMED + 1 : n);
            assertThat(codes(r).contains("more-reasons")).isEqualTo(more);
            assertThat(((Unknown) r).residual()).hasSize(more ? DirectoryMembershipEvaluator.MAX_NAMED + 1 : n);
            assertThat(((Unknown) r).residual().stream().anyMatch(c -> c.about().code().equals("more-conditions"))).isEqualTo(more);
        }
    }

    @Test
    @DisplayName("A long chain, and a ladder with two to the hundred paths, are answered with the shortest derivation")
    void large() {
        DirectoryWorld chain = world();
        IntStream.range(0, 3000).forEach(i -> chain.group("c" + i, CORP, "global", true));
        IntStream.range(1, 3000).forEach(i -> chain.member("ad.group", "c" + (i - 1), "c" + i, CORP, Applicability.CONTEMPORARY));
        assertThat(steps(chain.ask("ad.group", "c0", "c2999"))).hasSize(2999);
        DirectoryWorld ladder = world();
        for (int i = 0; i <= 100; i++) {
            for (String side : List.of("l", "r")) {
                ladder.group(side + i, CORP, "global", true);
                for (String below : i == 0 ? Set.<String>of() : Set.of("l", "r")) {
                    ladder.member("ad.group", below + (i - 1), side + i, CORP, Applicability.CONTEMPORARY);
                }
            }
        }
        assertThat(steps(ladder.ask("ad.group", "l0", "r100"))).hasSize(100);
        assertThat(ladder.ask("ad.group", "l0", "r100")).isEqualTo(ladder.ask("ad.group", "l0", "r100"));
    }
}
