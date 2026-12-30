package io.identivyr.governance;

import static io.identivyr.governance.World.E1;
import static io.identivyr.governance.World.E2;
import static io.identivyr.governance.World.E3;
import static io.identivyr.governance.World.VIEW;
import static io.identivyr.governance.World.account;
import static io.identivyr.governance.World.as;
import static io.identivyr.governance.World.assessment;
import static io.identivyr.governance.World.binding;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.definitive;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.link;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.robot;
import static io.identivyr.governance.World.sa;
import static io.identivyr.governance.World.serviceAccount;
import static io.identivyr.governance.World.user;
import static io.identivyr.governance.World.without;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Finding.BindingDivergence;
import io.identivyr.governance.Finding.BindingProblem;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.LeaverAccount;
import io.identivyr.governance.Finding.MemberNotAdmitted;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;

class GovernanceRulesTest {

    // --- Configured rules (FR-078) ----------------------------------------------------------------------

    /** One violation of every rule: G05 because the coverage of the service accounts is partial. */
    private static World everyRuleViolated() {
        World w = new World();
        w.accounts.add(account("u", true, definitive(E2)));
        w.nonHumans.add(robot("sa1"));
        w.bindings.add(binding("rb", VIEW, sa("x")));
        w.groups.add(new Group(group("g"), "Admins", current("subtree:ou=x")));
        w.privileged("Admins");
        w.members.add(List.of(user("u"), group("g")));
        w.spoil("k8s", "k8s.service-account", false, "coverage-partial");
        return w;
    }

    @Test
    void aDisabledRuleJudgesNothingAndClosesNothing() {
        Evaluation before = everyRuleViolated().evaluate();
        assertThat(before.findings()).extracting(Finding::rule).containsOnly(Rule.G01, Rule.G02, Rule.G03, Rule.G04, Rule.G05);
        for (Rule off : List.of(Rule.G01, Rule.G02, Rule.G03, Rule.G04)) {
            World w = everyRuleViolated();
            w.rule(off, false, null);
            if (off == Rule.G04) {
                w.memberships = World.answering((p, g) -> {
                    throw new AssertionError("a disabled rule asks nothing");
                }, g -> {
                    throw new AssertionError("a disabled rule asks nothing");
                });
            }
            Evaluation e = w.evaluate();
            assertThat(findings(e, off)).isEmpty();
            assertThat(e.assessments()).noneMatch(a -> a.rule() == off);
            // The other rules answer as before.
            java.util.function.Predicate<Finding> other = f -> f.rule() != off && !f.object().nativeId().equals(off.name());
            assertThat(e.findings()).isEqualTo(before.findings().stream().filter(other).toList());
            // Every control of the rule is still there, and says that nobody looked.
            assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G05).map(Assessment::key))
                    .isEqualTo(before.assessments().stream().filter(a -> a.rule() == Rule.G05).map(Assessment::key).toList());
            assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G05)).allSatisfy(a -> {
                boolean disabled = a.object().nativeId().equals(off.name());
                assertThat(a.outcome() == Outcome.NOT_APPLICABLE).isEqualTo(disabled);
                assertThat(a.reasons().contains(Reason.of("rule-disabled"))).isEqualTo(disabled);
            });
            // What was open stays open, also when the object has been corrected or is gone.
            World corrected = new World();
            corrected.privileged("Admins");
            corrected.rule(off, false, null);
            for (Evaluation later : List.of(e, corrected.evaluate())) {
                assertThat(Comparison.compare(before.evaluatedAt(), before.findings().stream().map(f -> new Comparison.Open(f.key(), f.condition())).toList(), later)
                        .stream().filter(t -> t.key().value().startsWith(off.name()))).isNotEmpty()
                        .allMatch(t -> t.change() == Comparison.Change.NOT_VERIFIABLE);
            }
        }
    }

    @Test
    void theBlindControlOfADisabledRuleStaysOpen() {
        Evaluation before = everyRuleViolated().evaluate();
        Finding blind = findings(before, Rule.G05).stream().filter(f -> f.object().nativeId().equals("G02")).findFirst().orElseThrow();
        World w = new World();
        w.rule(Rule.G02, false, null);
        assertThat(Comparison.compare(before.evaluatedAt(), List.of(new Comparison.Open(blind.key(), blind.condition())), w.evaluate()))
                .extracting(Comparison.Transition::change).containsExactly(Comparison.Change.NOT_VERIFIABLE);
    }

    @Test
    void aChosenSeverityChangesNothingElse() {
        Evaluation before = everyRuleViolated().evaluate();
        for (Rule rule : java.util.EnumSet.range(Rule.G01, Rule.G05)) {
            for (Severity severity : Severity.values()) {
                World w = everyRuleViolated();
                w.rule(rule, true, severity);
                Evaluation e = w.evaluate();
                assertThat(findings(e, rule)).isNotEmpty().allMatch(f -> f.severity() == severity);
                assertThat(e.findings().stream().filter(f -> f.rule() != rule))
                        .isEqualTo(before.findings().stream().filter(f -> f.rule() != rule).toList());
                assertThat(e.assessments()).isEqualTo(before.assessments());
                assertThat(Comparison.compare(before.evaluatedAt(), before.findings().stream().map(f -> new Comparison.Open(f.key(), f.condition())).toList(), e))
                        .allMatch(t -> t.change() == Comparison.Change.UNCHANGED);
            }
        }
        // A binding that only grants less than approved is not raised with the others.
        World less = with(binding("rb", VIEW, sa("x")));
        less.approve("rb", VIEW, sa("x"), sa("y"));
        less.rule(Rule.G03, true, Severity.HIGH);
        assertThat(only(less.evaluate(), Rule.G03).severity()).isEqualTo(Severity.LOW);
    }

    // --- Golden cases ---------------------------------------------------------------------------------

    @Test
    void aWorldAsDeclaredHasNoFindingAndSaysWhatItLookedAt() {
        World w = asDeclared();
        Evaluation e = w.evaluate();
        assertThat(e.findings()).isEmpty();
        assertThat(e.assessments()).extracting(Assessment::outcome).containsOnly(Outcome.COMPLIANT);
        // u, sa1, rb, the group with u and sa1 out of it, and the seven controls.
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G05).map(a -> a.object().source() + a.object().nativeId()))
                .containsExactlyInAnyOrder("adG01", "adG02", "adG04", "k8sG02", "k8sG03", "hrG01", "hrG02");
        assertThat(e.rulesVersion()).isEqualTo("governance-rules/1");
        assertThat(List.of(e.declarationsId(), e.declarationsVersion(), e.projectionConfigurationDigest())).isEqualTo(List.of("test", 1, "c0"));
        assertThat(e.declarationsDigest()).matches("[0-9a-f]{64}");
        assertThat(e.evaluatedAt()).isEqualTo(World.NOW);
    }

    @Test
    void g01EnabledAccountOfATerminatedPerson() {
        World w = new World();
        w.accounts.add(account("u", true, definitive(E2)));
        Finding f = only(w.evaluate(), Rule.G01);
        assertThat(f.object()).isEqualTo(user("u"));
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.detail()).isEqualTo(new LeaverAccount(E2));
        assertThat(f.evidence()).extracting(Evidence::role, Evidence::object, x -> x.values().toString())
                .containsExactly(org.assertj.core.groups.Tuple.tuple("account", user("u"), "{enabled=true}"),
                        org.assertj.core.groups.Tuple.tuple("person", E2, "{employment=terminated}"));
        assertThat(f.evidence()).allMatch(x -> x.observed().runId().equals(World.RUN) && x.observed().age() == Age.FRESH);
        assertThat(f.coverage()).extracting(Coverage::type).containsExactly("ad.user");
        assertThat(f.qualifications()).extracting(Reason::code).containsExactly("cross-source-evidence-not-simultaneous");
        assertThat(f.acceptance()).isEmpty();
    }

    @Test
    void g01OtherAnswers() {
        assertG01(account("u", true, definitive(E1)), Outcome.COMPLIANT, "person-employed");
        assertG01(account("u", true, definitive(E3)), Outcome.COMPLIANT, "person-employed");
        assertG01(account("u", false, definitive(E2)), Outcome.COMPLIANT, "account-disabled");
        assertG01(account("u", false, without(Link.UNSETTLED, "shared-identifier")), Outcome.COMPLIANT, "account-disabled");
        assertG01(account("u", true, definitive(World.employee("E9"))), Outcome.NOT_EVALUABLE, "person-not-current");
        assertG01(account("u", true, without(Link.UNSETTLED, "shared-identifier")), Outcome.NOT_EVALUABLE,
                "association-not-settled", "shared-identifier");
        assertG01(account("u", true, without(Link.NO_IDENTIFIER)), Outcome.NOT_EVALUABLE, "no-person-identifier");
        assertG01(new Account(user("u"), "u", Optional.empty(), definitive(E2), current("subtree:ou=x")), Outcome.NOT_EVALUABLE,
                "account-state-not-observed");
    }

    @Test
    void g01ADeclarationExcusesOnlyAnAccountThatNamesNobody() {
        for (Link link : List.of(Link.NO_IDENTIFIER, Link.UNSETTLED)) {
            World w = new World();
            w.accounts.add(account("svc", true, without(link)));
            w.owner(user("svc"), "", "LOGIN-svc", "E1");
            assertThat(assessment(w.evaluate(), Rule.G01, user("svc")).outcome()).as(link.name())
                    .isEqualTo(link == Link.NO_IDENTIFIER ? Outcome.NOT_APPLICABLE : Outcome.NOT_EVALUABLE);
        }
        World w = new World();
        w.accounts.add(account("svc", true, definitive(E2)));
        w.owner(user("svc"), "", "login-svc", "E1");
        assertThat(findings(w.evaluate(), Rule.G01)).hasSize(1);
    }

    @Test
    void anUnknownEmploymentStatusIsNeverAnAnswer() {
        World w = asDeclared();
        w.people.replaceAll(p -> new Person(p.ref(), Employment.UNRECOGNIZED, p.observed()));
        Evaluation e = w.evaluate();
        for (Assessment a : List.of(assessment(e, Rule.G01, user("u")), assessment(e, Rule.G02, serviceAccount("sa1")))) {
            assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(a.reasons()).extracting(Reason::code).containsExactly("employment-status-not-recognized");
        }
    }

    @Test
    void g02NonHumanWithoutAValidOwner() {
        World w = new World();
        w.nonHumans.addAll(List.of(robot("none"), robot("left"), robot("ok"), robot("leave"), robot("nobody"),
                new NonHuman(user("svc"), "", "Svc", true, current("subtree:ou=x"))));
        w.owner(serviceAccount("left"), "a", "left", "E2");
        w.owner(serviceAccount("ok"), "a", "ok", "E1");
        w.owner(serviceAccount("leave"), "a", "leave", "E3");
        w.owner(serviceAccount("nobody"), "a", "nobody", "E9");
        w.owner(user("svc"), "", "sVC", "E1");
        Evaluation e = w.evaluate();
        assertThat(findings(e, Rule.G02)).allMatch(f -> f.severity() == Severity.MEDIUM)
                .extracting(Finding::object, Finding::detail).containsExactlyInAnyOrder(
                        org.assertj.core.groups.Tuple.tuple(serviceAccount("none"), new NoValidOwner(OwnerProblem.NOT_DECLARED, Optional.empty())),
                        org.assertj.core.groups.Tuple.tuple(serviceAccount("left"), new NoValidOwner(OwnerProblem.OWNER_TERMINATED, Optional.of(E2))));
        assertThat(findings(e, Rule.G02).stream().filter(f -> f.object().nativeId().equals("left")).findFirst().orElseThrow().evidence())
                .extracting(Evidence::role).containsExactly("non-human", "owner");
        assertThat(assessment(e, Rule.G02, serviceAccount("ok")).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(assessment(e, Rule.G02, serviceAccount("leave")).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(assessment(e, Rule.G02, user("svc")).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(assessment(e, Rule.G02, serviceAccount("nobody")).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    void g02TheSameNameElsewhereIsAnotherIdentity() {
        World w = new World();
        w.nonHumans.add(new NonHuman(serviceAccount("x"), "b", "sa", true, current("namespace:a")));
        w.nonHumans.add(new NonHuman(serviceAccount("y"), "a", "SA", true, current("namespace:a")));
        w.owner(serviceAccount("x"), "a", "sa", "E1");
        assertThat(findings(w.evaluate(), Rule.G02)).hasSize(2);
    }

    @Test
    void g03EveryKindOfDivergence() {
        assertG03(binding("rb", VIEW, sa("x")), w -> { }, BindingProblem.NOT_APPROVED, Severity.HIGH);
        assertG03(binding("rb", VIEW, sa("x")), w -> w.approve("other", VIEW, sa("x")), BindingProblem.NOT_APPROVED, Severity.HIGH);
        assertG03(binding("rb", new RoleRef("ClusterRole", "view"), sa("x")), w -> w.approve("rb", VIEW, sa("x")),
                BindingProblem.ROLE_DIFFERS, Severity.HIGH);
        assertG03(binding("rb", new RoleRef("Role", "admin"), sa("x")), w -> w.approve("rb", VIEW, sa("x")),
                BindingProblem.ROLE_DIFFERS, Severity.HIGH);
        assertG03(binding("rb", VIEW, sa("x"), sa("y")), w -> w.approve("rb", VIEW, sa("x")), BindingProblem.SUBJECT_ADDED, Severity.HIGH);
        // One replaced: the added access decides, not the missing one.
        assertG03(binding("rb", VIEW, sa("y")), w -> w.approve("rb", VIEW, sa("x")), BindingProblem.SUBJECT_ADDED, Severity.HIGH);
        assertG03(binding("rb", VIEW, sa("x")), w -> w.approve("rb", VIEW, sa("x"), sa("y")), BindingProblem.SUBJECT_MISSING, Severity.LOW);
        assertG03(binding("rb", VIEW), w -> w.approve("rb", VIEW, sa("y")), BindingProblem.SUBJECT_MISSING, Severity.LOW);
        // The same name as another kind, or in another namespace, is another subject.
        assertG03(binding("rb", VIEW, new Subject("User", "", "x")), w -> w.approve("rb", VIEW, new Subject("Group", "", "x")),
                BindingProblem.SUBJECT_ADDED, Severity.HIGH);
        assertG03(binding("rb", VIEW, new Subject("ServiceAccount", "b", "x")), w -> w.approve("rb", VIEW, sa("x")),
                BindingProblem.SUBJECT_ADDED, Severity.HIGH);
    }

    @Test
    void g03KeepsWhatACorrectionNeeds() {
        World w = new World();
        Binding b = binding("rb", VIEW, sa("x"));
        w.bindings.add(b);
        Finding f = only(w.evaluate(), Rule.G03);
        BindingDivergence d = (BindingDivergence) f.detail();
        assertThat(d.observed()).isEqualTo(b);
        assertThat(d.approved()).isEmpty();
        assertThat(f.object()).isEqualTo(new EntityRef("k8s", "k8s.role-binding", "rb"));
        assertThat(f.evidence()).extracting(Evidence::role, x -> x.values().toString()).containsExactly(
                org.assertj.core.groups.Tuple.tuple("binding", "{role-kind=Role, role-name=view}"),
                org.assertj.core.groups.Tuple.tuple("subject", "{kind=ServiceAccount, name=x, namespace=a}"));
        assertThat(f.qualifications()).extracting(Reason::code).containsExactly("cross-consistency-scope");
    }

    @Test
    void g03NamesAreExactInKubernetes() {
        World w = new World();
        w.bindings.add(binding("RB", VIEW, sa("x")));
        w.approve("rb", VIEW, sa("x"));
        assertThat(((BindingDivergence) only(w.evaluate(), Rule.G03).detail()).problem()).isEqualTo(BindingProblem.NOT_APPROVED);
    }

    @Test
    void g03IsNotJudgedWithoutEverySubject() {
        Observed ok = current("namespace:a");
        Observed joined = observed("namespace:a", Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope", "run-outcome-partial");
        assertSubject(new SubjectLink(sa("x"), 1, joined, ok), 1, Outcome.COMPLIANT);
        assertSubject(new SubjectLink(sa("x"), 1, ok, ok), 1, Outcome.COMPLIANT);
        // A reservation that nobody explains, or an age that nobody names among the reasons, is a doubt all the same.
        assertSubject(new SubjectLink(sa("x"), 1, observed("namespace:a", Standing.QUALIFIED, Age.FRESH), ok), 1, Outcome.NOT_EVALUABLE);
        for (Age old : List.of(Age.STALE, Age.UNDETERMINED)) {
            assertSubject(new SubjectLink(sa("x"), 1, observed("namespace:a", Standing.QUALIFIED, old, "cross-consistency-scope"), ok), 1, Outcome.NOT_EVALUABLE);
        }
        assertSubject(new SubjectLink(sa("x"), 2, joined, ok), 2, Outcome.COMPLIANT);
        assertSubject(new SubjectLink(sa("x"), 1, joined, ok), 2, Outcome.NOT_EVALUABLE);
        assertSubject(new SubjectLink(sa("x"), 2, joined, ok), 1, Outcome.NOT_EVALUABLE);
        assertSubject(new SubjectLink(sa("x"), 1, as(joined, Standing.QUALIFIED, "cross-consistency-scope", "evidence-stale"), ok), 1, Outcome.NOT_EVALUABLE);
        assertSubject(new SubjectLink(sa("x"), 1, as(joined, Standing.UNKNOWN, "cross-consistency-scope"), ok), 1, Outcome.NOT_EVALUABLE);
        assertSubject(new SubjectLink(sa("x"), 1, joined, as(ok, Standing.QUALIFIED, "cross-consistency-scope")), 1, Outcome.NOT_EVALUABLE);
        Observed older = new Observed("namespace:a", Standing.QUALIFIED, codes("cross-consistency-scope"), World.OLD_RUN, new UUID(1, 1), World.NOW, Age.FRESH);
        assertSubject(new SubjectLink(sa("x"), 1, older, ok), 1, Outcome.NOT_EVALUABLE);
    }

    @Test
    void g03ASubjectOfAnEarlierRunIsNotASubjectNow() {
        World w = new World();
        SubjectLink gone = new SubjectLink(sa("gone"), 1, observed("namespace:a", Standing.NOT_OBSERVED, Age.STALE),
                observed("namespace:a", Standing.NOT_OBSERVED, Age.STALE));
        w.bindings.add(new Binding(World.binding("rb"), "a", "rb", VIEW, 1, List.of(gone, link(sa("x"))), current("namespace:a")));
        Finding f = only(w.evaluate(), Rule.G03);
        assertThat(((BindingDivergence) f.detail()).observed().subjects()).extracting(SubjectLink::subject).containsExactly(sa("x"));
        w.approve("rb", VIEW, sa("x"));
        assertThat(findings(w.evaluate(), Rule.G03)).isEmpty();
    }

    @Test
    void g04MemberNotAdmitted() {
        World w = new World();
        w.accounts.addAll(List.of(account("in", true, definitive(E1)), account("bad", true, definitive(E1)), account("out", true, definitive(E1))));
        w.nonHumans.add(new NonHuman(new EntityRef("ad", "ad.computer", "pc"), "", "PC$", false, current("subtree:ou=x")));
        w.nonHumans.add(robot("sa1"));
        w.groups.add(new Group(group("g"), "Admins", current("subtree:ou=x")));
        w.privileged("ADMINS", "login-IN");
        for (EntityRef p : List.of(user("in"), user("bad"), new EntityRef("ad", "ad.computer", "pc"))) {
            w.members.add(List.of(p, group("g")));
        }
        Evaluation e = w.evaluate();
        assertThat(findings(e, Rule.G04)).extracting(f -> f.object().nativeId()).containsExactlyInAnyOrder("bad", "pc");
        assertThat(findings(e, Rule.G04)).allMatch(f -> f.severity() == Severity.HIGH
                && ((MemberNotAdmitted) f.detail()).group().equals(group("g")) && ((MemberNotAdmitted) f.detail()).answer().definitive()
                && f.evidence().size() == 2 && f.coverage().stream().allMatch(c -> c.type().equals(f.object().type())));
        // A workstation needs no owner, and is still a member like any other.
        assertThat(assessment(e, Rule.G02, new EntityRef("ad", "ad.computer", "pc")).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G04)).hasSize(4)
                .allMatch(a -> a.related().equals(Optional.of(group("g"))));
    }

    @Test
    void g04OnlyADefinitiveAnswerCounts() {
        Map<String, BiFunction<EntityRef, EntityRef, AccessResult>> weak = Map.of(
                "uncertain member", (p, g) -> World.membership(p, g, Applicability.UNCERTAIN),
                "unknown", World::unknownMembership,
                "stale denial", World::staleDenial);
        weak.forEach((name, answer) -> {
            World w = withGroup();
            w.memberships = World.answering(answer);
            Assessment a = assessment(w.evaluate(), Rule.G04, user("u"));
            assertThat(a.outcome()).as(name).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(a.reasons()).as(name).extracting(Reason::code).contains("membership-not-established").hasSize(2);
        });
        World w = withGroup();
        w.memberships = null;
        assertThat(assessment(w.evaluate(), Rule.G04, user("u")).reasons()).extracting(Reason::code).containsExactly("no-membership-evaluator");
    }

    @Test
    void g04RefusesTheAnswerToAnotherQuestion() {
        World w = withGroup();
        w.memberships = World.answering((p, g) -> World.membership(user("other"), g, null));
        assertThatIllegalArgumentException().isThrownBy(w::evaluate);
        w.memberships = World.answering((p, g) -> World.membership(p, group("other"), null));
        assertThatIllegalArgumentException().isThrownBy(w::evaluate);
    }

    @Test
    void g04RefusesAnAnswerFromAnotherEvaluation() {
        World w = withGroup();
        w.members.add(List.of(user("u"), group("g")));
        assertThat(findings(w.evaluate(), Rule.G04)).hasSize(1);
        Map<String, String> epochs = Map.of("ad", "1");
        Map<String, EvaluationProvenance> others = Map.of(
                "30 days ago", from(World.NOW.minus(java.time.Duration.ofDays(30)), "c0", epochs),
                "a moment later", from(World.NOW.plusNanos(1), "c0", epochs),
                "another configuration", from(World.NOW, "c1", epochs),
                "another epoch", from(World.NOW, "c0", Map.of("ad", "2")),
                "a source without an epoch here", from(World.NOW, "c0", Map.of("ad", "1", "ad2", "1")));
        others.forEach((name, provenance) -> {
            w.memberships = World.answering((p, g) -> {
                AccessResult.Denied no = (AccessResult.Denied) World.membership(p, g, null);
                return new AccessResult.Denied(no.query(), no.layer(), no.coverage(), provenance);
            });
            assertThatIllegalArgumentException().as(name).isThrownBy(w::evaluate).withMessageContaining("another evaluation");
        });
        w.memberships = World.answering((p, g) -> {
            AccessResult.Denied no = (AccessResult.Denied) World.membership(p, g, null);
            AccessQuery reset = new AccessQuery(no.query().subject(), new AccessQuery.Action("reset-password"), no.query().resource());
            return new AccessResult.Denied(reset, no.layer(), no.coverage(), no.provenance());
        });
        assertThatIllegalArgumentException().isThrownBy(w::evaluate).withMessageContaining("another question");
        w.memberships = World.answering((p, g) -> {
            AccessResult.Denied no = (AccessResult.Denied) World.membership(p, g, null);
            return new AccessResult.Denied(no.query(), AccessResult.Layer.L3, no.coverage(), no.provenance());
        });
        assertThatIllegalArgumentException().isThrownBy(w::evaluate).withMessageContaining("another question");
    }

    private static EvaluationProvenance from(java.time.Instant at, String configuration, Map<String, String> epochs) {
        return new EvaluationProvenance(at, configuration, epochs, "test", "1", Map.of(), Map.of());
    }

    @Test
    void g04WithoutAnEvaluatorIsNeverHealthy() {
        World empty = withGroup();
        empty.accounts.clear();
        World admitted = withGroup();
        admitted.list("privilegedGroups").clear();
        admitted.privileged("admins", "login-u");
        for (World w : List.of(empty, admitted)) {
            assertThat(findings(w.evaluate(), Rule.G05)).isEmpty();
            w.memberships = null;
            Finding f = only(w.evaluate(), Rule.G05);
            assertThat(f.object()).isEqualTo(GovernanceRules.control(Rule.G04, "ad"));
            assertThat(((ControlNotEvaluable) f.detail()).coverageProblems()).extracting(Reason::code).containsExactly("no-membership-evaluator");
        }
        // Without a privileged group nobody asks the evaluator, so nobody misses it.
        World none = new World();
        none.memberships = null;
        assertThat(none.evaluate().findings()).isEmpty();
    }

    /** Named by the group, and outside what is read: the rule cannot ask about it, and must say so. */
    @Test
    void g04AMemberThatWasNotObserved() {
        Observed gone = observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH);
        Map<String, java.util.function.Consumer<World>> cases = Map.of(
                "user", w -> w.members.add(List.of(user("away"), group("g"))),
                "computer", w -> w.members.add(List.of(new EntityRef("ad", "ad.computer", "away"), group("g"))),
                "nested group", w -> w.members.add(List.of(group("away"), group("g"))),
                "nested group that is not current", w -> {
                    w.groups.add(new Group(group("away"), "nested", observed("subtree:ou=x", Standing.UNKNOWN, Age.STALE)));
                    w.members.add(List.of(group("away"), group("g")));
                },
                "a type nobody reads", w -> w.members.add(List.of(new EntityRef("ad", "ad.foreign-security-principal", "away"), group("g"))),
                "user that left the subtree", w -> {
                    w.accounts.add(new Account(user("away"), "Login-away", Optional.of(true), definitive(E1), gone));
                    w.members.add(List.of(user("away"), group("g")));
                });
        cases.forEach((name, change) -> {
            World w = withGroup();
            w.groups.add(new Group(group("inner"), "inner", current("subtree:ou=x")));
            w.members.add(List.of(group("inner"), group("g")));
            assertThat(w.evaluate().findings()).as(name).isEmpty();
            change.accept(w);
            Evaluation e = w.evaluate();
            List<Assessment> about = e.assessments().stream().filter(a -> a.rule() == Rule.G04 && a.object().nativeId().equals("away")).toList();
            assertThat(about).as(name).hasSize(1).allMatch(a -> a.outcome() == Outcome.NOT_EVALUABLE && a.related().equals(Optional.of(group("g"))));
            assertThat(about.getFirst().reasons()).as(name).extracting(Reason::code).containsExactly("member-not-observed");
            Finding f = only(e, Rule.G05);
            assertThat(f.object()).as(name).isEqualTo(GovernanceRules.control(Rule.G04, "ad"));
            assertThat(((ControlNotEvaluable) f.detail()).objects()).as(name).isEqualTo(Map.of("member-not-observed", 1));
        });
        // One that is observed, with a doubt, keeps the reasons of its doubt.
        World w = withGroup();
        w.accounts.add(new Account(user("old"), "Login-old", Optional.of(true), definitive(E1), observed("subtree:ou=x", Standing.UNKNOWN, Age.STALE, "evidence-stale")));
        w.members.add(List.of(user("old"), group("g")));
        assertThat(assessment(w.evaluate(), Rule.G04, user("old")).reasons()).extracting(Reason::code).containsExactlyInAnyOrder("evidence-stale", "observation-not-current");
        // The list of a group that is not observed now says nothing about today's members.
        World stale = withGroup();
        stale.groups.set(0, new Group(group("g"), "admins", observed("subtree:ou=x", Standing.UNKNOWN, Age.STALE)));
        stale.members.add(List.of(user("away"), group("g")));
        assertThat(((ControlNotEvaluable) only(stale.evaluate(), Rule.G05).detail()).objects())
                .isEqualTo(Map.of("privileged-group-not-current", 1, "observation-not-current", 1));
        World wrong = withGroup();
        wrong.members.add(List.of(new EntityRef("ad2", "ad.user", "x"), group("g")));
        assertThatIllegalArgumentException().isThrownBy(wrong::evaluate).withMessageContaining("another source");
    }

    /** A member admitted by its identifier: a new account that takes the name does not take the admission. */
    @Test
    void g04AnAdmissionMayNameTheAccountAndNotOnlyItsLoginName() {
        String right = "0f0e0d0c-0b0a-4908-8706-050403020100";
        String other = "1f0e0d0c-0b0a-4908-8706-050403020100";
        World w = withGroup();
        w.accounts.clear();
        w.accounts.add(account(right, true, definitive(E1)));
        w.members.add(List.of(user(right), group("g")));
        w.list("privilegedGroups").clear();
        w.list("privilegedGroups").add(World.map("source", "ad", "name", "admins", "members",
                List.of(World.map("type", "ad.user", "name", "another-name", "id", right))));
        // Also after the account was renamed.
        assertThat(w.evaluate().findings()).isEmpty();
        // Another account, with the name of the admitted one.
        w.accounts.set(0, new Account(user(other), "another-name", Optional.of(true), definitive(E1), current("subtree:ou=x")));
        w.members.clear();
        w.members.add(List.of(user(other), group("g")));
        assertThat(only(w.evaluate(), Rule.G04).object()).isEqualTo(user(other));
        // The identifier of a user admits no computer.
        w.accounts.clear();
        EntityRef machine = new EntityRef("ad", "ad.computer", right);
        w.nonHumans.add(new NonHuman(machine, "", "PC$", false, current("subtree:ou=x")));
        w.members.clear();
        w.members.add(List.of(machine, group("g")));
        assertThat(only(w.evaluate(), Rule.G04).object()).isEqualTo(machine);
    }

    @Test
    void g04ADeclaredGroupThatIsNotSeenIsReported() {
        World w = withGroup();
        w.groups.clear();
        Finding f = only(w.evaluate(), Rule.G05);
        assertThat(((ControlNotEvaluable) f.detail()).objects()).isEqualTo(Map.of("privileged-group-not-current", 1));
        // A deleted group of the same name does not stand for the present one, nor hide it.
        w.groups.add(new Group(group("old"), "admins", observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.STALE)));
        assertThat(only(w.evaluate(), Rule.G05).object()).isEqualTo(GovernanceRules.control(Rule.G04, "ad"));
        w.groups.add(new Group(group("g"), "admins", current("subtree:ou=x")));
        assertThat(findings(w.evaluate(), Rule.G05)).isEmpty();
    }

    // --- The gate: every state of the evidence, for every premise of every rule ----------------------------

    /** Each premise of each rule, in a world where that rule has one finding, and the outcome it is about. */
    private record Premise(String name, Rule rule, EntityRef object, boolean isObject, BiConsumer<World, Observed> set) {
    }

    private static final List<Premise> PREMISES = List.of(
            new Premise("account", Rule.G01, user("bad"), true, (w, o) -> w.accounts.replaceAll(a ->
                    a.ref().equals(user("bad")) ? new Account(a.ref(), a.name(), a.enabled(), a.association(), o) : a)),
            new Premise("person", Rule.G01, user("bad"), false, (w, o) -> w.people.replaceAll(p ->
                    p.ref().equals(E2) ? new Person(E2, p.employment(), o) : p)),
            new Premise("non-human", Rule.G02, serviceAccount("bad"), true, (w, o) -> w.nonHumans.replaceAll(n ->
                    n.ref().equals(serviceAccount("bad")) ? new NonHuman(n.ref(), n.namespace(), n.name(), true, o) : n)),
            new Premise("owner", Rule.G02, serviceAccount("bad"), false, (w, o) -> w.people.replaceAll(p ->
                    p.ref().equals(E2) ? new Person(E2, p.employment(), o) : p)),
            new Premise("binding", Rule.G03, World.binding("bad"), true, (w, o) -> w.bindings.replaceAll(b ->
                    b.ref().equals(World.binding("bad")) ? new Binding(b.ref(), b.namespace(), b.name(), b.roleRef(), 1, b.subjects(), o) : b)),
            new Premise("subject", Rule.G03, World.binding("bad"), false, (w, o) -> w.bindings.replaceAll(b ->
                    b.ref().equals(World.binding("bad")) ? new Binding(b.ref(), b.namespace(), b.name(), b.roleRef(), 1,
                            List.of(new SubjectLink(b.subjects().getFirst().subject(), 1, b.subjects().getFirst().link(), o)), b.observed()) : b)),
            new Premise("member", Rule.G04, user("bad"), true, (w, o) -> w.accounts.replaceAll(a ->
                    a.ref().equals(user("bad")) ? new Account(a.ref(), a.name(), a.enabled(), a.association(), o) : a)),
            new Premise("group", Rule.G04, user("bad"), true, (w, o) -> w.groups.replaceAll(g -> new Group(g.ref(), g.name(), o))));

    /** The world of the matrix, with one violation of each rule; {@code fixed} makes the same objects compliant. */
    private static World matrix(boolean fixed) {
        World w = new World();
        w.accounts.add(account("bad", true, definitive(E2)));
        w.nonHumans.add(robot("bad"));
        w.owner(serviceAccount("bad"), "a", "bad", "E2");
        w.bindings.add(binding("bad", VIEW, sa("x")));
        w.groups.add(new Group(group("g"), "admins", current("subtree:ou=x")));
        w.members.add(List.of(user("bad"), group("g")));
        if (fixed) {
            w.people.replaceAll(p -> new Person(p.ref(), Employment.ACTIVE, p.observed()));
            w.approve("bad", VIEW, sa("x"));
            w.privileged("admins", "login-bad");
        } else {
            w.privileged("admins");
        }
        return w;
    }

    @Test
    void onlyCurrentEvidenceEverGivesAnAnswer() {
        int cells = 0;
        for (Premise p : PREMISES) {
            for (boolean fixed : List.of(false, true)) {
                for (Standing standing : Standing.values()) {
                    for (Age age : Age.values()) {
                        if (standing == Standing.CURRENT && age != Age.FRESH) {
                            continue;
                        }
                        for (boolean covered : List.of(true, false)) {
                            World w = matrix(fixed);
                            String partition = p.object().source().equals("ad") ? "subtree:ou=x" : "namespace:a";
                            if (standing == Standing.NOT_OBSERVED) {
                                // The object went away together with its membership; see g04AMemberThatWasNotObserved for the other case.
                                w.members.clear();
                            }
                            p.set().accept(w, observed(p.isObject() ? partition : "source", standing, age, "some-reason"));
                            if (!covered) {
                                w.coverage.replaceAll(c -> new Coverage(c.source(), c.partition(), c.type(), c.runId(), codes("coverage-partial"), codes()));
                            }
                            Evaluation e = w.evaluate();
                            Outcome expected = standing == Standing.CURRENT ? fixed ? Outcome.COMPLIANT : Outcome.VIOLATION
                                    : standing == Standing.NOT_OBSERVED && p.isObject() && covered ? Outcome.ABSENT : Outcome.NOT_EVALUABLE;
                            String cell = p.name() + (fixed ? " fixed " : " bad ") + standing + " " + age + " covered=" + covered;
                            Assessment a = assessment(e, p.rule(), p.object());
                            assertThat(a.outcome()).as(cell).isEqualTo(expected);
                            assertThat(findings(e, p.rule())).as(cell).hasSize(expected == Outcome.VIOLATION ? 1 : 0);
                            if (expected == Outcome.NOT_EVALUABLE) {
                                assertThat(findings(e, Rule.G05)).as(cell).anyMatch(f -> f.object()
                                        .equals(GovernanceRules.control(p.rule(), p.object().source()))
                                        && !((ControlNotEvaluable) f.detail()).objects().isEmpty());
                            }
                            cells++;
                        }
                    }
                }
            }
        }
        assertThat(cells).isEqualTo(8 * 2 * 13 * 2);
    }

    /** What M3-B stores when a finding closes: the observation that shows the correction, or the reading without the object. */
    @Test
    void whatCanCloseAFindingCarriesItsProof() {
        for (Premise p : PREMISES.stream().filter(Premise::isObject).toList()) {
            World w = matrix(true);
            Assessment compliant = assessment(w.evaluate(), p.rule(), p.object());
            assertThat(compliant.outcome()).isEqualTo(Outcome.COMPLIANT);
            assertThat(compliant.evidence()).as(p.name()).isNotEmpty().anyMatch(e -> e.object().equals(p.object()));
            assertThat(compliant.coverage()).as(p.name()).isNotEmpty().allMatch(c -> c.type().equals(p.object().type()));

            w = matrix(false);
            w.members.clear();
            Observed gone = observed(p.object().source().equals("ad") ? "subtree:ou=x" : "namespace:a", Standing.NOT_OBSERVED, Age.FRESH);
            p.set().accept(w, gone);
            Assessment absent = assessment(w.evaluate(), p.rule(), p.object());
            assertThat(absent.outcome()).isEqualTo(Outcome.ABSENT);
            assertThat(absent.evidence()).as(p.name()).singleElement().matches(e -> e.role().equals("last-seen") && e.observed().equals(gone));
            assertThat(absent.coverage()).as(p.name()).singleElement().matches(Coverage::clean);
        }
        Assessment a = assessment(matrix(true).evaluate(), Rule.G03, World.binding("bad"));
        for (Outcome closing : List.of(Outcome.COMPLIANT, Outcome.ABSENT)) {
            assertThatIllegalArgumentException().isThrownBy(() -> new Assessment(a.key(), a.rule(), a.object(), a.related(), closing, a.reasons(),
                    List.of(), List.of())).withMessageContaining("proof");
        }
    }

    @Test
    void theReasonsOfTheEvidenceReachTheAssessment() {
        Map<Standing, String> expected = Map.of(Standing.QUALIFIED, "observation-not-current", Standing.UNKNOWN, "observation-not-current",
                Standing.OUT_OF_SCOPE, "outside-observed-scope");
        expected.forEach((standing, code) -> {
            World w = matrix(false);
            PREMISES.getFirst().set().accept(w, observed("subtree:ou=x", standing, Age.STALE, "evidence-stale"));
            assertThat(assessment(w.evaluate(), Rule.G01, user("bad")).reasons()).extracting(Reason::code).containsExactlyInAnyOrder(code, "evidence-stale");
        });
        World w = matrix(false);
        w.spoil("ad", "ad.user", false, "coverage-not-fresh");
        PREMISES.getFirst().set().accept(w, observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH));
        assertThat(assessment(w.evaluate(), Rule.G01, user("bad")).reasons()).extracting(Reason::code).containsExactly("absence-not-established");
    }

    @Test
    void anAbsenceNeedsItsOwnPartitionAndType() {
        for (String partition : new String[] {"subtree:ou=other", null}) {
            World w = matrix(false);
            PREMISES.getFirst().set().accept(w, observed(partition, Standing.NOT_OBSERVED, Age.FRESH));
            assertThat(assessment(w.evaluate(), Rule.G01, user("bad")).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        }
        World w = matrix(false);
        PREMISES.getFirst().set().accept(w, observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH));
        w.spoil("ad", "ad.group", true, "coverage-partial");
        assertThat(assessment(w.evaluate(), Rule.G01, user("bad")).outcome()).isEqualTo(Outcome.ABSENT);
        // The same partition and type, clean in another source, says nothing here.
        w.spoil("ad", "ad.user", true, "coverage-partial");
        w.clean("hr", "subtree:ou=x", "ad.user");
        assertThat(assessment(w.evaluate(), Rule.G01, user("bad")).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    // --- G05: coverage ------------------------------------------------------------------------------------

    @Test
    void everyCoverageProblemIsReportedByTheControlsThatDependOnIt() {
        Map<String, List<String>> controls = Map.ofEntries(
                Map.entry("hr/hr.employee", List.of("hrG01", "hrG02")),
                Map.entry("ad/ad.user", List.of("adG01", "adG02", "adG04")),
                Map.entry("ad/ad.computer", List.of("adG02", "adG04")),
                Map.entry("ad/ad.group", List.of("adG04")),
                Map.entry("ad/ad.member-of", List.of("adG04")),
                Map.entry("ad/ad.primary-group", List.of("adG04")),
                Map.entry("k8s/k8s.service-account", List.of("k8sG02")),
                Map.entry("k8s/k8s.role-binding", List.of("k8sG03")),
                Map.entry("k8s/k8s.binding-subject", List.of("k8sG03")),
                Map.entry("k8s/k8s.has-subject", List.of("k8sG03")));
        controls.forEach((entry, expected) -> {
            String source = entry.substring(0, entry.indexOf('/'));
            String type = entry.substring(entry.indexOf('/') + 1);
            for (String how : List.of("blocking", "qualifying", "missing")) {
                World w = asDeclared();
                if (how.equals("missing")) {
                    w.coverage.removeIf(c -> c.source().equals(source) && c.type().equals(type));
                } else {
                    w.spoil(source, type, how.equals("blocking"), "some-problem");
                }
                Evaluation e = w.evaluate();
                assertThat(e.findings()).as(entry + " " + how).allMatch(f -> f.rule() == Rule.G05 && f.severity() == Severity.MEDIUM
                                && f.evidence().isEmpty() && f.acceptance().isEmpty()
                                && ((ControlNotEvaluable) f.detail()).control().name().equals(f.object().nativeId()))
                        .extracting(f -> f.object().source() + f.object().nativeId()).containsExactlyInAnyOrderElementsOf(expected);
                assertThat(e.findings()).allSatisfy(f -> assertThat(((ControlNotEvaluable) f.detail()).coverageProblems()).extracting(Reason::code)
                        .containsExactly(how.equals("missing") ? "coverage-not-reported" : "some-problem"));
            }
        });
    }

    @Test
    void aSourceThatWasNeverReadIsNotClean() {
        World w = new World();
        w.coverage.clear();
        w.people.clear();
        assertThat(w.evaluate().findings()).extracting(f -> f.object().source() + f.object().nativeId())
                .containsExactlyInAnyOrder("adG01", "adG02", "k8sG02", "k8sG03", "hrG01", "hrG02");
    }

    @Test
    void onlyTheControlsOfTheDeclaredSourcesExist() {
        World w = new World();
        w.coverage.removeIf(c -> c.source().equals("ad"));
        w.list("directories").clear();
        assertThat(w.evaluate().assessments()).extracting(a -> a.object().source() + a.object().nativeId())
                .containsExactlyInAnyOrder("k8sG02", "k8sG03", "hrG02");
    }

    @Test
    void coverageOfOtherPartitionsAndTypesDoesNotMatter() {
        World w = asDeclared();
        // Cluster-wide subjects belong to ClusterRoleBindings, which G03 does not look at.
        w.coverage.add(new Coverage("k8s", "cluster", "k8s.binding-subject", null, codes("coverage-failed"), codes()));
        w.coverage.add(new Coverage("ad", "subtree:ou=x", "ad.organizational-unit", null, codes("coverage-failed"), codes()));
        assertThat(w.evaluate().findings()).isEmpty();
        // A second partition of a type that matters does.
        w.coverage.add(new Coverage("k8s", "namespace:b", "k8s.role-binding", World.RUN, codes(), codes()));
        ControlNotEvaluable d = (ControlNotEvaluable) only(w.evaluate(), Rule.G05).detail();
        assertThat(d.coverageProblems()).extracting(Reason::detail).containsExactly("k8s/namespace:b/k8s.binding-subject", "k8s/namespace:b/k8s.has-subject");
    }

    @Test
    void anObjectCountsOncePerReason() {
        World w = new World();
        w.accounts.add(account("a", true, new Facts.Association(Link.UNSETTLED, Optional.empty(),
                java.util.Set.of(new Reason("shared-identifier", "1"), new Reason("shared-identifier", "2")))));
        w.accounts.add(account("b", true, without(Link.UNSETTLED, "shared-identifier")));
        Finding f = only(w.evaluate(), Rule.G05);
        assertThat(((ControlNotEvaluable) f.detail()).objects()).isEqualTo(Map.of("association-not-settled", 2, "shared-identifier", 2));
        assertThat(f.coverage()).extracting(Coverage::source).containsOnly("ad").hasSize(5);
    }

    // --- Keys, conditions, acceptances ----------------------------------------------------------------------

    @Test
    void theKeyIsTheObjectAndTheConditionIsTheDivergence() {
        Finding before = only(with(binding("rb", VIEW, sa("x"))).evaluate(), Rule.G03);
        Binding again = binding("rb", VIEW, sa("x"));
        Observed later = new Observed("namespace:a", Standing.CURRENT, codes("run-outcome-partial"), World.RUN, new UUID(9, 9), World.NOW, Age.FRESH);
        Finding same = only(with(new Binding(again.ref(), "a", "rb", VIEW, 1, again.subjects(), later)).evaluate(), Rule.G03);
        assertThat(same.key()).isEqualTo(before.key());
        assertThat(same.condition()).isEqualTo(before.condition());
        Finding wider = only(with(binding("rb", VIEW, sa("x"), sa("y"))).evaluate(), Rule.G03);
        assertThat(wider.key()).isEqualTo(before.key());
        assertThat(wider.condition()).isNotEqualTo(before.condition());
        Finding role = only(with(binding("rb", new RoleRef("ClusterRole", "view"), sa("x"))).evaluate(), Rule.G03);
        assertThat(role.condition()).isNotEqualTo(before.condition());
        Finding recreated = only(with(binding("rb2", VIEW, sa("x"))).evaluate(), Rule.G03);
        assertThat(recreated.key()).isNotEqualTo(before.key());
        assertThat(before.key().rule()).isEqualTo(Rule.G03);
        // Pinned: a stored key must still be found after an upgrade.
        assertThat(FindingKey.of(Rule.G04, user("u"), group("g")).value()).isEqualTo(PINNED_KEY);
        assertThat(FindingKey.of(Rule.G04, group("g"), user("u"))).isNotEqualTo(FindingKey.of(Rule.G04, user("u"), group("g")));
        assertThat(FindingKey.of(Rule.G04, user("u"), null)).isNotEqualTo(FindingKey.of(Rule.G01, user("u"), null));
    }

    static final String PINNED_KEY = "G04:c9b0ed038261d6f0fe723cc08574c199d9a9b8949c8fa24257c29e5414c0de5b";

    @Test
    void otherConditionsChangeWithTheirDivergence() {
        World a = new World();
        a.nonHumans.add(robot("r"));
        World b = new World();
        b.nonHumans.add(robot("r"));
        b.owner(serviceAccount("r"), "a", "r", "E2");
        assertThat(only(a.evaluate(), Rule.G02).condition()).isNotEqualTo(only(b.evaluate(), Rule.G02).condition());
        World c = new World();
        c.accounts.add(account("u", true, definitive(E2)));
        World d = new World();
        d.people.add(new Person(World.employee("E4"), Employment.TERMINATED, current("source")));
        d.accounts.add(account("u", true, definitive(World.employee("E4"))));
        assertThat(only(c.evaluate(), Rule.G01).condition()).isNotEqualTo(only(d.evaluate(), Rule.G01).condition());
        World e = new World();
        e.spoil("k8s", "k8s.role-binding", true, "one");
        World f = new World();
        f.spoil("k8s", "k8s.role-binding", true, "two");
        assertThat(only(e.evaluate(), Rule.G05).condition()).isNotEqualTo(only(f.evaluate(), Rule.G05).condition());
        World g = new World();
        g.accounts.add(account("u", true, without(Link.UNSETTLED)));
        World h = new World();
        h.accounts.add(account("u", true, without(Link.NO_IDENTIFIER)));
        assertThat(only(g.evaluate(), Rule.G05).condition()).isNotEqualTo(only(h.evaluate(), Rule.G05).condition());
    }

    @Test
    void anAcceptanceCoversOneConditionUntilItExpires() {
        World w = with(binding("rb", VIEW, sa("x")));
        Finding f = only(w.evaluate(), Rule.G03);
        // Expires at the very instant of the evaluation: over. One nanosecond later: still valid.
        w.accept(f, World.NOW.toString());
        assertThat(only(w.evaluate(), Rule.G03).acceptance()).isEmpty();
        w.list("exceptions").clear();
        w.accept(f, World.NOW.plusNanos(1).toString());
        Finding accepted = only(w.evaluate(), Rule.G03);
        assertThat(accepted.acceptance()).hasValueSatisfying(x -> assertThat(x.approvedBy()).isEqualTo("owner"));
        assertThat(accepted.severity()).isEqualTo(Severity.HIGH);
        assertThat(assessment(w.evaluate(), Rule.G03, World.binding("rb")).outcome()).isEqualTo(Outcome.VIOLATION);
        // The binding gets another subject: what was accepted is not what is there.
        w.bindings.set(0, binding("rb", VIEW, sa("x"), sa("y")));
        assertThat(only(w.evaluate(), Rule.G03).acceptance()).isEmpty();
        // Another binding with the same content is another object.
        w.bindings.set(0, binding("rb2", VIEW, sa("x")));
        assertThat(only(w.evaluate(), Rule.G03).acceptance()).isEmpty();
    }

    @Test
    void factsAreTheSameInAnyOrder() {
        World w = matrix(false);
        w.accounts.add(account("other", true, definitive(E1)));
        w.bindings.add(binding("other", VIEW, sa("y"), sa("x")));
        Facts facts = w.facts();
        for (int seed = 0; seed < 20; seed++) {
            assertThat(w.shuffled(seed).facts()).isEqualTo(facts);
        }
    }

    @Test
    void aFindingAboutAnObjectNeedsEvidence() {
        Finding f = only(with(binding("rb", VIEW, sa("x"))).evaluate(), Rule.G03);
        assertThatIllegalArgumentException().isThrownBy(() -> new Finding(f.key(), f.rule(), f.severity(), f.object(), f.detail(),
                f.condition(), List.of(), f.coverage(), f.qualifications(), f.acceptance()));
    }

    // --- Inputs that are defects ------------------------------------------------------------------------------

    @Test
    void aFactOutsideThePerimeterIsRefused() {
        List<java.util.function.Consumer<World>> wrong = List.of(
                w -> w.people.add(new Person(new EntityRef("ad", "hr.employee", "1"), Employment.ACTIVE, current("source"))),
                w -> w.people.add(new Person(new EntityRef("hr", "hr.org-unit", "1"), Employment.ACTIVE, current("source"))),
                w -> w.accounts.add(new Account(new EntityRef("hr", "ad.user", "1"), "x", Optional.of(true), definitive(E1), current("source"))),
                w -> w.accounts.add(new Account(new EntityRef("ad", "ad.computer", "1"), "x", Optional.of(true), definitive(E1), current("source"))),
                w -> w.groups.add(new Group(new EntityRef("k8s", "ad.group", "1"), "x", current("source"))),
                w -> w.bindings.add(new Binding(new EntityRef("ad", "k8s.role-binding", "1"), "a", "x", VIEW, 0, List.of(), current("source"))),
                w -> w.bindings.add(new Binding(new EntityRef("k8s", "k8s.cluster-role-binding", "1"), "", "x", VIEW, 0, List.of(), current("source"))),
                w -> w.nonHumans.add(new NonHuman(new EntityRef("k8s", "ad.user", "1"), "", "x", true, current("source"))),
                w -> w.nonHumans.add(new NonHuman(new EntityRef("ad", "k8s.service-account", "1"), "", "x", true, current("source"))),
                w -> w.nonHumans.add(new NonHuman(new EntityRef("hr", "ad.user", "1"), "", "x", true, current("source"))));
        for (int i = 0; i < wrong.size(); i++) {
            World w = new World();
            wrong.get(i).accept(w);
            assertThatIllegalArgumentException().as("case " + i).isThrownBy(w::evaluate).withMessageContaining("perimeter");
        }
    }

    @Test
    void factsThatContradictThemselvesAreRefused() {
        World twice = with(binding("rb", VIEW));
        twice.bindings.add(binding("rb", VIEW));
        assertThatIllegalArgumentException().isThrownBy(twice::facts);
        World entries = new World();
        entries.clean("ad", "subtree:ou=x", "ad.user");
        assertThatIllegalArgumentException().isThrownBy(entries::facts);
        assertThatIllegalArgumentException().isThrownBy(() -> binding("rb", VIEW, sa("x"), sa("x")));
        assertThatIllegalArgumentException().isThrownBy(() -> observed("p", Standing.CURRENT, Age.STALE));
        assertThatIllegalArgumentException().isThrownBy(() -> new Facts.Association(Link.UNSETTLED, Optional.of(E1), codes()));
        assertThatIllegalArgumentException().isThrownBy(() -> new Facts.Association(Link.DEFINITIVE, Optional.empty(), codes()));
        assertThatIllegalArgumentException().isThrownBy(() -> new Coverage("ad", "p", "t", null, codes(), codes()));
        assertThatIllegalArgumentException().isThrownBy(() -> new SubjectLink(sa("x"), 0, current("p"), current("p")));
        assertThatIllegalArgumentException().isThrownBy(() -> new FindingKey("G00:" + "0".repeat(64)));
        // One account that is also non-human is one observation; only the doubt about what it is may differ.
        Observed seen = current("subtree:ou=x");
        World both = new World();
        both.accounts.add(account("svc", true, definitive(E1)));
        both.nonHumans.add(new NonHuman(user("svc"), "", "Login-svc", true, as(seen, Standing.QUALIFIED, "fact-not-observed")));
        both.facts();
        for (NonHuman other : List.of(new NonHuman(user("svc"), "", "another", true, seen),
                new NonHuman(user("svc"), "", "Login-svc", true, new Observed("subtree:ou=x", Standing.CURRENT, codes(), World.OLD_RUN, seen.observationId(), World.NOW, Age.FRESH)),
                new NonHuman(user("svc"), "", "Login-svc", true, new Observed("subtree:ou=x", Standing.CURRENT, codes(), World.RUN, new UUID(9, 9), World.NOW, Age.FRESH)))) {
            both.nonHumans.set(0, other);
            assertThatIllegalArgumentException().isThrownBy(both::facts).withMessageContaining("two observations");
        }
        // Every kind of fact needs an epoch of its source.
        World w = asDeclared();
        for (String missing : List.of("hr", "ad", "k8s")) {
            java.util.HashMap<String, String> epochs = new java.util.HashMap<>(Map.of("hr", "1", "ad", "1", "k8s", "1"));
            epochs.remove(missing);
            assertThatIllegalArgumentException().isThrownBy(() -> new Facts(World.NOW, "c", epochs, w.people, w.accounts, w.nonHumans, w.loginRoles,
                    w.bindings, w.groups, List.of())).withMessageContaining("epoch");
        }
        assertThatIllegalArgumentException().isThrownBy(() -> new Facts(World.NOW, "c", Map.of(), List.of(), List.of(), List.of(),
                List.of(), List.of(), List.of(), w.coverage)).withMessageContaining("epoch");
    }

    // --- Helpers -----------------------------------------------------------------------------------------------

    private static World asDeclared() {
        World w = withGroup();
        w.nonHumans.add(robot("sa1"));
        w.owner(serviceAccount("sa1"), "a", "sa1", "E1");
        w.bindings.add(binding("rb", VIEW, sa("sa1")));
        w.approve("rb", VIEW, sa("sa1"));
        return w;
    }

    private static World withGroup() {
        World w = new World();
        w.accounts.add(account("u", true, definitive(E1)));
        w.groups.add(new Group(group("g"), "admins", current("subtree:ou=x")));
        w.privileged("admins");
        return w;
    }

    private static World with(Binding b) {
        World w = new World();
        w.bindings.add(b);
        return w;
    }

    private static Finding only(Evaluation e, Rule rule) {
        assertThat(findings(e, rule)).hasSize(1);
        return findings(e, rule).getFirst();
    }

    private static void assertG01(Account a, Outcome outcome, String... reasons) {
        World w = new World();
        w.accounts.add(a);
        Evaluation e = w.evaluate();
        assertThat(findings(e, Rule.G01)).isEmpty();
        assertThat(assessment(e, Rule.G01, a.ref()).outcome()).isEqualTo(outcome);
        assertThat(assessment(e, Rule.G01, a.ref()).reasons()).extracting(Reason::code).containsExactly(reasons);
        // An account without a settled holder names nobody, anywhere in the result.
        assertThat(e.findings().toString()).doesNotContain("hr.employee, nativeId");
    }

    private static void assertG03(Binding b, java.util.function.Consumer<World> declare, BindingProblem problem, Severity severity) {
        World w = with(b);
        declare.accept(w);
        Finding f = only(w.evaluate(), Rule.G03);
        assertThat(((BindingDivergence) f.detail()).problem()).isEqualTo(problem);
        assertThat(((BindingDivergence) f.detail()).approved().isPresent()).isEqualTo(problem != BindingProblem.NOT_APPROVED);
        assertThat(f.severity()).isEqualTo(severity);
    }

    private static void assertSubject(SubjectLink link, int declaredCount, Outcome expected) {
        World w = with(new Binding(World.binding("rb"), "a", "rb", VIEW, declaredCount, new ArrayList<>(List.of(link)), current("namespace:a")));
        w.approve("rb", VIEW, sa("x"));
        assertThat(assessment(w.evaluate(), Rule.G03, World.binding("rb")).outcome()).as(link + " of " + declaredCount).isEqualTo(expected);
    }
}
