package io.identivyr.governance;

import static io.identivyr.governance.World.VIEW;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.sa;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Finding.ApprovedBindingMissing;
import io.identivyr.governance.Finding.BindingDivergence;
import io.identivyr.governance.Finding.BindingProblem;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.GovernanceRules.OpenFinding;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** The clusters whose bindings are all listed (ADR-051 §16): ClusterRoleBindings, and approved bindings that are not there. */
class DesiredClustersTest {

    private static final RoleRef ADMIN = new RoleRef("ClusterRole", "cluster-admin");
    private static final Subject MASTERS = new Subject("Group", "", "system:masters");
    private static final EntityRef CONTROL = GovernanceRules.control(Rule.G03, "k8s");

    /** A cluster that is listed and read whole. {@code approved} are its ClusterRoleBindings. */
    @SafeVarargs
    private static World listed(Map<String, Object>... approved) {
        World w = new World();
        w.clean("k8s", "cluster", "k8s.cluster-role-binding", "k8s.binding-subject", "k8s.has-subject");
        w.declarations.put("desiredClusters", new ArrayList<>(List.of(map("source", "k8s", "clusterRoleBindings", new ArrayList<>(List.of(approved))))));
        return w;
    }

    private static Map<String, Object> approved(String name, RoleRef role, Subject... subjects) {
        List<Object> s = new ArrayList<>();
        for (Subject x : subjects) {
            s.add(map("kind", x.kind(), "namespace", x.namespace(), "name", x.name()));
        }
        return map("name", name, "roleRef", map("kind", role.kind(), "name", role.name()), "subjects", s);
    }

    private static EntityRef wideRef(String id) {
        return new EntityRef("k8s", "k8s.cluster-role-binding", id);
    }

    private static Binding wide(String id, String name, RoleRef role, Observed observed, Subject... subjects) {
        List<SubjectLink> links = new ArrayList<>();
        for (Subject s : subjects) {
            links.add(new SubjectLink(s, 1, observed("cluster", Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope"), current("cluster")));
        }
        return new Binding(wideRef(id), "", name, role, subjects.length, links, observed);
    }

    private static Binding wide(String name, RoleRef role, Subject... subjects) {
        return wide("uid-" + name, name, role, current("cluster"), subjects);
    }

    private static Binding seen(Binding b, Observed observed) {
        return new Binding(b.ref(), b.namespace(), b.name(), b.roleRef(), b.subjectCount(), b.subjects(), observed);
    }

    private static Assessment wideApproval(World w, String name) {
        return World.assessment(w.evaluate(), Rule.G03, GovernanceRules.approval("k8s", "", name));
    }

    private static Assessment approval(World w, String name) {
        return World.assessment(w.evaluate(), Rule.G03, GovernanceRules.approval("k8s", "a", name));
    }

    private static Finding only(World w) {
        List<Finding> all = w.evaluate().findings();
        assertThat(all).hasSize(1);
        return all.getFirst();
    }

    private static Set<String> codes(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toSet());
    }

    // --- ClusterRoleBindings ------------------------------------------------------------------------------

    @Test
    void clusterAdminGivenToAServiceAccountIsAFinding() {
        World w = listed();
        Binding b = wide("ops", ADMIN, sa("x"));
        w.bindings.add(b);
        Finding f = only(w);
        assertThat(f.object()).isEqualTo(b.ref());
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.detail()).isEqualTo(new BindingDivergence(BindingProblem.NOT_APPROVED, b, Optional.empty()));
        assertThat(f.evidence()).extracting(Evidence::role).containsExactly("binding", "subject");
        assertThat(f.coverage()).extracting(Coverage::type).containsExactly("k8s.cluster-role-binding");
    }

    @Test
    void everyKindOfDivergence() {
        Map<BindingProblem, Binding> cases = Map.of(BindingProblem.ROLE_DIFFERS, wide("b", new RoleRef("ClusterRole", "view"), MASTERS),
                BindingProblem.SUBJECT_ADDED, wide("b", ADMIN, MASTERS, sa("x")), BindingProblem.SUBJECT_MISSING, wide("b", ADMIN));
        cases.forEach((problem, b) -> {
            World w = listed(approved("b", ADMIN, MASTERS));
            w.bindings.add(b);
            Finding f = only(w);
            assertThat(((BindingDivergence) f.detail()).problem()).isEqualTo(problem);
            assertThat(f.severity()).isEqualTo(problem == BindingProblem.SUBJECT_MISSING ? Severity.LOW : Severity.HIGH);
            // One finding about one binding, and nothing about it among the compliant.
            assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
            assertThat(codes(wideApproval(w, "b"))).containsExactly("judged-as-observed");
            assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G03 && a.outcome() == Outcome.COMPLIANT);
        });
    }

    @Test
    void aNameOfTheSystemExcusesNothing() {
        World w = listed(approved("cluster-admin", ADMIN, MASTERS));
        w.bindings.add(wide("cluster-admin", ADMIN, MASTERS));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(World.assessment(w.evaluate(), Rule.G03, wideRef("uid-cluster-admin")).outcome()).isEqualTo(Outcome.COMPLIANT);
        w.bindings.add(wide("system:basic-user", ADMIN, sa("x")));
        assertThat(((BindingDivergence) only(w).detail()).problem()).isEqualTo(BindingProblem.NOT_APPROVED);
        // The approved name, taken by somebody else.
        w.bindings.clear();
        w.bindings.add(wide("cluster-admin", ADMIN, MASTERS, sa("x")));
        assertThat(((BindingDivergence) only(w).detail()).problem()).isEqualTo(BindingProblem.SUBJECT_ADDED);
    }

    @Test
    void aBindingOfOneKindDoesNotApproveTheOther() {
        World w = listed(approved("b", ADMIN, sa("x")));
        w.bindings.add(World.binding("b", ADMIN, sa("x")));
        Evaluation e = w.evaluate();
        assertThat(findings(e, Rule.G03)).extracting(Finding::object).containsExactlyInAnyOrder(World.binding("b"),
                GovernanceRules.approval("k8s", "", "b"));
        // And the other way round.
        World other = listed();
        other.approve("b", ADMIN, sa("x"));
        other.bindings.add(wide("b", ADMIN, sa("x")));
        assertThat(findings(other.evaluate(), Rule.G03)).extracting(Finding::object).containsExactlyInAnyOrder(wideRef("uid-b"),
                GovernanceRules.approval("k8s", "a", "b"));
    }

    @Test
    void withoutAListAClusterRoleBindingIsNotAFact() {
        World w = new World();
        w.bindings.add(wide("ops", ADMIN, sa("x")));
        assertThatIllegalArgumentException().isThrownBy(w::evaluate).withMessageContaining("perimeter");
    }

    @Test
    void theChosenSeverityAndTheDisabledRuleHoldHereToo() {
        World w = listed(approved("gone", ADMIN, MASTERS));
        w.bindings.add(wide("ops", ADMIN, sa("x")));
        w.rule(Rule.G03, true, Severity.MEDIUM);
        assertThat(w.evaluate().findings()).extracting(f -> f.object().nativeId(), Finding::severity).containsExactlyInAnyOrder(
                org.assertj.core.groups.Tuple.tuple("uid-ops", Severity.MEDIUM), org.assertj.core.groups.Tuple.tuple("gone", Severity.LOW));
        w.declarations.remove("rules");
        List<Open> open = w.evaluate().findings().stream().map(Open::of).toList();
        w.rule(Rule.G03, false, null);
        Evaluation off = w.evaluate();
        assertThat(off.findings()).isEmpty();
        assertThat(off.assessments()).noneMatch(a -> a.rule() == Rule.G03);
        assertThat(World.assessment(off, Rule.G05, CONTROL).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(Comparison.compare(World.NOW, open, off)).extracting(Comparison.Transition::change).containsOnly(Change.NOT_VERIFIABLE).hasSize(2);
    }

    // --- Approved, and not there --------------------------------------------------------------------------

    @Test
    void anApprovedBindingThatIsNotThere() {
        World w = listed(approved("gone", ADMIN, MASTERS));
        w.approve("rb", VIEW, sa("x"));
        Evaluation e = w.evaluate();
        assertThat(e.findings()).extracting(Finding::object).containsExactlyInAnyOrder(
                new EntityRef("k8s", "governance.approved-cluster-role-binding", "gone"),
                new EntityRef("k8s", "governance.approved-role-binding", "a/rb"));
        for (Finding f : e.findings()) {
            assertThat(f.rule()).isEqualTo(Rule.G03);
            assertThat(f.severity()).isEqualTo(Severity.LOW);
            assertThat(f.evidence()).as("nobody ever saw it").isEmpty();
            boolean cluster = f.object().nativeId().equals("gone");
            assertThat(f.coverage()).as("the one reading that would have it").containsExactly(new Coverage("k8s", cluster ? "cluster" : "namespace:a",
                    cluster ? "k8s.cluster-role-binding" : "k8s.role-binding", World.RUN, Set.of(), Set.of()));
            ApprovedBindingMissing d = (ApprovedBindingMissing) f.detail();
            assertThat(List.of(d.type(), d.namespace(), d.name())).isEqualTo(cluster ? List.of("k8s.cluster-role-binding", "", "gone")
                    : List.of("k8s.role-binding", "a", "rb"));
            assertThat(d.approved().roleRef()).isEqualTo(cluster ? ADMIN : VIEW);
            assertThat(d.approved().subjects()).containsExactly(cluster ? MASTERS : sa("x"));
        }
        assertThat(World.assessment(e, Rule.G05, CONTROL).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    void withoutTheListAMissingRoleBindingIsNotReported() {
        World w = new World();
        w.approve("rb", VIEW, sa("x"));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G03);
        // Nor of a cluster that the part does not list.
        w.declarations.put("desiredClusters", new ArrayList<>());
        assertThat(w.evaluate().findings()).isEmpty();
    }

    @Test
    void eachClusterIsListedOnItsOwn() {
        World w = listed(approved("gone", ADMIN, MASTERS));
        w.approve("rb", VIEW, sa("x"));
        w.declarations.put("clusters", new ArrayList<>(List.of("k8s", "k8s-2")));
        w.clean("k8s-2", "cluster", "k8s.cluster-role-binding", "k8s.binding-subject", "k8s.has-subject");
        w.clean("k8s-2", "namespace:a", "k8s.service-account", "k8s.role-binding", "k8s.binding-subject", "k8s.has-subject");
        w.list("roleBindings").add(map("source", "k8s-2", "namespace", "a", "name", "rb2", "roleRef", map("kind", VIEW.kind(), "name", VIEW.name()),
                "subjects", new ArrayList<>()));
        EntityRef wide = GovernanceRules.approval("k8s", "", "gone");
        EntityRef narrow = GovernanceRules.approval("k8s", "a", "rb");
        assertThat(w.evaluate().findings()).extracting(Finding::object).containsExactlyInAnyOrder(wide, narrow);
        w.list("desiredClusters").add(map("source", "k8s-2", "clusterRoleBindings", new ArrayList<>(List.of(approved("gone", ADMIN, MASTERS)))));
        assertThat(w.evaluate().findings()).extracting(Finding::object).containsExactlyInAnyOrder(wide, narrow,
                GovernanceRules.approval("k8s-2", "", "gone"), GovernanceRules.approval("k8s-2", "a", "rb2"));
        assertThat(w.evaluate().findings()).allSatisfy(f -> assertThat(f.coverage()).hasSize(1)
                .allMatch(c -> c.source().equals(f.object().source())));
        // A binding without a name in one cluster says nothing about the other.
        w.bindings.add(new Binding(new EntityRef("k8s-2", "k8s.cluster-role-binding", "uid"), "", "", ADMIN, 0, List.of(),
                observed("cluster", Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
        assertThat(findings(w.evaluate(), Rule.G03)).extracting(Finding::object).containsExactlyInAnyOrder(wide, narrow,
                GovernanceRules.approval("k8s-2", "a", "rb2"));
    }

    @Test
    void theLastObservationIsNamedAndChangesNeitherKeyNorCondition() {
        World w = listed(approved("gone", ADMIN, MASTERS));
        Finding never = only(w);
        Observed old = new Observed("cluster", Standing.NOT_OBSERVED, Set.of(), World.OLD_RUN, new UUID(1, 5), World.NOW.minusSeconds(900), Age.STALE);
        Observed older = new Observed("cluster", Standing.NOT_OBSERVED, Set.of(), World.OLD_RUN, new UUID(1, 4), World.NOW.minusSeconds(999), Age.STALE);
        w.bindings.add(wide("uid-1", "gone", ADMIN, older, MASTERS));
        w.bindings.add(wide("uid-2", "gone", ADMIN, old, MASTERS));
        Finding f = only(w);
        assertThat(f.key()).isEqualTo(never.key());
        assertThat(f.condition()).isEqualTo(never.condition());
        assertThat(f.evidence()).containsExactly(Evidence.of("last-seen", wideRef("uid-2"), old, Map.of()));
        // Pinned: a stored key must still be found after an upgrade.
        assertThat(f.key().value()).isEqualTo("G03:7316b882b1e709630f83f0d5ae09596f9c9e88649fa54b30d607049536dc6956");
        assertThat(FindingKey.of(Rule.G03, GovernanceRules.approval("k8s", "a", "rb"), null).value()).isEqualTo("G03:ce574647782c049b26039c85d238bfaf036b96e9dbc4263a4f9d2133b56e7033");
        // Another approval under the same name is another condition.
        w.declarations.put("desiredClusters", List.of(map("source", "k8s", "clusterRoleBindings", List.of(approved("gone", ADMIN, sa("x"))))));
        assertThat(only(w).key()).isEqualTo(never.key());
        assertThat(only(w).condition()).isNotEqualTo(never.condition());
        w.declarations.put("desiredClusters", List.of(map("source", "k8s", "clusterRoleBindings",
                List.of(approved("gone", new RoleRef("ClusterRole", "view"), MASTERS)))));
        assertThat(only(w).condition()).isNotEqualTo(never.condition());
    }

    @Test
    void aBindingThatComesBackAsApprovedClosesItWithItsProof() {
        World w = listed(approved("b", ADMIN, MASTERS));
        List<Open> open = List.of(Open.of(only(w)));
        w.bindings.add(wide("uid-new", "b", ADMIN, current("cluster"), MASTERS));
        Assessment back = wideApproval(w, "b");
        assertThat(back.outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(codes(back)).containsExactly("as-approved");
        assertThat(back.evidence().getFirst().object()).isEqualTo(wideRef("uid-new"));
        assertThat(back.coverage()).hasSize(1);
        assertThat(Comparison.compare(World.NOW, open, w.evaluate())).extracting(Comparison.Transition::change).containsExactly(Change.CLOSED_COMPLIANT);
        // Back, and different: the finding about the binding opens, and the approved one is still not there.
        w.bindings.set(0, wide("uid-new", "b", ADMIN, current("cluster"), sa("x")));
        assertThat(Comparison.compare(World.NOW, open, w.evaluate())).extracting(Comparison.Transition::change)
                .containsExactlyInAnyOrder(Change.NEW, Change.NOT_VERIFIABLE);
        // Without every subject nobody can say.
        w.bindings.set(0, new Binding(wideRef("uid-new"), "", "b", ADMIN, 2, w.bindings.getFirst().subjects(), current("cluster")));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(codes(wideApproval(w, "b"))).containsExactly("subjects-not-all-observed");
    }

    @Test
    void aBindingCreatedAgainIsThere() {
        World w = listed(approved("b", ADMIN, MASTERS));
        w.bindings.add(wide("uid-old", "b", ADMIN, observed("cluster", Standing.NOT_OBSERVED, Age.STALE), MASTERS));
        w.bindings.add(wide("uid-new", "b", ADMIN, current("cluster"), MASTERS));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.COMPLIANT);
        // Two at once, which Kubernetes does not admit: the proof names both.
        w.bindings.set(0, wide("uid-old", "b", ADMIN, current("cluster"), MASTERS));
        assertThat(wideApproval(w, "b").evidence()).extracting(Evidence::object).contains(wideRef("uid-old"), wideRef("uid-new"));
        // The old one is in doubt, and the new one differs: that is known.
        w.bindings.set(0, wide("uid-old", "b", ADMIN, observed("cluster", Standing.QUALIFIED, Age.FRESH, "fact-not-observed"), MASTERS));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        w.bindings.set(1, wide("uid-new", "b", ADMIN, current("cluster"), MASTERS, sa("x")));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
    }

    @Test
    void onlyACompleteAndCurrentReadingShowsThatItIsNotThere() {
        for (boolean blocking : List.of(true, false)) {
            World w = listed(approved("b", ADMIN, MASTERS));
            w.approve("rb", VIEW, sa("x"));
            w.spoil("k8s", "k8s.cluster-role-binding", blocking, "some-problem");
            assertThat(codes(wideApproval(w, "b"))).containsExactlyInAnyOrder("absence-not-established", "some-problem");
            assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(approval(w, "rb").outcome()).as("its own partition is clean").isEqualTo(Outcome.VIOLATION);
        }
        World w = listed(approved("b", ADMIN, MASTERS));
        w.coverage.removeIf(c -> c.partition().equals("cluster"));
        assertThat(codes(wideApproval(w, "b"))).containsExactly("coverage-not-reported");
        for (Standing doubt : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            World x = listed(approved("b", ADMIN, MASTERS));
            x.bindings.add(wide("uid", "b", ADMIN, observed("cluster", doubt, Age.STALE, "evidence-stale"), MASTERS));
            assertThat(wideApproval(x, "b").outcome()).as(doubt.name()).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(codes(wideApproval(x, "b"))).contains("evidence-stale");
        }
    }

    @Test
    void aBindingWithoutANameCouldBeTheOne() {
        Observed doubt = observed("cluster", Standing.QUALIFIED, Age.FRESH, "fact-not-observed");
        World w = listed(approved("b", ADMIN, MASTERS), approved("here", ADMIN, MASTERS));
        w.approve("rb", VIEW, sa("x"));
        w.bindings.add(wide("here", ADMIN, MASTERS));
        w.bindings.add(wide("uid", "", ADMIN, doubt, MASTERS));
        assertThat(codes(wideApproval(w, "b"))).containsExactly("binding-name-not-observed");
        assertThat(wideApproval(w, "here").outcome()).as("found by its name").isEqualTo(Outcome.COMPLIANT);
        assertThat(approval(w, "rb").outcome()).as("another partition").isEqualTo(Outcome.VIOLATION);
        // Of the same type, in another namespace.
        w.clean("k8s", "namespace:b", "k8s.role-binding", "k8s.binding-subject", "k8s.has-subject");
        w.bindings.add(new Binding(World.binding("elsewhere"), "b", "", VIEW, 0, List.of(),
                observed("namespace:b", Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
        assertThat(approval(w, "rb").outcome()).isEqualTo(Outcome.VIOLATION);
        w.bindings.removeLast();
        // One that a complete reading no longer has is not there, whatever its name was.
        w.bindings.set(1, wide("uid", "", ADMIN, observed("cluster", Standing.NOT_OBSERVED, Age.STALE), MASTERS));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.VIOLATION);
        // Its partition is not known: it could be any. A RoleBinding without its namespace is no ClusterRoleBinding either.
        w.bindings.set(1, wide("uid", "", ADMIN, observed(null, Standing.QUALIFIED, Age.FRESH, "fact-not-observed"), MASTERS));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(approval(w, "rb").outcome()).as("the other type").isEqualTo(Outcome.VIOLATION);
        w.bindings.set(1, seen(new Binding(World.binding("uid"), "", "b", ADMIN, 0, List.of(), current("namespace:a")),
                observed("namespace:a", Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
        assertThat(wideApproval(w, "b").outcome()).isEqualTo(Outcome.VIOLATION);
        assertThat(approval(w, "rb").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    void anExceptionCoversTheAbsenceUntilItExpires() {
        World w = listed(approved("b", ADMIN, MASTERS));
        Finding f = only(w);
        w.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(only(w).acceptance()).isPresent();
        w.list("exceptions").clear();
        w.accept(f, World.NOW.toString());
        assertThat(only(w).acceptance()).as("over").isEmpty();
    }

    @Test
    void aFindingAboutAnAbsenceNeedsTheReadingThatShowsIt() {
        Finding f = only(listed(approved("b", ADMIN, MASTERS)));
        Coverage bad = new Coverage("k8s", "cluster", "k8s.cluster-role-binding", World.RUN, Set.of(), World.codes("coverage-not-fresh"));
        for (List<Coverage> weak : List.of(List.<Coverage>of(), List.of(bad), List.of(f.coverage().getFirst(), bad))) {
            assertThatIllegalArgumentException().isThrownBy(() -> new Finding(f.key(), f.rule(), f.severity(), f.object(), f.detail(), f.condition(),
                    f.evidence(), weak, f.qualifications(), f.acceptance())).withMessageContaining("reading");
        }
    }

    // --- An approval that is withdrawn ------------------------------------------------------------------------

    @Test
    void withdrawingTheApprovalClosesTheFinding() {
        World w = listed(approved("b", ADMIN, MASTERS));
        w.approve("rb", VIEW, sa("x"));
        Evaluation before = w.evaluate();
        List<OpenFinding> open = before.findings().stream().map(f -> new OpenFinding(f.key(), f.object())).toList();
        List<Open> stored = before.findings().stream().map(Open::of).toList();
        assertThat(withdrawn(w, open)).as("nothing was withdrawn").isEqualTo(before);

        w.list("roleBindings").clear();
        w.declarations.put("desiredClusters", List.of(map("source", "k8s", "clusterRoleBindings", List.of())));
        // Another finding is open meanwhile, and stays.
        w.bindings.add(wide("ops", ADMIN, sa("x")));
        Evaluation with = withdrawn(w, open);
        assertThat(with.findings()).isEqualTo(w.evaluate().findings()).extracting(Finding::object).containsExactly(wideRef("uid-ops"));
        assertThat(with.assessments()).containsAll(w.evaluate().assessments()).hasSize(w.evaluate().assessments().size() + 2);
        w.bindings.clear();
        Evaluation now = withdrawn(w, open);
        assertThat(now.assessments()).isSortedAccordingTo(java.util.Comparator.comparing(Assessment::key));
        assertThat(now.assessments().stream().filter(a -> a.rule() == Rule.G03)).hasSize(2).allSatisfy(a -> {
            assertThat(a.outcome()).isEqualTo(Outcome.ABSENT);
            assertThat(codes(a)).containsExactly("approval-withdrawn");
        });
        assertThat(Comparison.compare(World.NOW, stored, now)).extracting(Comparison.Transition::change).containsOnly(Change.CLOSED_ABSENT).hasSize(2);

        // Not looking is no answer: the rule is off, or the cluster is no longer listed.
        w.rule(Rule.G03, false, null);
        assertThat(withdrawn(w, open)).isEqualTo(w.evaluate());
        w.declarations.remove("rules");
        w.declarations.remove("desiredClusters");
        Evaluation as = w.evaluate();
        assertThat(GovernanceRules.withWithdrawn(Declarations.decode(w.declarations), as, open)).as("untouched, so it is stored as it always was").isSameAs(as);
    }

    @Test
    void onlyAnApprovalIsWithdrawn() {
        World w = listed();
        w.bindings.add(World.binding("rb", VIEW, sa("x")));
        List<OpenFinding> open = w.evaluate().findings().stream().map(f -> new OpenFinding(f.key(), f.object())).toList();
        assertThat(open).hasSize(1);
        w.bindings.clear();
        assertThat(withdrawn(w, open)).as("a binding that vanished without a trace").isEqualTo(w.evaluate());
        EntityRef odd = GovernanceRules.approval("k8s", "", "b");
        assertThat(withdrawn(w, List.of(new OpenFinding(FindingKey.of(Rule.G02, odd, null), odd)))).isEqualTo(w.evaluate());
        // The only absence without an observation or a reading.
        FindingKey key = FindingKey.of(Rule.G03, odd, null);
        assertThatIllegalArgumentException().isThrownBy(() -> new Assessment(key, Rule.G03, odd, Optional.empty(), Outcome.COMPLIANT,
                Set.of(Reason.of("approval-withdrawn")), List.of(), List.of()));
        assertThatIllegalArgumentException().isThrownBy(() -> new Assessment(key, Rule.G03, odd, Optional.empty(), Outcome.ABSENT,
                Set.of(Reason.of("not-in-complete-reading")), List.of(), List.of()));
    }

    private static Evaluation withdrawn(World w, List<OpenFinding> open) {
        return GovernanceRules.withWithdrawn(Declarations.decode(w.declarations), w.evaluate(), open);
    }

    // --- The control ------------------------------------------------------------------------------------------

    @Test
    void theControlDependsOnBothKinds() {
        for (String type : List.of("k8s.cluster-role-binding", "k8s.binding-subject", "k8s.has-subject", "k8s.role-binding")) {
            for (String how : List.of("blocking", "qualifying", "missing")) {
                World w = listed();
                if (how.equals("missing")) {
                    w.coverage.removeIf(c -> c.type().equals(type) && c.partition().equals(type.equals("k8s.role-binding") ? "namespace:a" : "cluster"));
                } else {
                    w.spoil("k8s", type, how.equals("blocking"), "some-problem");
                }
                Finding f = only(w);
                assertThat(f.object()).as(type + " " + how).isEqualTo(CONTROL);
                assertThat(((ControlNotEvaluable) f.detail()).coverageProblems()).extracting(Reason::code)
                        .containsExactly(how.equals("missing") ? "coverage-not-reported" : "some-problem");
            }
        }
    }

    @Test
    void oneApprovalInANamespaceThatNobodyReadsBlindsTheControl() {
        World w = listed();
        w.list("roleBindings").add(map("source", "k8s", "namespace", "deleted", "name", "rb", "roleRef", map("kind", "Role", "name", "view"),
                "subjects", List.of()));
        Finding f = only(w);
        assertThat(f.object()).isEqualTo(CONTROL);
        assertThat(((ControlNotEvaluable) f.detail()).objects()).isEqualTo(Map.of("coverage-not-reported", 1));
        // The remedy: the approval goes with the namespace.
        w.list("roleBindings").clear();
        assertThat(w.evaluate().findings()).isEmpty();
    }

    // --- The document -------------------------------------------------------------------------------------------

    @Test
    void whatTheDocumentMayNotSay() {
        refused("outside-perimeter", "$.desiredClusters[0].source".replace(".source", ""), cluster("ad", List.of()));
        refused("missing-key", "$.desiredClusters[0].clusterRoleBindings", map("source", "k8s"));
        refused("unknown-key", "$.desiredClusters[0]", map("source", "k8s", "clusterRoleBindings", List.of(), "complete", true));
        String at = "$.desiredClusters[0].clusterRoleBindings[0]";
        refused("unknown-value", at + ".roleRef.kind", cluster("k8s", List.of(approved("b", VIEW))));
        refused("invalid-name", at + ".name", cluster("k8s", List.of(approved("a/b", ADMIN))));
        refused("duplicate", at + ".subjects[1]", cluster("k8s", List.of(approved("b", ADMIN, sa("x"), sa("x")))));
        refused("duplicate", "$.desiredClusters[0].clusterRoleBindings[1]", cluster("k8s", List.of(approved("b", ADMIN), approved("b", ADMIN, sa("x")))));
        refused("duplicate", "$.desiredClusters[1]", cluster("k8s", List.of()), cluster("k8s", List.of()));
        Map<String, Object> namespaced = approved("b", ADMIN);
        namespaced.put("namespace", "a");
        refused("unknown-key", at, cluster("k8s", List.of(namespaced)));
        World w = new World();
        w.declarations.put("desiredClusters", "k8s");
        refused(w, "not-a-list", "$.desiredClusters");
    }

    @Test
    void aSlashIsRefusedOnlyWhereItWouldConfuseTwoApprovals() {
        World w = new World();
        w.approve("x/y", VIEW, sa("x"));
        assertThat(w.evaluate().findings()).as("as it always was").isEmpty();
        w.declarations.put("desiredClusters", List.of(cluster("k8s", List.of())));
        refused(w, "invalid-name", "$.roleBindings[0].name");
        w.list("roleBindings").clear();
        w.list("roleBindings").add(map("source", "k8s", "namespace", "a/x", "name", "y", "roleRef", map("kind", "Role", "name", "view"), "subjects", List.of()));
        refused(w, "invalid-name", "$.roleBindings[0].namespace");
    }

    @Test
    void theNewPartIsInTheDigest() {
        World w = new World();
        String without = Declarations.decode(w.declarations).digest();
        w.declarations.put("desiredClusters", List.of());
        String empty = Declarations.decode(w.declarations).digest();
        w.declarations.put("desiredClusters", List.of(cluster("k8s", List.of())));
        String listed = Declarations.decode(w.declarations).digest();
        assertThat(Set.of(without, empty, listed)).hasSize(3);
        assertThat(Declarations.decode(w.declarations).desiredClusters()).containsExactly("k8s");
    }

    private static Map<String, Object> cluster(String source, List<Map<String, Object>> bindings) {
        return map("source", source, "clusterRoleBindings", bindings);
    }

    @SafeVarargs
    private static void refused(String code, String path, Map<String, Object>... clusters) {
        World w = new World();
        w.declarations.put("desiredClusters", List.of(clusters));
        refused(w, code, path);
    }

    private static void refused(World w, String code, String path) {
        assertThatExceptionOfType(InvalidDeclarationsException.class).isThrownBy(w::evaluate).withMessageContaining(code).withMessageContaining(path);
    }

    // --- Generated clusters ---------------------------------------------------------------------------------------

    private record Content(RoleRef role, Set<Integer> subjects) {
        static Content some(Random r) {
            Set<Integer> s = new TreeSet<>();
            for (int i = 0; i < 2; i++) {
                if (r.nextBoolean()) {
                    s.add(i);
                }
            }
            return new Content(r.nextBoolean() ? ADMIN : new RoleRef("ClusterRole", "view"), s);
        }

        Subject[] names() {
            return subjects.stream().map(i -> sa("s" + i)).toArray(Subject[]::new);
        }
    }

    /**
     * Clusters with a known truth, seen whole or through a damaged reading. The expected answer is computed here from the truth:
     * the rules may say that they cannot tell, and never something else.
     */
    @Test
    void neverAnAnswerAgainstTheTruth() {
        Map<Outcome, Integer> seen = new EnumMap<>(Outcome.class);
        for (int seed = 0; seed < 6000; seed++) {
            Random r = new Random(seed);
            int damage = seed % 3 == 0 ? 0 : 2 + r.nextInt(8);
            World w = listed();
            List<Map<String, Object>> list = new ArrayList<>();
            Map<EntityRef, Outcome> truth = new java.util.HashMap<>();
            for (int i = 0; i < 8; i++) {
                boolean cluster = i % 2 == 0;
                String partition = cluster ? "cluster" : "namespace:a";
                String type = cluster ? "k8s.cluster-role-binding" : "k8s.role-binding";
                Content there = r.nextInt(3) == 0 ? null : Content.some(r);
                Content wanted = r.nextInt(4) == 0 ? null : there != null && r.nextBoolean() ? there : Content.some(r);
                String name = "n" + i;
                if (wanted != null) {
                    if (cluster) {
                        list.add(approved(name, wanted.role(), wanted.names()));
                    } else {
                        w.approve(name, wanted.role(), wanted.names());
                    }
                    truth.put(GovernanceRules.approval("k8s", cluster ? "" : "a", name),
                            there == null ? Outcome.VIOLATION : there.equals(wanted) ? Outcome.COMPLIANT : Outcome.NOT_APPLICABLE);
                }
                if (r.nextInt(3) == 0) {
                    // One of the same name that was deleted before.
                    w.bindings.add(bound(type, partition, "old" + i, name, Content.some(r), observed(partition, Standing.NOT_OBSERVED, Age.STALE)));
                }
                if (there != null) {
                    truth.put(new EntityRef("k8s", type, "uid" + i), there.equals(wanted) ? Outcome.COMPLIANT : Outcome.VIOLATION);
                    int fate = damage > 0 && r.nextInt(damage) == 0 ? r.nextInt(4) : -1;
                    switch (fate) {
                        // Not seen at all, or not any more: the reading that missed it says that it is not whole.
                        case 0 -> w.spoil("k8s", type, r.nextBoolean(), "coverage-partial");
                        case 1 -> {
                            w.spoil("k8s", type, r.nextBoolean(), "coverage-partial");
                            w.bindings.add(bound(type, partition, "uid" + i, name, Content.some(r), observed(partition, Standing.NOT_OBSERVED, Age.STALE)));
                        }
                        // Seen without its name, or long ago.
                        case 2 -> w.bindings.add(bound(type, partition, "uid" + i, "", there, observed(partition, Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
                        case 3 -> w.bindings.add(bound(type, partition, "uid" + i, name, Content.some(r), observed(partition, Standing.UNKNOWN, Age.STALE)));
                        default -> w.bindings.add(bound(type, partition, "uid" + i, name, there, current(partition)));
                    }
                }
            }
            w.declarations.put("desiredClusters", List.of(cluster("k8s", list)));
            Evaluation e = w.shuffled(r.nextLong()).evaluate();
            Map<EntityRef, Outcome> got = e.assessments().stream().filter(a -> a.rule() == Rule.G03)
                    .collect(Collectors.toMap(Assessment::object, Assessment::outcome));
            assertThat(got.keySet()).as("seed " + seed).containsAll(truth.keySet().stream().filter(o -> o.type().startsWith("governance.")).toList());
            for (Map.Entry<EntityRef, Outcome> a : got.entrySet()) {
                seen.merge(a.getValue(), 1, Integer::sum);
                if (a.getKey().nativeId().startsWith("old") || damage > 0 && a.getValue() == Outcome.NOT_EVALUABLE) {
                    continue;
                }
                assertThat(a.getValue()).as("seed " + seed + " " + a.getKey()).isEqualTo(truth.get(a.getKey()));
            }
            assertThat(e.findings()).filteredOn(f -> f.rule() == Rule.G03).extracting(Finding::key).doesNotHaveDuplicates()
                    .hasSize((int) got.values().stream().filter(o -> o == Outcome.VIOLATION).count());
            assertThat(w.shuffled(~seed).evaluate()).as("seed " + seed).isEqualTo(e);
        }
        assertThat(seen.keySet()).containsExactlyInAnyOrder(Outcome.values());
        assertThat(seen.values()).allMatch(n -> n > 1000);
    }

    private static Binding bound(String type, String partition, String uid, String name, Content c, Observed o) {
        List<SubjectLink> links = new ArrayList<>();
        for (Subject s : c.names()) {
            links.add(new SubjectLink(s, 1, observed(partition, Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope"), current(partition)));
        }
        return new Binding(new EntityRef("k8s", type, uid), type.equals("k8s.role-binding") ? "a" : "", name, c.role(), links.size(), links, o);
    }
}
