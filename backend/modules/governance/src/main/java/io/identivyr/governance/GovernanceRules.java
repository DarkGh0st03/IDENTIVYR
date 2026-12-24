package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Finding.BindingProblem;
import io.identivyr.governance.Finding.Detail;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The rules G01 to G05 (ADR-051 §4) as one pure function of the declarations and the facts.
 *
 * <p>Every rule goes through the same gate: an object that is not observed now is never judged. What cannot be
 * judged is counted by G05, per control and source, together with the coverage the control depends on, so that a
 * source that was never read cannot look clean because it has no objects.
 */
public final class GovernanceRules {

    /** Changes when the same facts and declarations may give another answer. */
    public static final String VERSION = "governance-rules/1";

    /**
     * The reservations under which a subject still belongs to its binding. The connector takes both from one list, at
     * one resource version, but Kubernetes coverage is claimed entry by entry (ADR-042 §8), so the projection always
     * calls their link a join of two readings. An allow-list: any other reservation excludes the subject.
     */
    private static final Set<String> ONE_LIST = Set.of("cross-consistency-scope", "run-outcome-partial");

    /** Why nothing is said about the objects of a rule that the declarations disable: no answer, so nothing closes. */
    public static final String DISABLED = "rule-disabled";

    private final Declarations declared;
    private final Facts facts;
    private final Optional<Memberships> memberships;
    private final Map<EntityRef, Person> people = new HashMap<>();
    private final List<Assessment> assessments = new ArrayList<>();
    private final List<Finding> findings = new ArrayList<>();

    private GovernanceRules(Declarations declared, Facts facts, Optional<Memberships> memberships) {
        this.declared = declared;
        this.facts = facts;
        this.memberships = memberships;
        facts.people().forEach(p -> people.put(p.ref(), p));
    }

    /**
     * Evaluates every rule.
     *
     * @param memberships the directory evaluator; without it G04 is not evaluable, and says so
     * @throws IllegalArgumentException if a fact comes from a source that has another role, or none, in the declarations
     */
    public static Evaluation evaluate(Declarations declared, Facts facts, Optional<Memberships> memberships) {
        return new GovernanceRules(declared, facts, memberships).evaluate();
    }

    /** The object of a G05 finding: one control on one source. */
    public static EntityRef control(Rule rule, String source) {
        return new EntityRef(source, "governance.control", rule.name());
    }

    private Evaluation evaluate() {
        checkPerimeter();
        if (declared.enabled(Rule.G01)) {
            facts.accounts().forEach(this::leaverAccount);
        }
        if (declared.enabled(Rule.G02)) {
            facts.nonHumans().forEach(this::responsiblePerson);
        }
        if (declared.enabled(Rule.G03)) {
            facts.bindings().forEach(this::approvedBinding);
        }
        if (declared.enabled(Rule.G04)) {
            declared.privilegedGroups().keySet().forEach(this::privilegedGroup);
        }
        controls();
        assessments.sort(Comparator.comparing(Assessment::key));
        findings.sort(Comparator.comparing(Finding::key));
        return new Evaluation(facts.evaluatedAt(), VERSION, declared.id(), declared.version(), declared.digest(),
                facts.projectionConfigurationDigest(), facts.epochs(), findings, assessments);
    }

    private void checkPerimeter() {
        Set<String> directories = declared.directories();
        Set<String> clusters = declared.clusters();
        facts.people().forEach(x -> expect(x.ref(), Set.of(declared.people()), Declarations.PERSON));
        facts.accounts().forEach(x -> expect(x.ref(), directories, Declarations.USER));
        facts.groups().forEach(x -> expect(x.ref(), directories, Declarations.GROUP));
        facts.bindings().forEach(x -> expect(x.ref(), clusters, Declarations.ROLE_BINDING));
        facts.nonHumans().forEach(x -> {
            if (clusters.contains(x.ref().source())) {
                expect(x.ref(), clusters, Declarations.SERVICE_ACCOUNT);
            } else {
                expect(x.ref(), directories, Declarations.USER, Declarations.COMPUTER);
            }
        });
    }

    private static void expect(EntityRef ref, Set<String> sources, String... types) {
        if (!sources.contains(ref.source()) || !List.of(types).contains(ref.type())) {
            throw new IllegalArgumentException("a fact is outside the declared perimeter");
        }
    }

    // --- G01 ------------------------------------------------------------------------------------------

    private void leaverAccount(Account a) {
        Case s = new Case(Rule.G01, a.ref(), null);
        if (!present(s, a.ref(), a.observed())) {
            return;
        }
        if (a.enabled().isEmpty()) {
            s.notEvaluable("account-state-not-observed");
            return;
        }
        if (!a.enabled().get()) {
            s.compliant("account-disabled", List.of(Evidence.of("account", a.ref(), a.observed(), Map.of("enabled", "false"))));
            return;
        }
        if (a.association().link() == Link.NO_IDENTIFIER && declared.owner(a.ref(), "", a.name()) != null) {
            // Declared non-human, and the directory names nobody: not a person's account. It proves no compliance.
            s.notApplicable("declared-non-human");
            return;
        }
        if (a.association().person().isEmpty()) {
            Set<Reason> why = new TreeSet<>(a.association().reasons());
            why.add(Reason.of(a.association().link() == Link.NO_IDENTIFIER ? "no-person-identifier" : "association-not-settled"));
            s.notEvaluable(why);
            return;
        }
        EntityRef ref = a.association().person().get();
        Person p = people.get(ref);
        if (p == null || !p.observed().current()) {
            s.notEvaluable("person-not-current");
            return;
        }
        List<Evidence> evidence = List.of(Evidence.of("account", a.ref(), a.observed(), Map.of("enabled", "true")), employment("person", p));
        switch (p.employment()) {
            case ACTIVE, LEAVE -> s.compliant("person-employed", evidence);
            case UNRECOGNIZED -> s.notEvaluable("employment-status-not-recognized");
            case TERMINATED -> s.violation(Severity.HIGH, new Finding.LeaverAccount(ref), List.of(ref.source(), ref.nativeId()),
                    evidence, a.association().reasons());
        }
    }

    private static Evidence employment(String role, Person p) {
        return Evidence.of(role, p.ref(), p.observed(), Map.of("employment", p.employment().name().toLowerCase(Locale.ROOT)));
    }

    // --- G02 ------------------------------------------------------------------------------------------

    private void responsiblePerson(NonHuman n) {
        Case s = new Case(Rule.G02, n.ref(), null);
        if (!present(s, n.ref(), n.observed())) {
            return;
        }
        if (!n.needsOwner()) {
            s.notApplicable("no-owner-required");
            return;
        }
        Evidence own = Evidence.of("non-human", n.ref(), n.observed(), Map.of());
        EntityRef owner = declared.owner(n.ref(), n.namespace(), n.name());
        if (owner == null) {
            s.violation(Severity.MEDIUM, new Finding.NoValidOwner(OwnerProblem.NOT_DECLARED, Optional.empty()),
                    List.of(OwnerProblem.NOT_DECLARED), List.of(own), Set.of());
            return;
        }
        Person p = people.get(owner);
        if (p == null || !p.observed().current()) {
            // Also when HR has no such person: only a current record says that somebody can answer, or no longer can.
            s.notEvaluable("owner-not-current");
            return;
        }
        switch (p.employment()) {
            case ACTIVE, LEAVE -> s.compliant("owner-employed", List.of(own, employment("owner", p)));
            case UNRECOGNIZED -> s.notEvaluable("employment-status-not-recognized");
            case TERMINATED -> s.violation(Severity.MEDIUM,
                    new Finding.NoValidOwner(OwnerProblem.OWNER_TERMINATED, Optional.of(owner)),
                    List.of(OwnerProblem.OWNER_TERMINATED, owner.nativeId()),
                    List.of(own, employment("owner", p)), Set.of());
        }
    }

    // --- G03 ------------------------------------------------------------------------------------------

    private void approvedBinding(Binding b) {
        Case s = new Case(Rule.G03, b.ref(), null);
        if (!present(s, b.ref(), b.observed())) {
            return;
        }
        List<SubjectLink> usable = b.subjects().stream().filter(l -> l.object().current() && holds(l.link())
                && l.link().runId().equals(b.observed().runId())).toList();
        if (usable.stream().mapToLong(SubjectLink::occurrences).sum() != b.subjectCount()) {
            s.notEvaluable("subjects-not-all-observed");
            return;
        }
        SortedSet<Subject> subjects = usable.stream().map(SubjectLink::subject).collect(Collectors.toCollection(TreeSet::new));
        ApprovedBinding approved = declared.approved(b.ref().source(), b.namespace(), b.name());
        List<Evidence> evidence = new ArrayList<>(List.of(Evidence.of("binding", b.ref(), b.observed(),
                Map.of("role-kind", b.roleRef().kind(), "role-name", b.roleRef().name()))));
        for (SubjectLink l : usable) {
            Subject x = l.subject();
            evidence.add(Evidence.of("subject", b.ref(), l.link(), Map.of("kind", x.kind(), "namespace", x.namespace(), "name", x.name())));
        }
        BindingProblem problem;
        if (approved == null) {
            problem = BindingProblem.NOT_APPROVED;
        } else if (!approved.roleRef().equals(b.roleRef())) {
            problem = BindingProblem.ROLE_DIFFERS;
        } else if (!approved.subjects().containsAll(subjects)) {
            problem = BindingProblem.SUBJECT_ADDED;
        } else if (!subjects.equals(approved.subjects())) {
            problem = BindingProblem.SUBJECT_MISSING;
        } else {
            s.compliant("as-approved", evidence);
            return;
        }
        List<Object> condition = new ArrayList<>(List.of(problem, b.roleRef().kind(), b.roleRef().name()));
        Set<Reason> qualifications = new TreeSet<>();
        for (SubjectLink l : usable) {
            Subject x = l.subject();
            condition.addAll(List.of(x.kind(), x.namespace(), x.name()));
            qualifications.addAll(l.link().reasons());
        }
        // Only what was judged goes on: a subject seen by an earlier run is not a subject of this binding.
        Binding judged = new Binding(b.ref(), b.namespace(), b.name(), b.roleRef(), b.subjectCount(), usable, b.observed());
        s.violation(problem == BindingProblem.SUBJECT_MISSING ? Severity.LOW : Severity.HIGH,
                new Finding.BindingDivergence(problem, judged, Optional.ofNullable(approved)), condition, evidence, qualifications);
    }

    private static boolean holds(Observed link) {
        // Fresh and with its reservations named: an unexplained doubt is a doubt.
        return link.current() || link.standing() == Standing.QUALIFIED && link.age() == Age.FRESH && !link.reasons().isEmpty()
                && ONE_LIST.containsAll(link.reasons().stream().map(Reason::code).toList());
    }

    // --- G04 ------------------------------------------------------------------------------------------

    private record Principal(EntityRef ref, String name, Observed observed) {
    }

    private void privilegedGroup(GroupName name) {
        List<Group> named = facts.groups().stream().filter(g -> g.ref().source().equals(name.source())
                && declared.fold(name.source(), g.name()).equals(name.name())).toList();
        if (named.stream().noneMatch(g -> g.observed().current())) {
            // Without it the group would be skipped: no object, no answer, no trace.
            new Case(Rule.G04, new EntityRef(name.source(), "governance.privileged-group", name.name()), null)
                    .notEvaluable("privileged-group-not-current");
        }
        SortedMap<EntityRef, Principal> principals = new TreeMap<>(Facts.REF);
        facts.nonHumans().forEach(n -> principals.put(n.ref(), new Principal(n.ref(), n.name(), n.observed())));
        facts.accounts().forEach(a -> principals.put(a.ref(), new Principal(a.ref(), a.name(), a.observed())));
        for (Group g : named) {
            Set<EntityRef> unseen = unseen(g, principals);
            unseen.forEach(m -> new Case(Rule.G04, m, g.ref()).notEvaluable("member-not-observed"));
            for (Principal p : principals.values()) {
                if (p.ref().source().equals(name.source()) && !unseen.contains(p.ref())) {
                    member(name, g, p);
                }
            }
        }
    }

    /**
     * The members that the group names and that nobody observed, outside the subtrees read or of a type that is not
     * read. No question is ever asked about them, and an account that left the subtree is not absent from the group.
     */
    private Set<EntityRef> unseen(Group g, Map<EntityRef, Principal> principals) {
        Set<EntityRef> out = new TreeSet<>(Facts.REF);
        if (memberships.isEmpty() || !g.observed().current()) {
            return out;
        }
        for (EntityRef m : memberships.get().members(g.ref())) {
            if (!m.source().equals(g.ref().source())) {
                throw new IllegalArgumentException("a member belongs to another source than its group");
            }
            Principal p = principals.get(m);
            boolean seen = m.type().equals(Declarations.GROUP)
                    ? facts.groups().stream().anyMatch(x -> x.ref().equals(m) && x.observed().current())
                    : p != null && p.observed().standing() != Standing.NOT_OBSERVED;
            if (!seen) {
                out.add(m);
            }
        }
        return out;
    }

    private void member(GroupName name, Group g, Principal p) {
        Case s = new Case(Rule.G04, p.ref(), g.ref());
        if (!present(s, g.ref(), g.observed()) || !present(s, p.ref(), p.observed())) {
            return;
        }
        List<Evidence> evidence = List.of(Evidence.of("member", p.ref(), p.observed(), Map.of()),
                Evidence.of("group", g.ref(), g.observed(), Map.of()));
        if (declared.admitted(name, p.ref(), p.name())) {
            s.compliant("admitted", evidence);
            return;
        }
        if (memberships.isEmpty()) {
            s.notEvaluable("no-membership-evaluator");
            return;
        }
        AccessResult answer = memberships.get().membership(p.ref(), g.ref());
        if (!answer.query().subject().ref().equals(p.ref()) || !answer.query().resource().ref().equals(g.ref())
                || !answer.query().action().equals(Memberships.MEMBER) || answer.layer() != AccessResult.Layer.L1) {
            throw new IllegalArgumentException("the membership evaluator answered another question");
        }
        // An older answer may be definitive and no longer true: it would close a finding that is still there.
        EvaluationProvenance from = answer.provenance();
        if (!from.evaluatedAt().equals(facts.evaluatedAt()) || !from.configurationDigest().equals(facts.projectionConfigurationDigest())
                || !facts.epochs().entrySet().containsAll(from.epochs().entrySet())) {
            throw new IllegalArgumentException("the membership evaluator answered from another evaluation");
        }
        if (!answer.definitive()) {
            Set<Reason> why = new TreeSet<>(answer.reasons());
            why.add(Reason.of("membership-not-established"));
            s.notEvaluable(why);
        } else if (answer.outcome() == AccessResult.Outcome.DENIED) {
            s.compliant("not-a-member", evidence);
        } else {
            s.violation(Severity.HIGH, new Finding.MemberNotAdmitted(g.ref(), answer), List.of(g.ref().nativeId()),
                    evidence, Set.of());
        }
    }

    // --- G05 ------------------------------------------------------------------------------------------

    private void controls() {
        for (String d : declared.directories()) {
            control(Rule.G01, d, Declarations.USER);
            control(Rule.G02, d, Declarations.USER, Declarations.COMPUTER);
            if (declared.privilegedGroups().keySet().stream().anyMatch(g -> g.source().equals(d))) {
                control(Rule.G04, d, Declarations.GROUP, Declarations.USER, Declarations.COMPUTER, "ad.member-of", "ad.primary-group");
            }
        }
        for (String c : declared.clusters()) {
            control(Rule.G02, c, Declarations.SERVICE_ACCOUNT);
            control(Rule.G03, c, Declarations.ROLE_BINDING, "k8s.binding-subject", "k8s.has-subject");
        }
        if (!declared.directories().isEmpty()) {
            control(Rule.G01, declared.people(), Declarations.PERSON);
        }
        control(Rule.G02, declared.people(), Declarations.PERSON);
    }

    /** {@code types}: the first is the type of the objects; the others are needed in every partition that has it. */
    private void control(Rule rule, String source, String... types) {
        Case s = new Case(Rule.G05, control(rule, source), null);
        if (!declared.enabled(rule)) {
            s.notApplicable(DISABLED);
            return;
        }
        List<Coverage> relevant = relevant(source, types);
        Set<Reason> problems = new TreeSet<>();
        if (rule == Rule.G04 && memberships.isEmpty()) {
            // Also with no account to judge, or with all of them admitted: nobody looked.
            problems.add(Reason.of("no-membership-evaluator"));
        }
        if (relevant.isEmpty()) {
            problems.add(new Reason("coverage-not-reported", source + "/" + types[0]));
        }
        for (Coverage c : relevant) {
            problems.addAll(c.blocking());
            problems.addAll(c.qualifying());
            for (String type : types) {
                if (relevant.stream().noneMatch(o -> o.partition().equals(c.partition()) && o.type().equals(type))) {
                    problems.add(new Reason("coverage-not-reported", source + "/" + c.partition() + "/" + type));
                }
            }
        }
        SortedMap<String, Integer> objects = new TreeMap<>();
        for (Assessment a : assessments) {
            if (a.rule() == rule && a.object().source().equals(source) && a.outcome() == Outcome.NOT_EVALUABLE) {
                a.reasons().stream().map(Reason::code).distinct().forEach(code -> objects.merge(code, 1, Integer::sum));
            }
        }
        if (problems.isEmpty() && objects.isEmpty()) {
            s.compliant("control-evaluable", List.of());
            return;
        }
        List<Object> condition = new ArrayList<>(new TreeSet<>(problems.stream().map(r -> r.code() + " " + r.detail()).toList()));
        condition.add("objects");
        condition.addAll(objects.keySet());
        s.violation(Severity.MEDIUM, new Finding.ControlNotEvaluable(rule, problems, objects), condition, List.of(), Set.of());
    }

    private List<Coverage> relevant(String source, String... types) {
        Set<String> partitions = facts.coverage().stream().filter(c -> c.source().equals(source) && c.type().equals(types[0]))
                .map(Coverage::partition).collect(Collectors.toSet());
        return facts.coverage().stream().filter(c -> c.source().equals(source) && partitions.contains(c.partition())
                && List.of(types).contains(c.type())).toList();
    }

    // --- The common gate --------------------------------------------------------------------------------

    /**
     * Whether the object is observed now. If not, the assessment is written here: absent if its coverage entry is
     * clean now, otherwise not evaluable. Nothing else ever turns a missing observation into an answer.
     */
    private boolean present(Case s, EntityRef ref, Observed o) {
        if (o.current()) {
            return true;
        }
        List<Coverage> reading = o.standing() != Standing.NOT_OBSERVED ? List.of() : facts.coverage().stream()
                .filter(c -> c.source().equals(ref.source()) && c.partition().equals(o.partition()) && c.type().equals(ref.type())
                        && c.clean()).toList();
        if (!reading.isEmpty()) {
            s.add(Outcome.ABSENT, Set.of(Reason.of("not-in-complete-reading")), List.of(Evidence.of("last-seen", ref, o, Map.of())), reading);
            return false;
        }
        Set<Reason> why = new TreeSet<>(o.reasons());
        why.add(Reason.of(switch (o.standing()) {
            case NOT_OBSERVED -> "absence-not-established";
            case OUT_OF_SCOPE -> "outside-observed-scope";
            default -> "observation-not-current";
        }));
        s.notEvaluable(why);
        return false;
    }

    /** The object one rule is looking at, and the only way to say something about it. */
    private final class Case {

        private final Rule rule;
        private final EntityRef object;
        private final EntityRef related;
        private final FindingKey key;

        Case(Rule rule, EntityRef object, EntityRef related) {
            this.rule = rule;
            this.object = object;
            this.related = related;
            this.key = FindingKey.of(rule, object, related);
        }

        void notEvaluable(String code) {
            notEvaluable(Set.of(Reason.of(code)));
        }

        void notEvaluable(Set<Reason> reasons) {
            add(Outcome.NOT_EVALUABLE, reasons, List.of(), List.of());
        }

        void notApplicable(String code) {
            add(Outcome.NOT_APPLICABLE, Set.of(Reason.of(code)), List.of(), List.of());
        }

        void compliant(String code, List<Evidence> evidence) {
            add(Outcome.COMPLIANT, Set.of(Reason.of(code)), evidence, coverage());
        }

        void violation(Severity severity, Detail detail, Collection<?> condition, List<Evidence> evidence, Set<Reason> qualifications) {
            add(Outcome.VIOLATION, Set.of(), List.of(), List.of());
            String digest = new Canonical("idv-governance-condition/1").value(rule).values(condition).hex();
            // What only grants less than approved is never more than that, whatever severity the rule was given.
            Severity chosen = severity == Severity.LOW ? severity : declared.severity(rule, severity);
            findings.add(new Finding(key, rule, chosen, object, detail, digest, evidence, coverage(), qualifications,
                    Optional.ofNullable(declared.acceptance(key, digest, facts.evaluatedAt()))));
        }

        private void add(Outcome outcome, Set<Reason> reasons, List<Evidence> evidence, List<Coverage> proof) {
            assessments.add(new Assessment(key, rule, object, Optional.ofNullable(related), outcome, reasons, evidence, proof));
        }

        /** The entries of the object's type, and of the controlled source for G05. */
        private List<Coverage> coverage() {
            return facts.coverage().stream().filter(c -> c.source().equals(object.source())
                    && (rule == Rule.G05 || c.type().equals(object.type()))).toList();
        }
    }
}
