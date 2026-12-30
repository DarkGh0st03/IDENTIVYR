package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Declarations.BindingName;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Finding.BindingProblem;
import io.identivyr.governance.Finding.Detail;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Finding.PersonProblem;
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
import java.util.stream.Stream;

/**
 * The rules G01 to G09 (ADR-051 §4) as one pure function of the declarations and the facts.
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

    /** Why a finding about a missing binding ends although the binding never came back: nobody approves it any more. */
    public static final String WITHDRAWN = "approval-withdrawn";

    /** Why a finding about two incompatible groups ends although nobody left either: the pair is no longer declared. */
    public static final String PAIR_WITHDRAWN = "pair-withdrawn";

    /** Why a finding of G09 ends although nothing changed: the group is no longer entrusted to a midPoint. */
    public static final String ENTRUSTMENT_WITHDRAWN = "entrustment-withdrawn";

    /** The approval of a RoleBinding or of a ClusterRoleBinding, as an object: it is what a finding about a missing one is about. */
    static final String APPROVED_ROLE_BINDING = "governance.approved-role-binding";
    static final String APPROVED_CLUSTER_ROLE_BINDING = "governance.approved-cluster-role-binding";

    /** The approvals of G08, as objects, and that of a member of a group whose members are all listed. */
    static final String APPROVED_MEMBERSHIP = "governance.approved-database-membership";
    static final String APPROVED_GRANT = "governance.approved-database-grant";
    static final String APPROVED_MEMBER = "governance.approved-member";

    /** A finding that an earlier evaluation left open. */
    public record OpenFinding(FindingKey key, EntityRef object) {
    }

    /** What the membership of a person's account rests on. */
    static final Set<String> MEMBERSHIP = Set.of(Declarations.GROUP, Declarations.USER, "ad.member-of", "ad.primary-group");

    final Declarations declared;
    final Facts facts;
    final Optional<Memberships> memberships;
    final Map<EntityRef, Person> people = new HashMap<>();
    private final boolean somebodyInHr;
    private final List<Assessment> assessments = new ArrayList<>();
    private final List<Finding> findings = new ArrayList<>();
    /** Of the rules before the one that asks first. */
    private Set<FindingKey> violations;

    private GovernanceRules(Declarations declared, Facts facts, Optional<Memberships> memberships) {
        this.declared = declared;
        this.facts = facts;
        this.memberships = memberships;
        facts.people().forEach(p -> people.put(p.ref(), p));
        somebodyInHr = facts.people().stream().anyMatch(p -> p.observed().current());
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

    /** The object of a finding about an approved binding that is not there; {@code namespace} is empty for a ClusterRoleBinding. */
    public static EntityRef approval(String source, String namespace, String name) {
        return namespace.isEmpty() ? new EntityRef(source, APPROVED_CLUSTER_ROLE_BINDING, name)
                : new EntityRef(source, APPROVED_ROLE_BINDING, namespace + "/" + name);
    }

    /** The object of a finding about an approved membership of a PostgreSQL role that is not there, or not whole. */
    public static EntityRef approvedMembership(String source, String role, String member) {
        return new EntityRef(source, APPROVED_MEMBERSHIP, quoted(role) + " to " + quoted(member));
    }

    /** The object of a finding about approved privileges that are not there, or not all; {@code grantee} is empty for PUBLIC. */
    public static EntityRef approvedGrant(String source, DatabaseFacts.ObjectName on, String grantee) {
        String name = Stream.of(on.database(), on.schema(), on.name()).filter(s -> !s.isEmpty()).map(GovernanceRules::quoted)
                .collect(Collectors.joining("."));
        return new EntityRef(source, APPROVED_GRANT, on.kind().name().toLowerCase(Locale.ROOT) + " " + name + " to "
                + (grantee.isEmpty() ? "public" : quoted(grantee)));
    }

    /** As PostgreSQL writes a name: it can hold any character, and two names never give one text. */
    private static String quoted(String name) {
        return "\"" + name.replace("\"", "\"\"") + "\"";
    }

    /** The object of a finding about an approved member that is not in its group. */
    public static EntityRef approvedMember(String source, String group, String type, String id) {
        return new EntityRef(source, APPROVED_MEMBER, group + "/" + type + "/" + id);
    }

    /**
     * Adds what only the open findings show: an approval, or a pair of incompatible groups, that a finding is about and that the
     * declarations no longer contain. Withdrawing it is a decision; without this, nothing would ever look at the finding again.
     * A rule that is disabled, a cluster, a server or a group that is no longer listed in full, or a document without the pairs is not an answer: then nothing
     * is added.
     */
    public static Evaluation withWithdrawn(Declarations declared, Evaluation evaluation, Collection<OpenFinding> open) {
        Set<FindingKey> judged = evaluation.assessments().stream().map(Assessment::key).collect(Collectors.toSet());
        List<Assessment> assessments = new ArrayList<>(evaluation.assessments());
        for (OpenFinding f : open) {
            boolean approval = f.key().rule() == Rule.G03
                    && Set.of(APPROVED_ROLE_BINDING, APPROVED_CLUSTER_ROLE_BINDING).contains(f.object().type());
            if (approval && declared.enabled(Rule.G03) && declared.desiredClusters().contains(f.object().source()) && judged.add(f.key())) {
                assessments.add(withdrawn(f, WITHDRAWN));
            }
            boolean ofServer = f.key().rule() == Rule.G08 && Set.of(APPROVED_MEMBERSHIP, APPROVED_GRANT).contains(f.object().type());
            if (ofServer && declared.enabled(Rule.G08) && declared.desiredDatabaseServers().contains(f.object().source()) && judged.add(f.key())) {
                assessments.add(withdrawn(f, WITHDRAWN));
            }
            boolean member = f.key().rule() == Rule.G04 && f.object().type().equals(APPROVED_MEMBER);
            if (member && declared.enabled(Rule.G04) && declared.complete(new GroupName(f.object().source(), groupOf(f.object())))
                    && judged.add(f.key())) {
                assessments.add(withdrawn(f, WITHDRAWN));
            }
            if (f.key().rule() == Rule.G07 && declared.enabled(Rule.G07) && declared.pairWithdrawn(f)) {
                // A pair that is declared is judged for everybody, and one that is not for nobody.
                assessments.add(withdrawn(f, PAIR_WITHDRAWN));
            }
            if (f.key().rule() == Rule.G09 && declared.enabled(Rule.G09) && declared.entrustmentWithdrawn(f) && judged.add(f.key())) {
                assessments.add(withdrawn(f, ENTRUSTMENT_WITHDRAWN));
            }
        }
        if (assessments.size() == evaluation.assessments().size()) {
            return evaluation;
        }
        assessments.sort(Comparator.comparing(Assessment::key));
        return new Evaluation(evaluation.evaluatedAt(), evaluation.rulesVersion(), evaluation.declarationsId(),
                evaluation.declarationsVersion(), evaluation.declarationsDigest(), evaluation.projectionConfigurationDigest(),
                evaluation.epochs(), evaluation.findings(), assessments);
    }

    /** The declared name of the group in the identifier of {@link #approvedMember}: it has no slash. */
    private static String groupOf(EntityRef approval) {
        return approval.nativeId().substring(0, Math.max(0, approval.nativeId().indexOf('/')));
    }

    private static Assessment withdrawn(OpenFinding f, String why) {
        return new Assessment(f.key(), f.key().rule(), f.object(), Optional.empty(), Outcome.ABSENT, Set.of(Reason.of(why)), List.of(), List.of());
    }

    private Evaluation evaluate() {
        checkPerimeter();
        if (declared.enabled(Rule.G01)) {
            facts.accounts().forEach(this::leaverAccount);
        }
        if (declared.enabled(Rule.G02)) {
            facts.nonHumans().forEach(this::responsiblePerson);
            facts.loginRoles().forEach(this::answeredRole);
        }
        if (declared.enabled(Rule.G03)) {
            facts.bindings().forEach(this::approvedBinding);
            approvals();
        }
        if (declared.enabled(Rule.G04)) {
            declared.privilegedGroups().keySet().forEach(this::privilegedGroup);
        }
        if (declared.enabled(Rule.G06)) {
            new AccountsWithoutPerson(this).judge();
        }
        if (declared.enabled(Rule.G07)) {
            new IncompatibleMemberships(this).judge();
        }
        if (declared.enabled(Rule.G08)) {
            new DatabasePrivileges(this).judge();
        }
        if (declared.enabled(Rule.G09)) {
            // After the rules whose findings already say the same.
            new EntrustedGroups(this).judge();
        }
        if (declared.enabled(Rule.G10)) {
            new CredentialRules(this).judge();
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
        facts.bindings().forEach(x -> {
            if (x.ref().type().equals(Declarations.CLUSTER_ROLE_BINDING)) {
                expect(x.ref(), declared.desiredClusters(), Declarations.CLUSTER_ROLE_BINDING);
            } else {
                expect(x.ref(), clusters, Declarations.ROLE_BINDING);
            }
        });
        facts.loginRoles().forEach(x -> expect(x.ref(), declared.databaseServers(), Declarations.DATABASE_ROLE));
        if (!declared.desiredDatabaseServers().containsAll(facts.databases().sources())
                || !declared.midpoints().containsAll(facts.midpoints().sources())) {
            throw new IllegalArgumentException("a fact is outside the declared perimeter");
        }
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

    static Evidence employment(String role, Person p) {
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
        owned(s, Evidence.of("non-human", n.ref(), n.observed(), Map.of()), declared.owner(n.ref(), n.namespace(), n.name()));
    }

    /**
     * A PostgreSQL role is a person's only if the declarations say so: no observation does. Both answers without an owner
     * are compliant and not "not applicable", which would leave a finding open after what it reported was corrected.
     */
    private void answeredRole(LoginRole r) {
        Case s = new Case(Rule.G02, r.ref(), null);
        if (!present(s, r.ref(), r.observed())) {
            return;
        }
        Evidence own = Evidence.of("role", r.ref(), r.observed(), Map.of("can_login", Boolean.toString(r.canLogin())));
        if (!r.canLogin()) {
            s.compliant("login-not-allowed", List.of(own));
        } else if (declared.personal(r.ref(), r.name())) {
            declared.personOf(r.ref(), r.name()).ifPresentOrElse(p -> personalRole(s, own, p),
                    () -> s.compliant("declared-personal", List.of(own)));
        } else {
            owned(s, own, declared.owner(r.ref(), "", r.name()));
        }
    }

    /**
     * A role that is declared to be this person's. That somebody left, or is not there, is said only after a complete reading of
     * the HR data that still has somebody: an empty delivery must not accuse everybody.
     */
    private void personalRole(Case s, Evidence own, EntityRef person) {
        Person p = people.get(person);
        if (p != null && p.observed().standing() != Standing.NOT_OBSERVED) {
            if (!p.observed().current()) {
                s.notEvaluable("person-not-current");
                return;
            }
            if (p.employment() == Facts.Employment.UNRECOGNIZED) {
                s.notEvaluable("employment-status-not-recognized");
                return;
            }
            if (p.employment() != Facts.Employment.TERMINATED) {
                s.compliant("declared-person-employed", List.of(own, employment("declared-person", p)));
                return;
            }
        }
        if (!clean(person.source(), Declarations.PERSON)) {
            s.notEvaluable("people-not-completely-read");
            return;
        }
        if (!somebodyInHr) {
            s.notEvaluable("no-person-in-hr");
            return;
        }
        List<Evidence> evidence = new ArrayList<>(List.of(own));
        PersonProblem problem = PersonProblem.UNKNOWN_PERSON;
        if (p != null) {
            evidence.add(employment("declared-person", p));
            problem = p.observed().current() ? PersonProblem.PERSON_TERMINATED : PersonProblem.PERSON_NO_LONGER_IN_HR;
        }
        // HR drops the record of who left after a while: that does not make the open login less serious. It is in the
        // condition too, or an exception given to a missing record would cover somebody who left.
        boolean left = p != null && p.employment() == Facts.Employment.TERMINATED;
        s.violation(left ? Severity.HIGH : Severity.MEDIUM,
                new Finding.PersonalRoleWithoutPerson(problem, person), List.of(problem, person.nativeId(), left), evidence, Set.of(),
                coverage(Map.of(s.object().source(), Set.of(s.object().type()), person.source(), Set.of(Declarations.PERSON))));
    }

    private void owned(Case s, Evidence own, EntityRef owner) {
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

    /** Whether every approved binding of the listed clusters is there. What it says was judged by {@link #approvedBinding}. */
    private void approvals() {
        if (declared.desiredClusters().isEmpty()) {
            return;
        }
        Map<EntityRef, Assessment> judged = new HashMap<>();
        assessments.stream().filter(a -> a.rule() == Rule.G03).forEach(a -> judged.put(a.object(), a));
        Map<EntityRef, List<Binding>> named = new HashMap<>();
        List<Binding> nameless = new ArrayList<>();
        for (Binding b : facts.bindings()) {
            boolean wide = b.ref().type().equals(Declarations.CLUSTER_ROLE_BINDING);
            if (!b.name().isEmpty() && b.namespace().isEmpty() == wide) {
                named.computeIfAbsent(approval(b.ref().source(), b.namespace(), b.name()), k -> new ArrayList<>()).add(b);
            } else if (b.observed().standing() != Standing.NOT_OBSERVED) {
                nameless.add(b);
            }
        }
        declared.approvals().forEach((name, approved) -> {
            if (declared.desiredClusters().contains(name.source())) {
                approval(name, approved, named.getOrDefault(approval(name.source(), name.namespace(), name.name()), List.of()), nameless, judged);
            }
        });
    }

    private void approval(BindingName name, ApprovedBinding approved, List<Binding> named, List<Binding> nameless,
            Map<EntityRef, Assessment> judged) {
        boolean wide = name.namespace().isEmpty();
        String type = wide ? Declarations.CLUSTER_ROLE_BINDING : Declarations.ROLE_BINDING;
        String partition = wide ? "cluster" : "namespace:" + name.namespace();
        List<Coverage> reading = facts.coverage().stream().filter(c -> c.source().equals(name.source())
                && c.partition().equals(partition) && c.type().equals(type)).toList();
        Case s = new Case(Rule.G03, approval(name.source(), name.namespace(), name.name()), null, reading);
        List<Binding> there = named.stream().filter(b -> b.observed().standing() != Standing.NOT_OBSERVED).toList();
        if (!there.isEmpty()) {
            List<Assessment> said = there.stream().map(b -> judged.get(b.ref())).toList();
            if (said.stream().allMatch(a -> a.outcome() == Outcome.COMPLIANT)) {
                s.compliant("as-approved", said.stream().flatMap(a -> a.evidence().stream()).toList());
            } else if (said.stream().anyMatch(a -> a.outcome() == Outcome.VIOLATION)) {
                // The finding about the binding says it. This one opens nothing, and an open one waits for what was approved.
                s.notApplicable("judged-as-observed");
            } else {
                s.notEvaluable(said.stream().flatMap(a -> a.reasons().stream()).collect(Collectors.toSet()));
            }
            return;
        }
        if (nameless.stream().anyMatch(b -> b.ref().source().equals(name.source()) && b.ref().type().equals(type)
                && (b.observed().partition() == null || b.observed().partition().equals(partition)))) {
            // It could be the one that is looked for.
            s.notEvaluable("binding-name-not-observed");
            return;
        }
        if (reading.isEmpty()) {
            s.notEvaluable(Set.of(new Reason("coverage-not-reported", name.source() + "/" + partition + "/" + type)));
            return;
        }
        if (!reading.stream().allMatch(Coverage::clean)) {
            Set<Reason> why = new TreeSet<>(Set.of(Reason.of("absence-not-established")));
            reading.forEach(c -> {
                why.addAll(c.blocking());
                why.addAll(c.qualifying());
            });
            s.notEvaluable(why);
            return;
        }
        List<Object> condition = new ArrayList<>(List.of("MISSING", approved.roleRef().kind(), approved.roleRef().name()));
        approved.subjects().forEach(x -> condition.addAll(List.of(x.kind(), x.namespace(), x.name())));
        List<Evidence> seen = named.stream().max(Comparator.comparing((Binding b) -> b.observed().since()).thenComparing(Binding::ref, Facts.REF))
                .map(b -> Evidence.of("last-seen", b.ref(), b.observed(), Map.of())).stream().toList();
        s.violation(Severity.LOW, new Finding.ApprovedBindingMissing(type, name.namespace(), name.name(), approved), condition, seen, Set.of());
    }

    static boolean holds(Observed link) {
        // Fresh and with its reservations named: an unexplained doubt is a doubt.
        return link.current() || link.standing() == Standing.QUALIFIED && link.age() == Age.FRESH && !link.reasons().isEmpty()
                && ONE_LIST.containsAll(link.reasons().stream().map(Reason::code).toList());
    }

    // --- G04 ------------------------------------------------------------------------------------------

    record Principal(EntityRef ref, String name, Observed observed) {
    }

    private void privilegedGroup(GroupName name) {
        List<Group> named = facts.groups().stream().filter(g -> g.ref().source().equals(name.source())
                && declared.fold(name.source(), g.name()).equals(name.name())).toList();
        if (named.stream().noneMatch(g -> g.observed().current())) {
            // Without it the group would be skipped: no object, no answer, no trace.
            new Case(Rule.G04, new EntityRef(name.source(), "governance.privileged-group", name.name()), null)
                    .notEvaluable("privileged-group-not-current");
        }
        SortedMap<EntityRef, Principal> principals = principals();
        for (Group g : named) {
            Set<EntityRef> unseen = unseen(g, principals);
            unseen.forEach(m -> new Case(Rule.G04, m, g.ref()).notEvaluable("member-not-observed"));
            for (Principal p : principals.values()) {
                if (p.ref().source().equals(name.source()) && !unseen.contains(p.ref())) {
                    member(name, g, p);
                }
            }
        }
        if (declared.complete(name)) {
            new ApprovedMembers(this).judge(name, named, principals);
        }
    }

    SortedMap<EntityRef, Principal> principals() {
        SortedMap<EntityRef, Principal> principals = new TreeMap<>(Facts.REF);
        facts.nonHumans().forEach(n -> principals.put(n.ref(), new Principal(n.ref(), n.name(), n.observed())));
        facts.accounts().forEach(a -> principals.put(a.ref(), new Principal(a.ref(), a.name(), a.observed())));
        return principals;
    }

    /**
     * The members that the group names and that nobody observed, outside the subtrees read or of a type that is not
     * read. No question is ever asked about them, and an account that left the subtree is not absent from the group.
     */
    Set<EntityRef> unseen(Group g, Map<EntityRef, Principal> principals) {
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
        AccessResult answer = membership(p.ref(), g.ref());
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

    /** The answer of the evaluator, checked: to this question, and from this evaluation. */
    AccessResult membership(EntityRef principal, EntityRef group) {
        AccessResult answer = memberships.orElseThrow().membership(principal, group);
        if (!answer.query().subject().ref().equals(principal) || !answer.query().resource().ref().equals(group)
                || !answer.query().action().equals(Memberships.MEMBER) || answer.layer() != AccessResult.Layer.L1) {
            throw new IllegalArgumentException("the membership evaluator answered another question");
        }
        // An older answer may be definitive and no longer true: it would close a finding that is still there.
        EvaluationProvenance from = answer.provenance();
        if (!from.evaluatedAt().equals(facts.evaluatedAt()) || !from.configurationDigest().equals(facts.projectionConfigurationDigest())
                || !facts.epochs().entrySet().containsAll(from.epochs().entrySet())) {
            throw new IllegalArgumentException("the membership evaluator answered from another evaluation");
        }
        return answer;
    }

    /** Whether this rule already has a finding about these objects. */
    boolean violated(Rule rule, EntityRef object, EntityRef related) {
        if (violations == null) {
            violations = assessments.stream().filter(a -> a.outcome() == Outcome.VIOLATION).map(Assessment::key).collect(Collectors.toSet());
        }
        return violations.contains(FindingKey.of(rule, object, related));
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
            List<String> bindings = List.of(Declarations.ROLE_BINDING, "k8s.binding-subject", "k8s.has-subject");
            List<String> wide = List.of(Declarations.CLUSTER_ROLE_BINDING, "k8s.binding-subject", "k8s.has-subject");
            control(Rule.G03, c, declared.desiredClusters().contains(c) ? List.of(bindings, wide) : List.of(bindings));
        }
        for (String s : declared.databaseServers()) {
            control(Rule.G02, s, Declarations.DATABASE_ROLE);
        }
        for (String s : declared.desiredDatabaseServers()) {
            control(Rule.G08, s, DatabasePrivileges.READ);
        }
        if (!declared.directories().isEmpty()) {
            control(Rule.G01, declared.people(), Declarations.PERSON);
        }
        control(Rule.G02, declared.people(), Declarations.PERSON);
        for (String d : declared.directoriesOfPeople()) {
            control(Rule.G06, d, Declarations.USER);
        }
        if (!declared.directoriesOfPeople().isEmpty()) {
            control(Rule.G06, declared.people(), Declarations.PERSON);
        }
        SortedSet<String> compared = declared.incompatibleGroups().stream().flatMap(g -> Stream.of(g.first().source(), g.second().source()))
                .collect(Collectors.toCollection(TreeSet::new));
        for (String d : compared) {
            control(Rule.G07, d, Declarations.GROUP, Declarations.USER, "ad.member-of", "ad.primary-group");
        }
        if (!compared.isEmpty()) {
            control(Rule.G07, declared.people(), Declarations.PERSON);
        }
        SortedSet<String> entrusted = declared.entrustedGroups().stream().map(e -> e.group().source()).collect(Collectors.toCollection(TreeSet::new));
        for (String d : entrusted) {
            control(Rule.G09, d, Declarations.GROUP, Declarations.USER, "ad.member-of", "ad.primary-group");
        }
        for (String m : declared.midpoints()) {
            control(Rule.G09, m, EntrustedGroups.READ.toArray(String[]::new));
        }
        SortedMap<String, SortedSet<String>> credentialTypes = new TreeMap<>();
        for (Declarations.CredentialPolicyKey k : declared.credentialPolicies()) {
            credentialTypes.computeIfAbsent(k.source(), x -> new TreeSet<>()).add(k.type());
        }
        credentialTypes.forEach((source, types) -> control(Rule.G10, source, types.toArray(String[]::new)));
    }

    private void control(Rule rule, String source, String... types) {
        control(rule, source, List.of(List.of(types)));
    }

    /** Of each kind of object, its types: the first is that of the objects; the others are needed in every partition that has it. */
    private void control(Rule rule, String source, List<List<String>> kinds) {
        Case s = new Case(Rule.G05, control(rule, source), null);
        if (!declared.enabled(rule)) {
            s.notApplicable(DISABLED);
            return;
        }
        Set<Reason> problems = new TreeSet<>();
        if ((rule == Rule.G04 || rule == Rule.G07 && !source.equals(declared.people())
                || rule == Rule.G09 && declared.directories().contains(source)) && memberships.isEmpty()) {
            // Also with no account to judge, or with all of them admitted: nobody looked.
            problems.add(Reason.of("no-membership-evaluator"));
        }
        for (List<String> types : kinds) {
            List<Coverage> relevant = relevant(source, types);
            if (relevant.isEmpty()) {
                problems.add(new Reason("coverage-not-reported", source + "/" + types.getFirst()));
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

    private List<Coverage> relevant(String source, List<String> types) {
        Set<String> partitions = facts.coverage().stream().filter(c -> c.source().equals(source) && c.type().equals(types.getFirst()))
                .map(Coverage::partition).collect(Collectors.toSet());
        return facts.coverage().stream().filter(c -> c.source().equals(source) && partitions.contains(c.partition())
                && types.contains(c.type())).toList();
    }

    /** The coverage entries of these types, by source. */
    List<Coverage> coverage(Map<String, Set<String>> types) {
        return facts.coverage().stream().filter(c -> types.getOrDefault(c.source(), Set.of()).contains(c.type())).toList();
    }

    /** Whether everything of this type that is read of the source was read completely, and just now. */
    boolean clean(String source, String type) {
        List<Coverage> entries = coverage(Map.of(source, Set.of(type)));
        return !entries.isEmpty() && entries.stream().allMatch(Coverage::clean);
    }

    boolean clean(String source, String partition, String type) {
        return coverage(Map.of(source, Set.of(type))).stream().anyMatch(c -> c.partition().equals(partition) && c.clean());
    }

    /** Whether a complete and fresh reading of where the object was no longer contains it. */
    boolean absent(EntityRef ref, Observed o) {
        return o.standing() == Standing.NOT_OBSERVED && clean(ref.source(), o.partition(), ref.type());
    }

    // --- The common gate --------------------------------------------------------------------------------

    /**
     * Whether the object is observed now. If not, the assessment is written here: absent if its coverage entry is
     * clean now, otherwise not evaluable. Nothing else ever turns a missing observation into an answer.
     */
    boolean present(Case s, EntityRef ref, Observed o) {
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
    final class Case {

        private final Rule rule;
        private final EntityRef object;
        private final EntityRef related;
        private final FindingKey key;
        /** The reading that shows an object which no source has; null if the object is one of a source. */
        private final List<Coverage> reading;

        Case(Rule rule, EntityRef object, EntityRef related) {
            this(rule, object, related, null);
        }

        Case(Rule rule, EntityRef object, EntityRef related, List<Coverage> reading) {
            this.reading = reading;
            this.rule = rule;
            this.object = object;
            this.related = related;
            this.key = FindingKey.of(rule, object, related);
        }

        EntityRef object() {
            return object;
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
            compliant(code, evidence, coverage());
        }

        void compliant(String code, List<Evidence> evidence, List<Coverage> proof) {
            add(Outcome.COMPLIANT, Set.of(Reason.of(code)), evidence, proof);
        }

        void violation(Severity severity, Detail detail, Collection<?> condition, List<Evidence> evidence, Set<Reason> qualifications) {
            violation(severity, detail, condition, evidence, qualifications, coverage());
        }

        void violation(Severity severity, Detail detail, Collection<?> condition, List<Evidence> evidence, Set<Reason> qualifications,
                List<Coverage> proof) {
            add(Outcome.VIOLATION, Set.of(), List.of(), List.of());
            String digest = new Canonical("idv-governance-condition/1").value(rule).values(condition).hex();
            // What only grants less than approved is never more than that, whatever severity the rule was given.
            Severity chosen = severity == Severity.LOW ? severity : declared.severity(rule, severity);
            findings.add(new Finding(key, rule, chosen, object, detail, digest, evidence, proof, qualifications,
                    Optional.ofNullable(declared.acceptance(key, digest, facts.evaluatedAt()))));
        }

        private void add(Outcome outcome, Set<Reason> reasons, List<Evidence> evidence, List<Coverage> proof) {
            assessments.add(new Assessment(key, rule, object, Optional.ofNullable(related), outcome, reasons, evidence, proof));
        }

        /** The entries of the object's type, and of the controlled source for G05. */
        private List<Coverage> coverage() {
            return reading != null ? reading : facts.coverage().stream().filter(c -> c.source().equals(object.source())
                    && (rule == Rule.G05 || c.type().equals(object.type()))).toList();
        }
    }
}
