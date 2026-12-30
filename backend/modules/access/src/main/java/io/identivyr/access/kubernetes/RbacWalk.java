package io.identivyr.access.kubernetes;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts.Binding;
import io.identivyr.access.kubernetes.KubernetesFacts.Evidence;
import io.identivyr.access.kubernetes.KubernetesFacts.Role;
import io.identivyr.access.kubernetes.KubernetesFacts.RuleItem;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * From a user name to every rule that a binding gives it: which subjects of a binding the user is, which roles the binding
 * refers to, and their rules. It is the only place where that is decided. It knows no request: whether a rule grants something is
 * decided by who receives it, the forward question ({@link KubernetesRbacEvaluator}) or the list of what an account reaches
 * ({@link KubernetesReach}).
 */
final class RbacWalk {

    /** How the user would be the subject of a binding. */
    enum Match { NO, BY_NAME, BY_DERIVED_GROUP, BY_DECLARED_GROUP, IF_IN_GROUP, NOT_READABLE }

    /** What the walk finds. It names every rule once for each subject through which the user has it, and says what cannot be read. */
    interface Found {

        /** @param s {@code null} with {@code NOT_READABLE}: a subject that the binding declares was not observed */
        void rule(Binding b, SubjectItem s, Match m, Role role, RuleItem rule, boolean ambiguous);

        void open(String code, Evidence about);

        /** No role of the name that the binding refers to was observed. */
        default void noRole(Binding b) {
        }
    }

    private final KubernetesFacts facts;
    private final KubernetesUser user;
    private final Set<String> declared;
    private final boolean groupsKnown;
    private final Work work;
    private final int maxSteps;
    private final Found found;
    private int steps;

    /** @param maxSteps how many subjects and rules one walk may look at */
    RbacWalk(KubernetesFacts facts, KubernetesUser user, Set<String> declared, boolean groupsKnown, Work work, int maxSteps, Found found) {
        this.facts = facts;
        this.user = user;
        this.declared = declared;
        this.groupsKnown = groupsKnown;
        this.work = work;
        this.maxSteps = maxSteps;
        this.found = found;
    }

    void binding(Binding b) {
        for (SubjectItem s : b.subjects()) {
            step();
            Match m = match(s);
            if (m != Match.NO) {
                roles(b, s, m);
            }
        }
        if (!b.complete()) {
            roles(b, null, Match.NOT_READABLE);
        }
    }

    private void step() {
        work.step();
        if (++steps > maxSteps) {
            throw new EvaluationRefusedException("kubernetes-max-steps");
        }
    }

    private Match match(SubjectItem s) {
        if (s.name() == null) {
            return Match.NOT_READABLE;
        }
        return switch (s.kind()) {
            case "User" -> s.name().equals(user.name()) ? Match.BY_NAME : Match.NO;
            case "ServiceAccount" -> user.account().filter(a -> a.name().equals(s.name()) && a.namespace().equals(s.namespace())).isPresent()
                    ? Match.BY_NAME : Match.NO;
            default -> user.derived().containsKey(s.name()) ? Match.BY_DERIVED_GROUP
                    : declared.contains(s.name()) ? Match.BY_DECLARED_GROUP
                    // Another reserved group of ServiceAccounts or of anonymous requests is excluded by the rules themselves.
                    : groupsKnown || !user.compatibleWith(Set.of(s.name())) ? Match.NO : Match.IF_IN_GROUP;
        };
    }

    private void roles(Binding b, SubjectItem s, Match m) {
        if (b.role() == null) {
            found.open("facts-not-readable", b.item());
            return;
        }
        // None: the reference is dangling and grants nothing; the coverage of the roles decides whether that may be said.
        List<Role> roles = facts.roles(b.role());
        if (roles.isEmpty()) {
            found.noRole(b);
        }
        facts.namelessRoles(b.role()).forEach(r -> found.open("facts-not-readable", r.item()));
        long usable = roles.stream().filter(r -> r.item().usable()).count();
        for (Role role : roles) {
            work.step();
            // One of unknown state, such as a role that was made again, does not contradict the one that is known.
            boolean ambiguous = usable > (role.item().usable() ? 1 : 0);
            for (RuleItem rule : role.rules()) {
                step();
                found.rule(b, s, m, role, rule, ambiguous);
            }
            if (!role.complete()) {
                found.open("facts-incomplete", role.item());
            }
        }
    }

    /** Everything that a grant rests on. */
    static List<Evidence> premises(Binding b, SubjectItem s, Role role, RuleItem rule) {
        return List.of(s.item(), s.link(), b.item(), role.item(), rule.link(), rule.item());
    }

    /**
     * The way from {@code who} over the binding, the role and the rule to {@code what}.
     *
     * @param qualification why the rule itself is not contemporary for {@code what} although its fact may be, or {@code null}
     */
    List<Step> derivation(EntityRef who, EntityRef what, Binding b, SubjectItem s, Match m, Role role, RuleItem rule, List<Evidence> premises,
            String qualification) {
        List<Step> out = new ArrayList<>();
        if (m == Match.BY_DERIVED_GROUP || m == Match.BY_DECLARED_GROUP) {
            EntityRef group = new EntityRef(facts.source(), KubernetesRequest.GROUP, s.name());
            out.add(m == Match.BY_DECLARED_GROUP ? Step.assumption(KubernetesRbacEvaluator.DECLARED_GROUPS, who, group)
                    : Step.rule(user.derived().get(s.name()), who, group));
            who = group;
        }
        EntityRef subject = ref(s.item());
        EntityRef binding = ref(b.item());
        EntityRef name = new EntityRef(facts.source(), "k8s.role-reference", b.role().partition() + "/" + b.role().type() + "/" + b.role().name());
        EntityRef defined = ref(role.item());
        EntityRef policy = ref(rule.item());
        // Kubernetes grants to the name whether or not the account exists; without the account nobody can use it.
        boolean noAccount = user.account().filter(a -> !facts.observed(a)).isPresent();
        out.add(step("k8s.binding-subject", who, subject, s.item(), noAccount ? "service-account-not-observed" : null));
        out.add(step("k8s.has-subject", subject, binding, s.link(), null));
        out.add(step("k8s.role-ref", binding, name, b.item(), null));
        out.add(step("k8s.role-name", name, defined, role.item(), facts.oneScope(premises) ? null : "cross-consistency-scope"));
        out.add(step("k8s.has-rule", defined, policy, rule.link(), null));
        out.add(step("k8s.policy-rule", policy, what, rule.item(), qualification));
        return out;
    }

    /** @param qualification why the step is not contemporary although its fact may be, or {@code null} */
    private Step step(String name, EntityRef from, EntityRef to, Evidence e, String qualification) {
        Set<String> findings = new TreeSet<>(e.findings());
        if (qualification != null) {
            findings.add(qualification);
        }
        return Step.observed(StepKind.DECLARATION, name, from, to, qualification == null ? e.applicability() : Applicability.UNCERTAIN,
                findings, e.observation().runId(), e.observation().observationId());
    }

    private EntityRef ref(Evidence e) {
        return new EntityRef(facts.source(), e.type(), e.id());
    }
}
