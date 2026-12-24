package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts.Binding;
import io.identivyr.access.kubernetes.KubernetesFacts.Evidence;
import io.identivyr.access.kubernetes.KubernetesFacts.Role;
import io.identivyr.access.kubernetes.KubernetesFacts.RuleItem;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.access.kubernetes.RbacRule.Covers;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * What the RBAC objects of a cluster allow a user name to do (M2-4, ADR-048): layer L1, forward queries only.
 *
 * <p>The answer is meant for a cluster whose authorizers are {@code Node,RBAC} (see {@link #DOMAIN}): RBAC only
 * grants, so one covering rule is enough and no object takes it back. What another authorizer decides is out of
 * domain and is UNKNOWN: nodes, and the group {@code system:masters}, which is allowed everything without any object.
 *
 * <p>The groups of a user are given by the authenticator and appear in no object. Without a declaration, a user
 * can be CONFIRMED through its name or a group that follows from it, and is never DENIED, because it could be in any
 * group, {@code system:masters} included. Declared groups are a hypothesis of the query: an answer that uses it is
 * conditional on it.
 *
 * <p>Roles, bindings and their parts come from separate lists, so with the current connector no decided answer is
 * contemporary.
 */
public final class KubernetesRbacEvaluator implements AccessEvaluator<KubernetesFacts> {

    public static final String NAME = "kubernetes-rbac";
    public static final String VERSION = "1";
    /** What is taken as given about the cluster, for every query. */
    public static final Map<String, String> DOMAIN = Map.of("authorizers", "Node,RBAC", "rbac-api", "rbac.authorization.k8s.io/v1",
            "service-accounts", "authenticated-by-their-own-tokens");
    /** The assumption that these, with those that follow from the name, are all the groups of the user. */
    public static final String DECLARED_GROUPS = "declared-groups";
    public static final int DEFAULT_MAX_STEPS = 1_000_000;
    /** How many reasons or conditions of one kind an UNKNOWN names; one more says that there are others. */
    static final int MAX_NAMED = 50;
    private static final String SCOPE_NOT_OBSERVED = "resource-scope-not-observed";

    /** Building a derivation takes about as long as looking at twenty rules (measured). */
    private static final int WITNESS = 20;
    /** Naming why something is open: as long as a look at a rule, and it can happen many times at every binding. */
    private static final int REASON = 1;
    /** What an answer takes that finds no binding at all. */
    private static final int EVALUATION = 50;

    private final int maxSteps;

    public KubernetesRbacEvaluator() {
        this(DEFAULT_MAX_STEPS);
    }

    /** @param maxSteps how many subjects and rules one evaluation may look at */
    public KubernetesRbacEvaluator(int maxSteps) {
        if (maxSteps < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        this.maxSteps = maxSteps;
    }

    /** @param declaredGroups the hypothesis of the query, or empty for "not declared"; an empty set is a hypothesis too */
    public static EvaluationProvenance provenance(EvaluationContext context, String source, Optional<? extends Collection<String>> declaredGroups) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, DOMAIN,
                declaredGroups.map(g -> Map.of(DECLARED_GROUPS, JsonStrings.write(new TreeSet<>(g)))).orElse(Map.of()));
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    /**
     * A ClusterRoleBinding can grant everything. A RoleBinding can grant only a request in its namespace, and never
     * a URL; it can refer to a ClusterRole, so the entries of the cluster are always needed.
     */
    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        KubernetesRequest q = KubernetesRequest.of(query);
        Set<EntryKey> keys = new TreeSet<>();
        entries(keys, KubernetesFacts.CLUSTER, KubernetesFacts.CLUSTER_ROLE, KubernetesFacts.CLUSTER_ROLE_BINDING);
        if (q.namespace() != null) {
            entries(keys, partition(q.namespace()), KubernetesFacts.ROLE, KubernetesFacts.ROLE_BINDING);
        }
        return new DependencyRequest(Map.of(query.resource().ref().source(), keys));
    }

    private static void entries(Set<EntryKey> out, String partition, String role, String binding) {
        Stream.of(role, binding, KubernetesFacts.POLICY_RULE, KubernetesFacts.BINDING_SUBJECT)
                .forEach(t -> out.add(new EntryKey(partition, Kind.OBJECT, t)));
        Stream.of(KubernetesFacts.HAS_RULE, KubernetesFacts.HAS_SUBJECT).forEach(t -> out.add(new EntryKey(partition, Kind.RELATIONSHIP, t)));
    }

    private static String partition(String namespace) {
        return "namespace:" + namespace;
    }

    @Override
    public AccessResult evaluate(AccessQuery query, KubernetesFacts facts, EvaluationProvenance provenance, Work work) {
        if (!provenance.evaluator().equals(NAME) || !provenance.evaluatorVersion().equals(VERSION) || !provenance.domain().equals(DOMAIN)
                || !Set.of(DECLARED_GROUPS).containsAll(provenance.assumptions().keySet())) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        if (!query.resource().ref().source().equals(facts.source())) {
            throw new IllegalArgumentException("the facts are those of another source");
        }
        KubernetesUser user = KubernetesUser.of(query.subject().ref().nativeId());
        Optional<Set<String>> declared = Optional.ofNullable(provenance.assumptions().get(DECLARED_GROUPS)).map(text ->
                new TreeSet<>(JsonStrings.read(text).orElseThrow(() -> new IllegalArgumentException("declared groups are an array of names"))));
        Set<String> supposed = declared.orElse(Set.of());
        Optional<String> outside = user.outOfDomain(supposed);
        if (outside.isPresent()) {
            return new Unknown(query, layer(), Set.of(new Reason("out-of-domain", outside.get())), Set.of(), provenance);
        }
        if (!user.compatibleWith(supposed)) {
            return new Unknown(query, layer(), Set.of(new Reason("incompatible-assumption", DECLARED_GROUPS)), Set.of(), provenance);
        }
        return new Evaluation(query, KubernetesRequest.of(query), facts, provenance, user, supposed,
                user.allGroupsDerived() || declared.isPresent(), work).run();
    }

    /** How the user would be the subject of a binding. */
    private enum Match { NO, BY_NAME, BY_DERIVED_GROUP, BY_DECLARED_GROUP, IF_IN_GROUP, NOT_READABLE }

    private final class Evaluation {

        private final AccessQuery query;
        private final KubernetesRequest request;
        private final KubernetesFacts facts;
        private final EvaluationProvenance provenance;
        private final KubernetesUser user;
        private final Set<String> declared;
        private final boolean groupsKnown;

        private final List<Witness> found = new ArrayList<>();
        /** Why a grant that was not derived cannot be excluded. */
        private final Set<Reason> open = new TreeSet<>();
        private final Set<Condition> memberships = new TreeSet<>();
        private final Work work;
        /** What each rule says of this request: many bindings name the same role. */
        private final Map<RbacRule, Covers> covered = new IdentityHashMap<>();
        private int steps;

        Evaluation(AccessQuery query, KubernetesRequest request, KubernetesFacts facts, EvaluationProvenance provenance,
                KubernetesUser user, Set<String> declared, boolean groupsKnown, Work work) {
            this.query = query;
            this.work = work;
            this.request = request;
            this.facts = facts;
            this.provenance = provenance;
            this.user = user;
            this.declared = declared;
            this.groupsKnown = groupsKnown;
        }

        AccessResult run() {
            work.steps(EVALUATION);
            facts.bindings(KubernetesFacts.CLUSTER).forEach(this::binding);
            if (request.namespace() != null) {
                facts.bindings(partition(request.namespace())).forEach(this::binding);
            }
            if (!found.isEmpty()) {
                return new Confirmed(query, layer(), found.stream().min(PREFERENCE).orElseThrow(), provenance);
            }
            if (request.couldNeedANamespace()) {
                open.add(Reason.of(SCOPE_NOT_OBSERVED));
            }
            work.steps(facts.entries().size() / 2); // The coverage is looked for among all entries of the source.
            DependencySet coverage = DependencySet.resolve(dependencies(query), facts.entries());
            if (groupsKnown && open.isEmpty()) {
                return AccessResult.noPath(query, layer(), coverage, provenance);
            }
            Set<Reason> reasons = new TreeSet<>(coverage.blocking());
            reasons.addAll(open);
            if (!groupsKnown) {
                reasons.add(Reason.of("user-groups-not-observed"));
                memberships.add(Condition.of("member-of", KubernetesUser.MASTERS));
            }
            return new Unknown(query, layer(), reasons, memberships, provenance);
        }

        private void binding(Binding b) {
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
                open("facts-not-readable", b.item());
                return;
            }
            // None: the reference is dangling and grants nothing; the coverage of the roles decides whether that may be said.
            List<Role> roles = facts.roles(b.role());
            facts.namelessRoles(b.role()).forEach(r -> open("facts-not-readable", r.item()));
            long usable = roles.stream().filter(r -> r.item().usable()).count();
            for (Role role : roles) {
                work.step();
                // One of unknown state, such as a role that was made again, does not contradict the one that is known.
                boolean ambiguous = usable > (role.item().usable() ? 1 : 0);
                for (RuleItem rule : role.rules()) {
                    step();
                    Covers covers = rule.rule().map(this::covers).orElse(null);
                    if (covers != Covers.NO) {
                        grant(b, s, m, role, rule, covers, ambiguous);
                    }
                }
                if (!role.complete()) {
                    open("facts-incomplete", role.item());
                }
            }
        }

        private Covers covers(RbacRule rule) {
            Covers known = covered.get(rule);
            if (known == null) {
                work.steps(rule.size(request));
                known = rule.covers(request);
                covered.put(rule, known);
            }
            return known;
        }

        /** A rule that covers the request, or that may: a witness if every premise is usable, otherwise why it is not one. */
        private void grant(Binding b, SubjectItem s, Match m, Role role, RuleItem rule, Covers covers, boolean ambiguous) {
            if (m == Match.NOT_READABLE) {
                open(s == null ? "facts-incomplete" : "facts-not-readable", s == null || s.item() == null ? b.item() : s.item());
            } else if (covers == null) {
                open("facts-not-readable", rule.item() == null ? role.item() : rule.item());
            } else if (ambiguous) {
                open("ambiguous-name", role.item());
            } else if (m == Match.IF_IN_GROUP) {
                if (memberships.size() < MAX_NAMED) {
                    memberships.add(Condition.of("member-of", s.name()));
                } else {
                    open.add(new Reason("more-conditions", "member-of"));
                }
            } else if (covers == Covers.ONLY_A_NAME) {
                open("name-not-known-when-authorized", rule.item());
            } else if (covers == Covers.NAME_NOT_GIVEN) {
                open("request-name-not-given", rule.item());
            } else {
                List<Evidence> premises = List.of(s.item(), s.link(), b.item(), role.item(), rule.link(), rule.item());
                List<Evidence> unusable = premises.stream().filter(p -> !p.usable()).toList();
                if (unusable.isEmpty()) {
                    work.steps(WITNESS);
                    found.add(witness(b, s, m, role, rule, premises));
                    if (found.size() > MAX_NAMED) {
                        Witness best = found.stream().min(PREFERENCE).orElseThrow();
                        found.clear();
                        found.add(best);
                    }
                }
                unusable.forEach(p -> open("premise-unknown", p));
            }
        }

        private void open(String code, Evidence about) {
            work.steps(REASON);
            open.add(open.size() < MAX_NAMED ? new Reason(code, about.type() + "/" + about.id()) : Reason.of("more-reasons"));
        }

        private Witness witness(Binding b, SubjectItem s, Match m, Role role, RuleItem rule, List<Evidence> premises) {
            EntityRef who = query.subject().ref();
            List<Step> out = new ArrayList<>();
            if (m == Match.BY_DERIVED_GROUP || m == Match.BY_DECLARED_GROUP) {
                EntityRef group = new EntityRef(facts.source(), KubernetesRequest.GROUP, s.name());
                out.add(m == Match.BY_DECLARED_GROUP ? Step.assumption(DECLARED_GROUPS, who, group)
                        : Step.rule(user.derived().get(s.name()), who, group));
                who = group;
            }
            EntityRef subject = ref(s.item());
            EntityRef binding = ref(b.item());
            EntityRef name = new EntityRef(facts.source(), "k8s.role-reference", b.role().partition() + "/" + b.role().type() + "/" + b.role().name());
            EntityRef found = ref(role.item());
            EntityRef policy = ref(rule.item());
            // Kubernetes grants to the name whether or not the account exists; without the account nobody can use it.
            boolean noAccount = user.account().filter(a -> !facts.observed(a)).isPresent();
            out.add(step("k8s.binding-subject", who, subject, s.item(), noAccount ? "service-account-not-observed" : null));
            out.add(step("k8s.has-subject", subject, binding, s.link(), null));
            out.add(step("k8s.role-ref", binding, name, b.item(), null));
            out.add(step("k8s.role-name", name, found, role.item(), facts.oneScope(premises) ? null : "cross-consistency-scope"));
            out.add(step("k8s.has-rule", found, policy, rule.link(), null));
            // In the namespace of a RoleBinding a resource of the whole cluster is not granted, whatever its rule says.
            boolean scopeMatters = request.scopeNotKnown() && !b.item().type().equals(KubernetesFacts.CLUSTER_ROLE_BINDING);
            out.add(step("k8s.policy-rule", policy, query.resource().ref(), rule.item(),
                    scopeMatters ? SCOPE_NOT_OBSERVED : request.unusualMethod() ? "not-a-standard-http-method" : null));
            return new Witness(query, out);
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

    /**
     * What is certain before what is supposed, contemporary premises before others, then the shortest; the ids
     * decide the rest, so that the order in which facts arrive does not.
     */
    private static final Comparator<Witness> PREFERENCE = Comparator
            .<Witness>comparingLong(w -> count(w, s -> s.kind() == StepKind.ASSUMPTION))
            .thenComparingLong(w -> count(w, s -> s.applicability() == Applicability.UNCERTAIN))
            .thenComparingInt(w -> w.steps().size())
            .thenComparing(w -> String.join(" ", w.steps().stream().map(s -> s.to().type() + "/" + s.to().nativeId()).toList()));

    private static long count(Witness w, java.util.function.Predicate<Step> which) {
        return w.steps().stream().filter(which).count();
    }
}
