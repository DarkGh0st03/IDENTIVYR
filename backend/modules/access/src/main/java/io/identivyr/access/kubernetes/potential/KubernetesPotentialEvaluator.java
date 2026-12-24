package io.identivyr.access.kubernetes.potential;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesFacts.ServiceAccounts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * The evaluator of M2-4, and for an access that the subject does not have whether it could take it by <b>one</b> step of its own:
 * run a pod as a ServiceAccount that has the access, or impersonate that ServiceAccount (M2-10, ADR-055 part B).
 *
 * <p>Both halves of a step are questions to the evaluator of M2-4, "may the subject do this" and "has the account the access",
 * and both have to be CONFIRMED. Nothing else is a step: not that the subject made or owns an account, and not that it may change
 * or delete it. An account can be impersonated without existing; a pod cannot run as one that does not. A request carries one
 * impersonated identity, so impersonating an account is no step to impersonating somebody else.
 *
 * <p>A CONFIRMED or a DENIED of the direct access is never changed, except from DENIED to POTENTIAL. A step that cannot be decided
 * and the paths that are not modelled are named, as limits of the DENIED or as reasons of the UNKNOWN.
 */
public final class KubernetesPotentialEvaluator implements AccessEvaluator<KubernetesFacts> {

    public static final String NAME = "kubernetes-rbac-potential";
    public static final String VERSION = "1";
    public static final int DEFAULT_MAX_ACCOUNTS = 10_000;
    static final String CREATE_POD_AS = "create-pod-as";
    static final String IMPERSONATE = "impersonate-service-account";
    static final String NOT_DECIDED = "step-not-decided";
    static final String NOT_MODELLED = "path-not-modelled";
    /** What a DENIED never excludes. A detail each, so that a reader sees what to look at. */
    static final List<String> OTHER_PATHS = List.of("bind", "escalate", "creation-of-a-workload", "change-of-a-workload", "exec-in-a-running-pod",
            "ephemeral-container-in-a-running-pod", "node-proxy", "token-already-issued", "token-request", "token-in-a-secret",
            "client-certificate-for-another-identity", "impersonation-of-a-user-or-group", "constrained-impersonation", "account-or-namespace-not-observed",
            "more-than-one-step");
    static final int MAX_NAMED = 50;
    /** What it takes to name a reason, and to join two derivations: see {@link Work}. */
    private static final int REASON = 2;
    private static final int STEP = 20;
    /** Stands for the accounts of a namespace that were not observed: no account can have this name, so only grants to groups reach it. */
    private static final String ANY_OTHER = "-";
    /** A name for an account that nothing names, where whatever name is asked for may be impersonated: the server does not look whether it exists. */
    static final String ANY_NAME = "any-name";
    private static final String ACCOUNT = "system:serviceaccount:";

    private final KubernetesRbacEvaluator direct;
    private final int maxAccounts;

    public KubernetesPotentialEvaluator() {
        this(new KubernetesRbacEvaluator(), DEFAULT_MAX_ACCOUNTS);
    }

    /** @param maxAccounts how many ServiceAccounts one source may have */
    public KubernetesPotentialEvaluator(KubernetesRbacEvaluator direct, int maxAccounts) {
        if (maxAccounts < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        this.direct = direct;
        this.maxAccounts = maxAccounts;
    }

    /** As that of the direct evaluator: the declared groups are a hypothesis about the subject, never about an account. */
    public static EvaluationProvenance provenance(EvaluationContext context, String source, Optional<? extends Collection<String>> declaredGroups) {
        return of(KubernetesRbacEvaluator.provenance(context, source, declaredGroups), NAME, VERSION, null);
    }

    private static EvaluationProvenance of(EvaluationProvenance p, String evaluator, String version, Map<String, String> assumptions) {
        return new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), evaluator, version, p.domain(),
                assumptions == null ? p.assumptions() : assumptions);
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    /** Those of the direct access: a DENIED is about it, and what is missing for a step is named as a limit. */
    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        return direct.dependencies(query);
    }

    @Override
    public AccessResult evaluate(AccessQuery query, KubernetesFacts facts, EvaluationProvenance provenance, Work work) {
        if (!provenance.evaluator().equals(NAME) || !provenance.evaluatorVersion().equals(VERSION)) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        return new Evaluation(query, facts, provenance, work).run();
    }

    private final class Evaluation {

        private final AccessQuery query;
        private final KubernetesFacts facts;
        private final EvaluationProvenance provenance;
        private final EvaluationProvenance ofSubject;
        private final EvaluationProvenance ofAccount;
        private final Work work;
        private final String source;
        private final String subject;
        private final List<Potential> found = new ArrayList<>();
        private final Set<Reason> undecided = new TreeSet<>();
        /** Whether what is asked for is itself an impersonation, in the constrained form too ({@code impersonate:...}). */
        private final boolean impersonation;
        private int supposed;

        Evaluation(AccessQuery query, KubernetesFacts facts, EvaluationProvenance provenance, Work work) {
            this.query = query;
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            this.ofSubject = of(provenance, KubernetesRbacEvaluator.NAME, KubernetesRbacEvaluator.VERSION, null);
            this.ofAccount = of(provenance, KubernetesRbacEvaluator.NAME, KubernetesRbacEvaluator.VERSION, Map.of());
            this.source = query.resource().ref().source();
            this.subject = query.subject().ref().nativeId();
            String verb = query.action().name();
            this.impersonation = verb.equals("impersonate") || verb.startsWith("impersonate:") || verb.startsWith("impersonate-on:");
        }

        AccessResult run() {
            AccessResult now = direct.evaluate(query, facts, ofSubject, work);
            if (now instanceof Confirmed c) {
                return new Confirmed(query, layer(), c.witness(), provenance);
            }
            ServiceAccounts accounts = facts.serviceAccounts();
            if (accounts.users().size() > maxAccounts) {
                throw new EvaluationRefusedException("kubernetes-max-accounts");
            }
            work.steps(accounts.users().size());
            Map<String, List<String>> names = new TreeMap<>();
            accounts.namespaces().forEach(n -> names.put(n, new ArrayList<>()));
            accounts.gaps().keySet().forEach(n -> names.putIfAbsent(n, new ArrayList<>()));
            accounts.users().stream().map(u -> u.substring(ACCOUNT.length()).split(":")).forEach(a -> names.computeIfAbsent(a[0], k -> new ArrayList<>()).add(a[1]));
            names.forEach((namespace, all) -> namespace(namespace, all, accounts.gaps().getOrDefault(namespace, Set.of())));
            if (found.isEmpty() && !impersonation) {
                names.forEach((namespace, all) -> notNamed(namespace, all, accounts.impersonable()));
            }
            if (!found.isEmpty()) {
                return found.stream().min(PREFERENCE).orElseThrow();
            }
            return switch (now) {
                case Denied d -> {
                    Set<Reason> limits = new TreeSet<>(d.limits());
                    limits.addAll(undecided);
                    OTHER_PATHS.forEach(p -> limits.add(new Reason(NOT_MODELLED, p)));
                    yield new Denied(query, layer(), d.coverage(), limits, provenance);
                }
                case Unknown u -> {
                    Set<Reason> reasons = new TreeSet<>(u.reasons());
                    reasons.addAll(undecided);
                    yield new Unknown(query, layer(), reasons, u.residual(), provenance);
                }
                default -> throw new IllegalStateException("the direct evaluator has no " + now.outcome());
            };
        }

        /** Every account of one namespace. What the subject may do there is asked first: mostly it is nothing. */
        private void namespace(String namespace, List<String> names, Set<Reason> gaps) {
            AccessResult pods = may("create", "pods", namespace, null);
            // Asked without a name: DENIED only if no rule allows it for any name.
            AccessResult anybody = impersonation ? null : may("impersonate", "serviceaccounts", namespace, null);
            if (denied(pods) && denied(anybody)) {
                return;
            }
            for (String name : names) {
                String account = ACCOUNT + namespace + ":" + name;
                if (account.equals(subject)) {
                    continue; // It is that account already.
                }
                AccessResult as = denied(anybody) ? null : may("impersonate", "serviceaccounts", namespace, name);
                if (denied(pods) && denied(as)) {
                    continue;
                }
                AccessResult access = accessOf(account);
                step(CREATE_POD_AS, pods, account, access);
                step(IMPERSONATE, as, account, access);
            }
            if (!gaps.isEmpty()) {
                // Whether it can be impersonated does not depend on whether it is there: see below.
                if (!denied(pods) && !denied(accessOf(ACCOUNT + namespace + ":" + ANY_OTHER))) {
                    gaps.forEach(g -> undecided(CREATE_POD_AS, "another-account-of/" + namespace, g));
                }
            }
        }

        /** Accounts of one namespace that no list and no binding names. They have what their groups have, and need not exist to be impersonated. */
        private void notNamed(String namespace, List<String> named, Set<String> impersonable) {
            if (denied(may("impersonate", "serviceaccounts", namespace, null)) || denied(accessOf(ACCOUNT + namespace + ":" + ANY_OTHER))) {
                return;
            }
            Set<String> names = new TreeSet<>(impersonable);
            names.add(ANY_NAME);
            named.forEach(names::remove);
            for (String name : names) {
                if (++supposed > maxAccounts) {
                    throw new EvaluationRefusedException("kubernetes-max-accounts");
                }
                String account = ACCOUNT + namespace + ":" + name;
                step(IMPERSONATE, may("impersonate", "serviceaccounts", namespace, name), account, accessOf(account));
            }
        }

        private AccessResult may(String verb, String resource, String namespace, String name) {
            return direct.evaluate(KubernetesRequest.resource(verb, "", resource, null, namespace, name).askedFor(source, subject), facts, ofSubject, work);
        }

        /** The same access, asked about the account: it is in no group but those that follow from its name. */
        private AccessResult accessOf(String account) {
            AccessQuery asked = new AccessQuery(new AccessQuery.Subject(new EntityRef(source, query.subject().ref().type(), account)), query.action(),
                    query.resource());
            return direct.evaluate(asked, facts, ofAccount, work);
        }

        private void step(String name, AccessResult ability, String account, AccessResult access) {
            if (denied(ability) || denied(access)) {
                return;
            }
            if (ability instanceof Confirmed can && access instanceof Confirmed has) {
                work.steps(STEP);
                found.add(new Potential(query, layer(), joined(name, can.witness(), has.witness()), preconditions(name, account), provenance));
                return;
            }
            Stream.of(ability, access).filter(r -> r.outcome() == Outcome.UNKNOWN).flatMap(r -> r.reasons().stream()).forEach(r -> undecided(name, account, r));
        }

        private void undecided(String step, String account, Reason why) {
            work.steps(REASON);
            Reason r = new Reason(NOT_DECIDED, step + "/" + account + "/" + why.code());
            if (!undecided.contains(r)) {
                undecided.add(undecided.size() < MAX_NAMED ? r : new Reason("more-reasons", NOT_DECIDED));
            }
        }

        /** What the subject may do, the switch it makes possible, and what the account has. */
        private Witness joined(String name, Witness can, Witness has) {
            Step last = can.steps().getLast();
            List<Step> steps = new ArrayList<>(can.steps());
            // Rests on the rule that allows it. Never contemporary: the switch has not been made.
            steps.add(Step.observed(StepKind.IDENTITY_SWITCH, name, last.to(), has.steps().getFirst().from(), Applicability.UNCERTAIN, Set.of(), last.runId(),
                    last.observationId()));
            steps.addAll(has.steps());
            return new Witness(query, steps);
        }
    }

    /** Nothing was asked where there is no such step: that is as if it were refused. */
    private static boolean denied(AccessResult r) {
        return r == null || r.outcome() == Outcome.DENIED;
    }

    private static Set<Condition> preconditions(String step, String account) {
        return step.equals(CREATE_POD_AS)
                ? Set.of(Condition.of("pod-admitted", account), Condition.of("pod-runs", account), Condition.of("service-account-exists", account))
                : Set.of(Condition.of("requested-groups-impersonable", account));
    }

    /** What is certain before what is supposed, then the shortest derivation; names and ids decide the rest. */
    private static final Comparator<Potential> PREFERENCE = Comparator
            .<Potential>comparingLong(p -> count(p, s -> s.kind() == StepKind.ASSUMPTION))
            .thenComparingLong(p -> count(p, s -> s.applicability() == Applicability.UNCERTAIN))
            .thenComparingInt(p -> p.enabling().steps().size())
            .thenComparing(p -> String.join(" ", p.enabling().steps().stream().map(s -> s.name() + ":" + s.to().type() + "/" + s.to().nativeId()).toList()));

    private static long count(Potential p, java.util.function.Predicate<Step> which) {
        return p.enabling().steps().stream().filter(which).count();
    }
}
