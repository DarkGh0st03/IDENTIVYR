package io.identivyr.access.postgresql.potential;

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
import io.identivyr.access.postgresql.PostgresqlEvaluator;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.access.postgresql.PostgresqlRequest;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.RoleStep;
import io.identivyr.access.postgresql.RoleStep.Kind;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.Map;
import java.util.TreeSet;

/**
 * The evaluator of M2-6, and for a privilege that the role does not have whether it could take it by <b>one</b> step of its own:
 * {@code SET ROLE} to a role that has it, or the grant to itself of a role that has it and that it administers (M2-10, ADR-055 part B).
 *
 * <p>A step needs two things, both certain: that the role may make the statement ({@link PostgresqlFacts#roleSteps}), and that the
 * other role has the privilege, which is a question to the evaluator of M2-6. To own the object, or to be responsible for a role,
 * is not a step.
 *
 * <p>A CONFIRMED or a DENIED of the direct access is never changed, except from DENIED to POTENTIAL. A step that cannot be decided
 * and the paths that are not modelled are named, as limits of the DENIED or as reasons of the UNKNOWN.
 */
public final class PostgresqlPotentialEvaluator implements AccessEvaluator<PostgresqlFacts> {

    public static final String NAME = "postgresql-privileges-potential";
    public static final String VERSION = "1";
    public static final int DEFAULT_MAX_ROLES = 10_000;
    static final String SET_ROLE = "set-role";
    static final String ADMIN_SELF_GRANT = "admin-self-grant";
    static final String NOT_DECIDED = "step-not-decided";
    static final String NOT_MODELLED = "path-not-modelled";
    /** What a DENIED never excludes, besides what the direct evaluator names. A detail each, so that a reader sees what to look at. */
    static final List<String> OTHER_PATHS = List.of("createrole", "security-definer-function", "view-of-another-role", "program-or-file-on-the-server",
            "login-as-another-role", "setting-of-a-role-or-database", "more-than-one-step");
    static final int MAX_NAMED = 50;
    /** What it takes to name a reason, and to join two derivations besides their length: see {@link Work}. */
    private static final int REASON = 2;
    private static final int STEP = 20;
    /** Questions that are the same for every role: no step changes what is not known, or what does not exist. */
    private static final Set<String> FOR_EVERY_ROLE = Set.of("out-of-domain", "no-such-request", "object-not-observed");

    private final PostgresqlEvaluator direct;
    private final int maxRoles;

    public PostgresqlPotentialEvaluator() {
        this(new PostgresqlEvaluator(), DEFAULT_MAX_ROLES);
    }

    /** @param maxRoles to how many roles a step of one role may lead */
    public PostgresqlPotentialEvaluator(PostgresqlEvaluator direct, int maxRoles) {
        if (maxRoles < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        this.direct = direct;
        this.maxRoles = maxRoles;
    }

    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return of(PostgresqlEvaluator.provenance(context, source), NAME, VERSION);
    }

    private static EvaluationProvenance of(EvaluationProvenance p, String evaluator, String version) {
        return new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), evaluator, version, p.domain(), p.assumptions());
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    /** Those of the direct access: they already have every role and every membership. */
    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        return direct.dependencies(query);
    }

    @Override
    public AccessResult evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
        if (!provenance.evaluator().equals(NAME) || !provenance.evaluatorVersion().equals(VERSION)) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        return new Evaluation(query, facts, provenance, work).run();
    }

    private final class Evaluation {

        private final AccessQuery query;
        private final PostgresqlFacts facts;
        private final EvaluationProvenance provenance;
        private final EvaluationProvenance ofDirect;
        private final PostgresqlRequest request;
        private final Work work;
        private final Map<String, AccessResult> asked = new TreeMap<>();
        private final List<Potential> found = new ArrayList<>();
        private final Set<Reason> undecided = new TreeSet<>();

        Evaluation(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
            this.query = query;
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            this.ofDirect = of(provenance, PostgresqlEvaluator.NAME, PostgresqlEvaluator.VERSION);
            this.request = PostgresqlRequest.of(query);
        }

        AccessResult run() {
            AccessResult now = direct.evaluate(query, facts, ofDirect, work);
            if (now instanceof Confirmed c) {
                return new Confirmed(query, layer(), c.witness(), provenance);
            }
            if (now.reasons().stream().noneMatch(r -> FOR_EVERY_ROLE.contains(r.code()))) {
                facts.roleSteps(query.subject().ref().nativeId(), work).stream().filter(s -> s.kind() != Kind.SET_ROLE || switchCounts()).forEach(this::step);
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

        /**
         * Two things are asked of the role that logged in, whoever it has become since: whether it may connect, before there is a session
         * to switch in, and which roles it may switch to.
         */
        private boolean switchCounts() {
            return !(request.target() == Target.DATABASE && request.privilege().equals("CONNECT")
                    || request.target() == Target.ROLE && request.privilege().equals("SET"));
        }

        private void step(RoleStep s) {
            String name = s.kind() == Kind.SET_ROLE ? SET_ROLE : ADMIN_SELF_GRANT;
            if (s.role() == null) {
                undecided(name, "any", s.doubt());
                return;
            }
            AccessResult access = asked.get(s.role());
            if (access == null) {
                if (asked.size() == maxRoles) {
                    throw new EvaluationRefusedException("postgresql-max-roles");
                }
                access = accessOf(s.role());
                asked.put(s.role(), access);
            }
            if (access.outcome() == Outcome.DENIED) {
                return;
            }
            if (s.doubt() != null) {
                undecided(name, s.role(), s.doubt());
            }
            if (access instanceof Confirmed has && s.doubt() == null) {
                work.steps(STEP + s.steps().size() + has.witness().steps().size());
                found.add(new Potential(query, layer(), joined(name, s, has.witness()), preconditions(s), provenance));
            }
            if (access.outcome() == Outcome.UNKNOWN) {
                access.reasons().forEach(r -> undecided(name, s.role(), r));
            }
        }

        private AccessResult accessOf(String role) {
            EntityRef who = query.subject().ref();
            return direct.evaluate(new AccessQuery(new AccessQuery.Subject(new EntityRef(who.source(), who.type(), role)), query.action(), query.resource()),
                    facts, ofDirect, work);
        }

        private void undecided(String step, String role, Reason why) {
            work.steps(REASON);
            Reason r = new Reason(NOT_DECIDED, step + "/" + role + "/" + why.code());
            if (!undecided.contains(r)) {
                undecided.add(undecided.size() < MAX_NAMED ? r : new Reason("more-reasons", NOT_DECIDED));
            }
        }

        /** What allows the statement, the statement, and what the other role has. */
        private Witness joined(String name, RoleStep s, Witness has) {
            Step last = s.steps().getLast();
            List<Step> steps = new ArrayList<>(s.steps());
            // Rests on the role it leads to. Never contemporary: the statement has not been made.
            steps.add(Step.observed(StepKind.IDENTITY_SWITCH, name, last.to(), has.steps().getFirst().from(), Applicability.UNCERTAIN, Set.of(), last.runId(),
                    last.observationId()));
            steps.addAll(has.steps());
            return new Witness(query, steps);
        }

        private Set<Condition> preconditions(RoleStep s) {
            if (s.kind() == Kind.SET_ROLE) {
                return Set.of(Condition.of("session-runs-set-role", s.role()));
            }
            // Whoever may not connect to this database can only change its own grants from another one.
            return request.target() == Target.DATABASE && request.privilege().equals("CONNECT")
                    ? Set.of(Condition.of("subject-changes-its-memberships", s.role()), Condition.of("session-in-another-database", request.database()))
                    : Set.of(Condition.of("subject-changes-its-memberships", s.role()));
        }
    }

    /** What changes nothing before what changes the configuration, then the fewest uncertain facts, then the shortest; ids decide the rest. */
    private static final Comparator<Potential> PREFERENCE = Comparator
            .<Potential>comparingLong(p -> p.enabling().steps().stream().filter(s -> s.name().equals(ADMIN_SELF_GRANT)).count())
            .thenComparingLong(p -> p.enabling().steps().stream().filter(s -> s.applicability() == Applicability.UNCERTAIN).count())
            .thenComparingInt(p -> p.enabling().steps().size())
            .thenComparing(p -> String.join(" ", p.enabling().steps().stream().map(s -> s.name() + ":" + s.to().type() + "/" + s.to().nativeId()).toList()));
}
