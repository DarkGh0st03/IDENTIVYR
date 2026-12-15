package io.identivyr.app.core.observation;

import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The core's authorization of connector instances (M1.2, ADR-039): what an authenticated read plane
 * may deliver, decided by the core's own configuration and never by the connector's declarations.
 *
 * <p>Three questions are kept apart (ADR-037 §2b):
 *
 * <ol>
 *   <li><b>Who is delivering</b>: the peer's service identity, from its certificate (mutual TLS).
 *   <li><b>What it may submit</b>: this class. A delivery is authorized only if the peer is the client
 *       the instance is assigned to, the instance is bound to the run's source system, the connector
 *       type and mode are allowed, every partition and type of the run's boundary is granted, every
 *       capability the run claims is authorized, every consistency class a coverage entry claims is
 *       authorized and backed by a claimed and authorized capability, no entry claims more consistency
 *       than its type can have ({@link ConnectorTypeRules}), and the source identity matches the pinned
 *       one (mandatory for Kubernetes). The source system stays bound to the source identity its
 *       published runs observed ({@link JdbcObservationStore}).
 *   <li><b>Whether what it submits is true and complete</b>: not established by any of this. A
 *       compromised read plane can deliver false observations within what it is authorized to submit;
 *       the policy bounds the damage to its granted partitions and types (residual risk, ADR-037 §2b).
 * </ol>
 *
 * <p>The check runs at run start and again, against the stored run and the policy current in this
 * process, on every batch and on completion, before any idempotency or duplicate test: a repeated
 * delivery is authorized like a new one. A run whose authorization was removed or narrowed after it
 * opened is refused ({@code 403 authorization-revoked}), publishes nothing, is not changed in any way
 * and is abandoned later ({@code STALE}).
 *
 * <p>The source identity is not an authorization question in that sense (M1.4a, ADR-040 §7): a
 * completion whose claims are authorized is compared with the pinned identity by
 * {@link JdbcObservationStore}, after every structural and delivery check, and a mismatch closes the
 * run {@code REJECTED} instead of leaving it open.
 */
public final class ConnectorAuthorization {

    private static final Logger LOG = LoggerFactory.getLogger(ConnectorAuthorization.class);
    private static final Pattern CONNECTOR_TYPE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern CAPABILITY = Pattern.compile("[A-Z][A-Z_]{0,39}");

    /** The stored facts of a run that its authorization depends on. */
    public record RunFacts(SourceSystemKey source, ConnectorInstanceId instance, String connectorType, DiscoveryMode mode,
            Optional<CoverageBoundary> boundary, Set<String> capabilities) {
    }

    /** The parsed, validated policy for one client and one connector instance. */
    public record Policy(String client, ConnectorInstanceId instance, SourceSystemKey source, String connectorType,
            Set<DiscoveryMode> modes, Map<Partition, Set<ObservedType>> grants, Set<ConsistencyClass> consistency,
            Set<String> capabilities, Optional<String> sourceIdentity) {

        /** Parses and validates one configured instance; throws {@link IllegalArgumentException} if invalid. */
        public static Policy of(String client, ObservationIngestProperties.Instance instance) {
            ConnectorInstanceId id = new ConnectorInstanceId(instance.id());
            SourceSystemKey source = new SourceSystemKey(instance.source());
            String where = "instance " + instance.id() + ": ";
            if (instance.connectorType() == null || !CONNECTOR_TYPE.matcher(instance.connectorType()).matches()) {
                throw new IllegalArgumentException(where + "connector-type is required and must match " + CONNECTOR_TYPE);
            }
            Set<DiscoveryMode> modes = enums(instance.modes(), DiscoveryMode.class, where + "modes");
            if (modes.isEmpty()) {
                throw new IllegalArgumentException(where + "modes must name at least one discovery mode");
            }
            Set<ConsistencyClass> consistency = enums(instance.consistency(), ConsistencyClass.class, where + "consistency");
            consistency.add(ConsistencyClass.FUZZY);
            Set<String> capabilities = new HashSet<>();
            for (String c : required(instance.capabilities(), where + "capabilities")) {
                if (c == null || !CAPABILITY.matcher(c).matches() || !capabilities.add(c)) {
                    throw new IllegalArgumentException(where + "capabilities holds an invalid or repeated name");
                }
            }
            if (!capabilities.contains("FULL_DISCOVERY")) {
                throw new IllegalArgumentException(where + "capabilities must include FULL_DISCOVERY");
            }
            if (modes.contains(DiscoveryMode.INCREMENTAL) && !capabilities.contains("INCREMENTAL_DISCOVERY")) {
                throw new IllegalArgumentException(where + "INCREMENTAL mode needs the INCREMENTAL_DISCOVERY capability");
            }
            if (consistency.contains(ConsistencyClass.POINT_IN_TIME) && !capabilities.contains("POINT_IN_TIME_READ")) {
                throw new IllegalArgumentException(where + "POINT_IN_TIME consistency needs the POINT_IN_TIME_READ capability");
            }
            if (consistency.contains(ConsistencyClass.BRACKETED) && !capabilities.contains("CHANGE_BRACKETING")) {
                throw new IllegalArgumentException(where + "BRACKETED consistency needs the CHANGE_BRACKETING capability");
            }
            Map<Partition, Set<ObservedType>> grants = new HashMap<>();
            Set<ObservedType> types = new HashSet<>();
            for (ObservationIngestProperties.Grant grant : required(instance.grants(), where + "grants")) {
                if (grant == null) {
                    throw new IllegalArgumentException(where + "grants must not hold empty entries");
                }
                Set<ObservedType> granted = new HashSet<>();
                for (String t : grant.objectTypes() == null ? List.<String>of() : grant.objectTypes()) {
                    granted.add(new ObjectType(t));
                }
                for (String t : grant.relationshipTypes() == null ? List.<String>of() : grant.relationshipTypes()) {
                    granted.add(new RelationshipType(t));
                }
                if (granted.isEmpty()) {
                    throw new IllegalArgumentException(where + "each grant must name at least one type");
                }
                types.addAll(granted);
                for (String name : required(grant.partitions(), where + "grants.partitions")) {
                    Partition partition = new Partition(name);
                    if (grants.put(partition, Set.copyOf(granted)) != null) {
                        throw new IllegalArgumentException(where + "grants name partition " + name
                                + " more than once (overlapping grants are refused)");
                    }
                }
            }
            if (grants.isEmpty()) {
                throw new IllegalArgumentException(where + "grants must name at least one partition");
            }
            if (grants.containsKey(Partition.SOURCE) && grants.size() > 1) {
                throw new IllegalArgumentException(where + "a whole-source grant excludes every other partition");
            }
            if (grants.size() > CoverageBoundary.MAX_PARTITIONS || types.size() > RunStart.MAX_SCOPE) {
                throw new IllegalArgumentException(where + "grants exceed the boundary limits");
            }
            Optional<String> identity = Optional.ofNullable(instance.sourceIdentity()).filter(v -> !v.isEmpty());
            if (identity.isEmpty() && ConnectorTypeRules.of(instance.connectorType()).sourceIdentityRequired()) {
                throw new IllegalArgumentException(where + "source-identity is required for connector type "
                        + instance.connectorType() + " (the identity of the one source it may observe, R02)");
            }
            identity.ifPresent(v -> {
                if (!RunCompletion.SOURCE_IDENTITY.matcher(v).matches()) {
                    throw new IllegalArgumentException(where + "source-identity is malformed");
                }
            });
            return new Policy(client, id, source, instance.connectorType(), Set.copyOf(modes), Map.copyOf(grants),
                    Set.copyOf(consistency), Set.copyOf(capabilities), identity);
        }

        private static <T> List<T> required(List<T> values, String name) {
            if (values == null || values.isEmpty()) {
                throw new IllegalArgumentException(name + " is required");
            }
            return values;
        }

        private static <E extends Enum<E>> Set<E> enums(List<String> values, Class<E> type, String name) {
            Set<E> result = EnumSet.noneOf(type);
            for (String value : values == null ? List.<String>of() : values) {
                try {
                    if (value == null || !result.add(Enum.valueOf(type, value))) {
                        throw new IllegalArgumentException();
                    }
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException(name + " holds an unknown or repeated value");
                }
            }
            return result;
        }

        /** Why the run's facts fall outside this policy, if they do. */
        Optional<String> refuse(RunFacts run) {
            if (!source.equals(run.source())) {
                return Optional.of("source-not-authorized");
            }
            if (!connectorType.equals(run.connectorType())) {
                return Optional.of("connector-type-not-authorized");
            }
            if (!modes.contains(run.mode())) {
                return Optional.of("mode-not-authorized");
            }
            if (run.boundary().isEmpty()) {
                return Optional.of("boundary-missing");
            }
            CoverageBoundary boundary = run.boundary().get();
            if (!boundary.filters().isEmpty()) {
                return Optional.of("boundary-not-authorized");
            }
            for (CoverageBoundary.Entry entry : boundary.entries()) {
                if (!grants.getOrDefault(entry.partition(), Set.of()).contains(entry.type())) {
                    return Optional.of("boundary-not-authorized");
                }
            }
            if (!capabilities.containsAll(run.capabilities())) {
                return Optional.of("capability-not-authorized");
            }
            if (run.mode() == DiscoveryMode.INCREMENTAL && !run.capabilities().contains("INCREMENTAL_DISCOVERY")) {
                return Optional.of("capability-not-claimed");
            }
            return Optional.empty();
        }
    }

    private final Map<String, Map<ConnectorInstanceId, Policy>> policies = new HashMap<>();

    public ConnectorAuthorization(ObservationIngestProperties properties) {
        for (ObservationIngestProperties.Client client : properties.clients()) {
            Map<ConnectorInstanceId, Policy> byInstance = new HashMap<>();
            for (ObservationIngestProperties.Instance instance : client.connectorInstances()) {
                Policy policy = Policy.of(client.identity(), instance);
                byInstance.put(policy.instance(), policy);
            }
            policies.put(client.identity(), Map.copyOf(byInstance));
        }
    }

    /**
     * Every configured policy, ordered by source system (one connector instance per source): the only
     * source configuration authority, read by the current-state projection (M1.4b).
     */
    public List<Policy> policies() {
        return policies.values().stream().flatMap(m -> m.values().stream())
                .sorted(java.util.Comparator.comparing(p -> p.source().value())).toList();
    }

    /** The policy under which this peer may deliver for this instance, if any. */
    public Optional<Policy> policy(String peer, ConnectorInstanceId instance) {
        return Optional.ofNullable(policies.getOrDefault(peer, Map.of()).get(instance));
    }

    /** Authorizes opening a run; throws {@code 403} with the rule that refused it. */
    public void authorizeStart(String peer, RunStart start) {
        Policy policy = policy(peer, start.instance())
                .orElseThrow(() -> IngestRejection.forbidden("instance-not-authorized"));
        policy.refuse(facts(start)).ifPresent(code -> {
            throw IngestRejection.forbidden(code);
        });
    }

    /**
     * Re-authorizes a later delivery of an open or closed run against the policy current in this
     * process. Any refusal is {@code 403 authorization-revoked}; the rule is logged, not returned.
     */
    public Policy revalidate(String peer, RunFacts run) {
        Optional<Policy> policy = policy(peer, run.instance());
        Optional<String> refusal = policy.isEmpty() ? Optional.of("instance-not-authorized") : policy.get().refuse(run);
        if (refusal.isPresent()) {
            LOG.warn("Observation delivery for {} via {} refused: authorization no longer holds ({})", run.source(),
                    run.instance(), refusal.get());
            throw IngestRejection.forbidden("authorization-revoked");
        }
        return policy.get();
    }

    /**
     * Re-authorizes a completion: the run as for {@link #revalidate}, then every consistency claim. The
     * reported source identity is not checked here: the identity the policy pins, if any, is returned, and
     * the store compares it once every other check of the completion has passed (M1.4a).
     */
    public Optional<String> authorizeCompletionClaims(String peer, RunFacts run, RunCompletion completion) {
        Policy policy = revalidate(peer, run);
        ConnectorTypeRules.Rules rules = ConnectorTypeRules.of(run.connectorType());
        for (Coverage entry : completion.coverage()) {
            if (entry.status() != CoverageStatus.COMPLETE && entry.status() != CoverageStatus.PARTIAL) {
                continue;
            }
            ConsistencyClass claimed = entry.consistency();
            if (rules.exceeds(entry.type(), claimed)) {
                LOG.warn("Observation run {} refused: entry {} {} claims {}, more than its type can have", completion.run(),
                        entry.partition(), entry.type(), claimed);
                throw IngestRejection.forbidden("consistency-exceeds-entry-limit");
            }
            if (!policy.consistency().contains(claimed)) {
                throw IngestRejection.forbidden("consistency-not-authorized");
            }
            String backing = switch (claimed) {
                case POINT_IN_TIME -> "POINT_IN_TIME_READ";
                case BRACKETED -> "CHANGE_BRACKETING";
                case FUZZY -> null;
            };
            if (backing != null && !run.capabilities().contains(backing)) {
                throw IngestRejection.forbidden("consistency-not-claimed");
            }
        }
        return policy.sourceIdentity();
    }

    /** Whether the identity belongs to a configured client. */
    public boolean isClient(String identity) {
        return policies.containsKey(identity);
    }

    static RunFacts facts(RunStart start) {
        return new RunFacts(start.source(), start.instance(), start.connectorType(), start.mode(),
                Optional.of(start.boundary()), start.capabilities());
    }

    /** Decodes a stored boundary, or refuses it as unauthorizable. */
    static Optional<CoverageBoundary> boundary(Object tree) {
        if (tree == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(io.identivyr.observation.ObservationWireFormat.decodeBoundary(tree));
        } catch (InvalidObservationException e) {
            return Optional.empty();
        }
    }
}
