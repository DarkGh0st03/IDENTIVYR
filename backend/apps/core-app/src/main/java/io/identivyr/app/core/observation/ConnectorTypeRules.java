package io.identivyr.app.core.observation;

import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.RelationshipType;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import io.identivyr.observation.projection.ConsistencyScope;

/**
 * What the core itself knows about a connector type, whatever an instance's policy or a connector
 * declares (M1.2 review, R01 and R02; ADR-039 §3).
 *
 * <p>Two rules, each narrow and per connector type:
 *
 * <ul>
 *   <li><b>Consistency ceilings per observed type</b> (R01). Some coverage entries can only ever be
 *       fuzzy because of what they are: a Kubernetes relationship that joins two independently listed
 *       collections (an object to its namespace, a binding to its role, a subject to its service
 *       account) is never read at one instant, whatever the connector claims. A completion that claims
 *       more than the ceiling for such an entry is refused ({@code consistency-exceeds-entry-limit}),
 *       even if the instance's policy authorizes the class for other entries. Without this, an
 *       authorized read plane could claim a join point-in-time and so make the absence of a link a
 *       negative observation.
 *   <li><b>Mandatory source identity</b> (R02). A Kubernetes instance must pin the cluster it observes
 *       (the {@code kube-system} namespace UID); a policy without the pin stops the core at startup.
 *       So must a PostgreSQL instance (database cluster and covered databases) and an Active
 *       Directory instance (the domain), since M1.3 (ADR-040).
 * </ul>
 *
 * <p>Since M1.4b each type also names its <b>consistency scope</b> (ADR-042 §8): over which reads one
 * consistency claim extends, so that the projection never presents a join of two snapshots as one.
 *
 * <p>Not a policy language: a fixed table in code, extended by adding a connector type's entry when
 * its connector is added. A connector type without an entry has no ceiling and no mandatory pin; its
 * policy still bounds what it may claim.
 */
public final class ConnectorTypeRules {

    /** The rules of one connector type. */
    public record Rules(boolean sourceIdentityRequired, Map<ObservedType, ConsistencyClass> ceilings,
            ConsistencyScope consistencyScope, List<String> limitations) {

        /** The strongest consistency an entry of this type can honestly have, if limited. */
        public Optional<ConsistencyClass> ceiling(ObservedType type) {
            return Optional.ofNullable(ceilings.get(type));
        }

        /** Whether claiming {@code claimed} for an entry of {@code type} exceeds its ceiling. */
        public boolean exceeds(ObservedType type, ConsistencyClass claimed) {
            return ceiling(type).map(limit -> strength(claimed) > strength(limit)).orElse(false);
        }
    }

    /** A type without rules: no ceiling, no pin, and each entry its own read (the most conservative scope). */
    static final Rules NONE = new Rules(false, Map.of(), ConsistencyScope.ENTRY,
            List.of("connector-type-without-projection-rules"));

    /** HR (ADR-037): one export file per run, bracketed by its digest; no source identity. */
    static final Rules HR_CSV = new Rules(false, Map.of(), ConsistencyScope.RUN, List.of("export-file-not-the-live-system"));

    /** Kubernetes (ADR-039 §2, §5): joins of two reads are fuzzy; the cluster is pinned. */
    static final Rules KUBERNETES = new Rules(true, Map.of(
            new RelationshipType("k8s.in-namespace"), ConsistencyClass.FUZZY,
            new RelationshipType("k8s.binds-role"), ConsistencyClass.FUZZY,
            new RelationshipType("k8s.subject-service-account"), ConsistencyClass.FUZZY), ConsistencyScope.ENTRY,
            List.of("list-snapshot-per-entry", "joins-across-lists-are-fuzzy"));

    /**
     * PostgreSQL (ADR-040 §3): the database cluster and its databases are pinned (the system identifier
     * and the OIDs of the covered databases, read without privilege). No ceiling: each entry is read in
     * one repeatable-read transaction of one database connection, and no entry joins reads of two
     * connections; a connector that claimed POINT_IN_TIME for an entry it read otherwise would violate
     * its own contract, which the core cannot see, so the claim stays bounded by the policy.
     */
    static final Rules POSTGRESQL = new Rules(true, Map.of(), ConsistencyScope.DATABASE,
            List.of("snapshot-per-database", "cluster-partition-not-atomic-with-databases"));

    /**
     * Active Directory (ADR-040 §4): a directory read is never one snapshot. The strongest honest claim
     * for any entry is BRACKETED (highestCommittedUSN of one domain controller unmoved across the scan,
     * E-02a); POINT_IN_TIME is refused for every type. The domain is pinned (its objectSid).
     */
    static final Rules ACTIVE_DIRECTORY = new Rules(true, Map.of(
            new ObjectType("ad.user"), ConsistencyClass.BRACKETED,
            new ObjectType("ad.computer"), ConsistencyClass.BRACKETED,
            new ObjectType("ad.group"), ConsistencyClass.BRACKETED,
            new ObjectType("ad.organizational-unit"), ConsistencyClass.BRACKETED,
            new RelationshipType("ad.member-of"), ConsistencyClass.BRACKETED,
            new RelationshipType("ad.primary-group"), ConsistencyClass.BRACKETED), ConsistencyScope.RUN,
            List.of("bracketed-is-not-atomic", "incremental-deletions-invisible"));

    private static final Map<String, Rules> BY_TYPE = Map.of("kubernetes", KUBERNETES, "postgresql", POSTGRESQL,
            "active-directory", ACTIVE_DIRECTORY, "hr-csv", HR_CSV);

    private ConnectorTypeRules() {
    }

    /** The rules of a connector type; {@link #NONE} for a type without an entry. */
    public static Rules of(String connectorType) {
        return BY_TYPE.getOrDefault(connectorType, NONE);
    }

    /** FUZZY claims nothing; BRACKETED claims an unmoved marker; POINT_IN_TIME claims one instant. */
    static int strength(ConsistencyClass consistency) {
        return switch (consistency) {
            case FUZZY -> 0;
            case BRACKETED -> 1;
            case POINT_IN_TIME -> 2;
        };
    }
}
