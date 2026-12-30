package io.identivyr.app.core.observation;

import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.RelationshipType;
import java.util.HashMap;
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
 *       Directory instance (the domain), since M1.3 (ADR-040), a Keycloak instance (the realm and
 *       its issuer, ADR-061), and a midPoint instance (when its database was made, ADR-063).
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
            new RelationshipType("k8s.subject-service-account"), ConsistencyClass.FUZZY,
            // Which pods their controllers account for joins several lists.
            new ObjectType("k8s.workload"), ConsistencyClass.FUZZY,
            new ObjectType("k8s.workload-reference"), ConsistencyClass.FUZZY,
            new RelationshipType("k8s.runs-as"), ConsistencyClass.FUZZY,
            new RelationshipType("k8s.cites"), ConsistencyClass.FUZZY), ConsistencyScope.ENTRY,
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

    /**
     * Keycloak (ADR-061): no snapshot of a realm and no marker of change. The strongest honest claim for any entry is
     * BRACKETED (two whole readings, one after the other, that describe the type alike); POINT_IN_TIME is refused for every
     * type. The realm is pinned (its identifier and a digest of its issuer). One claim for the whole run: whatever is bracketed
     * was so at the one moment between the readings, whichever its type; a type that moved is fuzzy, and so uncertain by itself.
     */
    static final Rules KEYCLOAK = new Rules(true, bracketed(
            List.of("realm", "user", "group", "realm-role", "client", "client-role", "identity-provider", "user-federation"),
            List.of("member-of", "subgroup-of", "has-realm-role", "has-client-role", "includes-realm-role", "includes-client-role",
                    "role-of-client", "trusts-identity-provider", "linked-to-identity-provider", "trusts-directory", "from-directory")), ConsistencyScope.RUN,
            List.of("two-readings-miss-a-change-undone-between-them", "source-caches-can-hide-a-change", "trusts-accounts-and-clients-read-only-if-configured"));

    /**
     * midPoint (ADR-063): no snapshot and no marker of change. The strongest honest claim for any entry is BRACKETED (two
     * whole readings, one after the other, that describe the type alike); POINT_IN_TIME is refused for every type. The
     * instance is pinned (when its database was made). One claim for the whole run: what is bracketed was so at the one
     * moment between the readings, whichever its type.
     */
    static final Rules MIDPOINT = new Rules(true, Map.of(
            new ObjectType("midpoint.person"), ConsistencyClass.BRACKETED,
            new ObjectType("midpoint.role"), ConsistencyClass.BRACKETED,
            new ObjectType("midpoint.assignment"), ConsistencyClass.BRACKETED,
            new ObjectType("midpoint.account"), ConsistencyClass.BRACKETED,
            new ObjectType("midpoint.directory-group"), ConsistencyClass.BRACKETED,
            new RelationshipType("midpoint.has-assignment"), ConsistencyClass.BRACKETED,
            new RelationshipType("midpoint.gives"), ConsistencyClass.BRACKETED,
            new RelationshipType("midpoint.has-role"), ConsistencyClass.BRACKETED,
            new RelationshipType("midpoint.has-account"), ConsistencyClass.BRACKETED,
            new RelationshipType("midpoint.projects-to"), ConsistencyClass.BRACKETED), ConsistencyScope.RUN,
            List.of("two-readings-miss-a-change-undone-between-them", "what-midpoint-decided-not-what-the-directory-holds"));

    private static final Map<String, Rules> BY_TYPE = Map.of("kubernetes", KUBERNETES, "postgresql", POSTGRESQL,
            "active-directory", ACTIVE_DIRECTORY, "hr-csv", HR_CSV,
            "keycloak", KEYCLOAK, "midpoint", MIDPOINT);

    private ConnectorTypeRules() {
    }

    private static Map<ObservedType, ConsistencyClass> bracketed(List<String> objects, List<String> relationships) {
        Map<ObservedType, ConsistencyClass> ceilings = new HashMap<>();
        objects.forEach(o -> ceilings.put(new ObjectType("keycloak." + o), ConsistencyClass.BRACKETED));
        relationships.forEach(r -> ceilings.put(new RelationshipType("keycloak." + r), ConsistencyClass.BRACKETED));
        return Map.copyOf(ceilings);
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
