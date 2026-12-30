package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.observation.ObservationIngestProperties.Instance;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipType;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Validation of the core's per-instance connector policy (M1.2, Condition B): every configuration failure case. */
class ConnectorAuthorizationTest {

    static final Grant CLUSTER = new Grant(List.of("cluster"), List.of("k8s.cluster-role"), List.of("k8s.binds-role"));
    static final Grant NAMESPACES = new Grant(List.of("namespace:alpha", "namespace:beta"), List.of("k8s.role"), List.of());

    static Instance instance(String type, List<String> modes, List<Grant> grants, List<String> consistency,
            List<String> capabilities, String identity) {
        return new Instance("k8s-1", "k8s-lab", type, modes, grants, consistency, capabilities, identity);
    }

    static final String CLUSTER_UID = "6f1c9a2e-0b7d-4c3e-9a51-2d8e7f6a1b3c";

    static Instance valid() {
        return instance("kubernetes", List.of("FULL"), List.of(CLUSTER, NAMESPACES), List.of("POINT_IN_TIME"),
                List.of("FULL_DISCOVERY", "PAGINATION", "POINT_IN_TIME_READ"), CLUSTER_UID);
    }

    @Test
    @DisplayName("A complete policy parses into exact grants; FUZZY is always allowed because it claims nothing")
    void validPolicyParses() {
        var policy = ConnectorAuthorization.Policy.of("spiffe://identivyr.lab/read-plane/k8s", valid());
        assertThat(policy.modes()).containsExactly(DiscoveryMode.FULL);
        assertThat(policy.grants()).containsOnlyKeys(Partition.CLUSTER, Partition.namespace("alpha"), Partition.namespace("beta"));
        assertThat(policy.consistency()).containsExactlyInAnyOrder(ConsistencyClass.POINT_IN_TIME, ConsistencyClass.FUZZY);
        assertThat(policy.sourceIdentity()).contains(CLUSTER_UID);
        // A connector type without core rules need not pin a source identity (R02 applies to Kubernetes).
        var generic = ConnectorAuthorization.Policy.of("spiffe://identivyr.lab/read-plane/k8s", instance("generic-ci",
                List.of("FULL"), List.of(CLUSTER, NAMESPACES), List.of(), List.of("FULL_DISCOVERY"), null));
        assertThat(generic.sourceIdentity()).isEmpty();
    }

    @Test
    @DisplayName("R01: Kubernetes joins of two reads can never claim more than FUZZY; single-list entries are not limited")
    void consistencyCeilingsPerEntryType() {
        var rules = ConnectorTypeRules.of("kubernetes");
        for (String join : List.of("k8s.in-namespace", "k8s.binds-role", "k8s.subject-service-account")) {
            var type = new RelationshipType(join);
            assertThat(rules.ceiling(type)).contains(ConsistencyClass.FUZZY);
            assertThat(rules.exceeds(type, ConsistencyClass.POINT_IN_TIME)).as(join).isTrue();
            assertThat(rules.exceeds(type, ConsistencyClass.BRACKETED)).as(join).isTrue();
            assertThat(rules.exceeds(type, ConsistencyClass.FUZZY)).as(join).isFalse();
        }
        for (var workloads : List.of(new ObjectType("k8s.workload"), new ObjectType("k8s.workload-reference"),
                new RelationshipType("k8s.runs-as"), new RelationshipType("k8s.cites"))) {
            assertThat(rules.ceiling(workloads)).as(workloads.value()).contains(ConsistencyClass.FUZZY);
        }
        for (var single : List.of(new RelationshipType("k8s.has-rule"), new RelationshipType("k8s.has-subject"),
                new ObjectType("k8s.role"), new ObjectType("k8s.service-account"))) {
            assertThat(rules.exceeds(single, ConsistencyClass.POINT_IN_TIME)).as(single.value()).isFalse();
        }
        assertThat(rules.sourceIdentityRequired()).isTrue();
        // M1.3: PostgreSQL is pinned without a ceiling; Active Directory is pinned and never point-in-time.
        var postgresql = ConnectorTypeRules.of("postgresql");
        assertThat(postgresql.sourceIdentityRequired()).isTrue();
        assertThat(postgresql.exceeds(new ObjectType("pg.role"), ConsistencyClass.POINT_IN_TIME)).isFalse();
        var directory = ConnectorTypeRules.of("active-directory");
        assertThat(directory.sourceIdentityRequired()).isTrue();
        for (var type : List.of(new ObjectType("ad.user"), new ObjectType("ad.computer"), new ObjectType("ad.group"),
                new ObjectType("ad.organizational-unit"), new RelationshipType("ad.member-of"),
                new RelationshipType("ad.primary-group"))) {
            assertThat(directory.ceiling(type)).as(type.value()).contains(ConsistencyClass.BRACKETED);
            assertThat(directory.exceeds(type, ConsistencyClass.POINT_IN_TIME)).as(type.value()).isTrue();
            assertThat(directory.exceeds(type, ConsistencyClass.BRACKETED)).as(type.value()).isFalse();
        }
        // ADR-061: a Keycloak realm is pinned and never point-in-time, for any type the connector reports.
        var keycloak = ConnectorTypeRules.of("keycloak");
        assertThat(keycloak.sourceIdentityRequired()).isTrue();
        assertThat(keycloak.ceilings()).hasSize(19).allSatisfy((type, limit) -> {
            assertThat(limit).as(type.value()).isEqualTo(ConsistencyClass.BRACKETED);
            assertThat(keycloak.exceeds(type, ConsistencyClass.POINT_IN_TIME)).as(type.value()).isTrue();
            assertThat(keycloak.exceeds(type, ConsistencyClass.BRACKETED)).as(type.value()).isFalse();
        });
        assertThat(keycloak.ceilings()).containsKeys(new ObjectType("keycloak.user"), new RelationshipType("keycloak.trusts-directory"));
        assertThat(keycloak.limitations()).contains("two-readings-miss-a-change-undone-between-them");
        // ADR-063: a midPoint is pinned and never point-in-time, for any type the connector reports.
        var midpoint = ConnectorTypeRules.of("midpoint");
        assertThat(midpoint.sourceIdentityRequired()).isTrue();
        assertThat(midpoint.ceilings()).containsOnlyKeys(new ObjectType("midpoint.person"), new ObjectType("midpoint.role"),
                new ObjectType("midpoint.assignment"), new ObjectType("midpoint.account"), new ObjectType("midpoint.directory-group"),
                new RelationshipType("midpoint.has-assignment"), new RelationshipType("midpoint.gives"), new RelationshipType("midpoint.has-role"),
                new RelationshipType("midpoint.has-account"), new RelationshipType("midpoint.projects-to"))
                .allSatisfy((type, limit) -> assertThat(limit).as(type.value()).isEqualTo(ConsistencyClass.BRACKETED));
        var none = ConnectorTypeRules.of("hr-csv");
        assertThat(none.sourceIdentityRequired()).isFalse();
        assertThat(none.exceeds(new RelationshipType("k8s.binds-role"), ConsistencyClass.POINT_IN_TIME)).isFalse();
    }

    @Test
    @DisplayName("Invalid, incoherent or overlapping policies are refused")
    void invalidPoliciesAreRefused() {
        List<String> caps = List.of("FULL_DISCOVERY", "POINT_IN_TIME_READ");
        List<Grant> grants = List.of(CLUSTER, NAMESPACES);
        record Case(String expected, Instance instance) {
        }
        List<Case> cases = List.of(
                new Case("connector-type", instance(null, List.of("FULL"), grants, List.of(), caps, null)),
                new Case("connector-type", instance("Kubernetes!", List.of("FULL"), grants, List.of(), caps, null)),
                new Case("modes", instance("kubernetes", List.of(), grants, List.of(), caps, null)),
                new Case("modes", instance("kubernetes", List.of("FULL", "FULL"), grants, List.of(), caps, null)),
                new Case("modes", instance("kubernetes", List.of("WATCH"), grants, List.of(), caps, null)),
                new Case("INCREMENTAL_DISCOVERY", instance("kubernetes", List.of("FULL", "INCREMENTAL"), grants, List.of(), caps, null)),
                new Case("POINT_IN_TIME_READ", instance("kubernetes", List.of("FULL"), grants, List.of("POINT_IN_TIME"),
                        List.of("FULL_DISCOVERY"), null)),
                new Case("CHANGE_BRACKETING", instance("kubernetes", List.of("FULL"), grants, List.of("BRACKETED"), caps, null)),
                new Case("consistency", instance("kubernetes", List.of("FULL"), grants, List.of("SNAPSHOT"), caps, null)),
                new Case("FULL_DISCOVERY", instance("kubernetes", List.of("FULL"), grants, List.of(), List.of("PAGINATION"), null)),
                new Case("capabilities", instance("kubernetes", List.of("FULL"), grants, List.of(), List.of("FULL_DISCOVERY", "bad"), null)),
                new Case("grants", instance("kubernetes", List.of("FULL"), List.of(), List.of(), caps, null)),
                new Case("overlapping", instance("kubernetes", List.of("FULL"), List.of(NAMESPACES,
                        new Grant(List.of("namespace:beta"), List.of("k8s.secret"), List.of())), List.of(), caps, null)),
                new Case("partition", instance("kubernetes", List.of("FULL"), List.of(new Grant(List.of("namespace:*"),
                        List.of("k8s.role"), List.of())), List.of(), caps, null)),
                new Case("whole-source", instance("kubernetes", List.of("FULL"), List.of(CLUSTER,
                        new Grant(List.of("source"), List.of("k8s.role"), List.of())), List.of(), caps, null)),
                new Case("at least one type", instance("kubernetes", List.of("FULL"), List.of(new Grant(List.of("cluster"),
                        List.of(), List.of())), List.of(), caps, null)),
                new Case("object type", instance("kubernetes", List.of("FULL"), List.of(new Grant(List.of("cluster"),
                        List.of("Role"), List.of())), List.of(), caps, null)),
                new Case("source-identity", instance("kubernetes", List.of("FULL"), grants, List.of(), caps, "not an id")),
                new Case("source-identity is required", instance("kubernetes", List.of("FULL"), grants, List.of(), caps, null)),
                new Case("source-identity is required", instance("kubernetes", List.of("FULL"), grants, List.of(), caps, "")),
                new Case("source-identity is required", instance("postgresql", List.of("FULL"), grants, List.of(), caps, null)),
                new Case("source-identity is required", instance("active-directory", List.of("FULL"), grants, List.of(), caps, null)),
                new Case("source-identity is required", instance("keycloak", List.of("FULL"), List.of(new Grant(List.of("source"),
                        List.of("keycloak.user"), List.of())), List.of(), caps, null)),
                new Case("CHANGE_BRACKETING", instance("keycloak", List.of("FULL"), List.of(new Grant(List.of("source"),
                        List.of("keycloak.user"), List.of())), List.of("BRACKETED"), caps, "realm:0123")),
                new Case("source-identity is required", instance("midpoint", List.of("FULL"), grants, List.of(), caps, null)),
                new Case("partition", instance("active-directory", List.of("FULL"), List.of(new Grant(List.of("subtree:OU=Staff,DC=lab"),
                        List.of("ad.user"), List.of())), List.of(), caps, "S-1-5-21-1-2-3")));
        for (Case c : cases) {
            assertThatThrownBy(() -> ConnectorAuthorization.Policy.of("spiffe://identivyr.lab/read-plane/k8s", c.instance()))
                    .as(c.expected()).isInstanceOf(IllegalArgumentException.class).hasMessageContaining(c.expected());
        }
    }
}
