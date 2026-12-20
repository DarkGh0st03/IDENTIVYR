package io.identivyr.identity;

import static io.identivyr.identity.TestStates.HR;
import static io.identivyr.identity.TestStates.RUN;
import static io.identivyr.identity.TestStates.T;
import static io.identivyr.identity.TestStates.obj;
import static io.identivyr.identity.TestStates.standard;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.LinkState;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Results.ServiceAccountLink;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.identity.Vocabulary.EntityKind;
import io.identivyr.identity.Vocabulary.OperatorIndication;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * Kubernetes reference provenance (M1.4c corrective review, §4): every observed link of a reference to a
 * ServiceAccount is kept with its own provenance, whatever the reading order; none is selected, and no link
 * establishes a principal.
 */
class ReferenceProvenanceTest {

    static final String K8S = "k8s";
    static final Applicability C = Applicability.CONTEMPORARY;
    static final Applicability GONE = Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;

    static RelationshipState rel(String type, String fromType, String from, String toType, String to, Applicability a,
            boolean resolved, Applicability endpoint) {
        return new RelationshipState(K8S, type, new EndpointState(fromType, from, true, C, "namespace:team", RUN),
                new EndpointState(toType, to, resolved, resolved ? endpoint : null, "namespace:team", RUN), "namespace:team",
                a, List.of(), "present", null, RUN, T, null, null, null, IdentityConfidence.NOT_APPLICABLE);
    }

    /**
     * A binding subject {@code ServiceAccount team/batch}, linked to the ServiceAccount it named when the first
     * run observed it (uid-1, since deleted), to its recreation under the same namespace and name (uid-2), and
     * to a UID the projection does not hold (uid-3).
     */
    static EvaluationTest.FakeSession recreated(long seed) {
        EvaluationTest.FakeSession s = EvaluationTest.lab(1).source(K8S, "kubernetes", true);
        List<ObjectState> objects = List.of(
                obj(K8S, "k8s.role-binding", "rb-1", C, "name", "batch-reader"),
                obj(K8S, "k8s.binding-subject", "rb-1:0", C, "kind", "ServiceAccount", "name", "batch", "namespace", "team"),
                obj(K8S, "k8s.service-account", "uid-1", GONE, "name", "batch", "namespace", "team"),
                obj(K8S, "k8s.service-account", "uid-2", C, "name", "batch", "namespace", "team"));
        List<RelationshipState> rels = new ArrayList<>(List.of(
                rel("k8s.has-subject", "k8s.role-binding", "rb-1", "k8s.binding-subject", "rb-1:0", C, true, C),
                rel("k8s.subject-service-account", "k8s.binding-subject", "rb-1:0", "k8s.service-account", "uid-1", GONE,
                        true, GONE),
                rel("k8s.subject-service-account", "k8s.binding-subject", "rb-1:0", "k8s.service-account", "uid-2", C,
                        true, C),
                rel("k8s.subject-service-account", "k8s.binding-subject", "rb-1:0", "k8s.service-account", "uid-3",
                        Applicability.UNCERTAIN, false, null)));
        Collections.shuffle(rels, new Random(seed));
        s.objects(K8S, objects);
        s.relationships.put(K8S, rels);
        return s;
    }

    static PrincipalResult subject(CorrelationResult r) {
        return r.references().stream().filter(p -> p.ref().nativeId().equals("rb-1:0")).findFirst().orElseThrow();
    }

    @Test
    void everyLinkIsKeptWithItsOwnStateWhateverTheReadingOrder() {
        CorrelationResult first = IdentityCorrelation.evaluate(recreated(1), standard());
        List<ServiceAccountLink> links = subject(first).reference().serviceAccounts();
        assertThat(links).extracting(l -> l.serviceAccount().nativeId()).containsExactly("uid-1", "uid-2", "uid-3");
        assertThat(links).extracting(ServiceAccountLink::state)
                .containsExactly(LinkState.HISTORICAL, LinkState.CURRENT, LinkState.UNRESOLVED);
        assertThat(links.get(2).endpointApplicability()).isNull();
        for (long seed = 2; seed < 30; seed++) {
            CorrelationResult again = IdentityCorrelation.evaluate(recreated(seed), standard());
            assertThat(subject(again).reference()).isEqualTo(subject(first).reference());
            assertThat(again.contentDigest()).isEqualTo(first.contentDigest());
            assertThat(again.semanticDigest()).isEqualTo(first.semanticDigest());
        }
    }

    @Test
    void aLinkNeverEstablishesAPrincipal() {
        CorrelationResult r = IdentityCorrelation.evaluate(recreated(1), standard());
        PrincipalResult s = subject(r);
        assertThat(s.entityKind()).isEqualTo(EntityKind.PRINCIPAL_REFERENCE);
        assertThat(s.association().outcome()).isIn(CorrelationOutcome.UNSUPPORTED, CorrelationOutcome.NOT_APPLICABLE);
        assertThat(s.association().identityId()).isNull();
        assertThat(s.reference().kind()).isEqualTo("ServiceAccount");
        // The ServiceAccounts are principals of their own, each with its own evidence; none is merged.
        assertThat(r.principals()).filteredOn(p -> p.ref().source().equals(K8S)).extracting(p -> p.ref().nativeId())
                .containsExactly("uid-1", "uid-2");
        assertThat(r.principals()).filteredOn(p -> p.ref().source().equals(K8S))
                .allSatisfy(p -> assertThat(p.classification().operator()).isEqualTo(OperatorIndication.NON_HUMAN_BY_NATIVE_TYPE));
        assertThat(r.principals()).filteredOn(p -> p.ref().nativeId().equals("uid-1"))
                .extracting(p -> p.evidence().applicability()).containsExactly(GONE);
    }

    @Test
    void linksBeyondTheNestedBoundAreRefused() {
        IdentityConfiguration two = new IdentityConfiguration(Optional.of(HR), true, standard().rules(),
                EvaluationBounds.laboratory().withMaxNestedEntries(2));
        assertThatThrownBy(() -> IdentityCorrelation.evaluate(recreated(1), two))
                .hasMessageStartingWith("bound:max-nested-entries").hasMessageContaining("ServiceAccount links");
    }

    @Test
    void theLinkStateFollowsItsOwnEvidence() {
        assertThat(LinkState.of(C, true, C)).isEqualTo(LinkState.CURRENT);
        assertThat(LinkState.of(Applicability.UNCERTAIN, true, C)).isEqualTo(LinkState.UNCERTAIN);
        assertThat(LinkState.of(C, true, Applicability.UNKNOWN)).isEqualTo(LinkState.UNCERTAIN);
        assertThat(LinkState.of(GONE, true, C)).isEqualTo(LinkState.HISTORICAL);
        assertThat(LinkState.of(C, true, Applicability.HISTORICAL_ONLY)).isEqualTo(LinkState.HISTORICAL);
        assertThat(LinkState.of(C, false, null)).isEqualTo(LinkState.UNRESOLVED);
    }
}
