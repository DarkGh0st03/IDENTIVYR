package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.kubernetes.CredentialsKubernetes.Report;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Decoding the connector's chunked JSON string-array for the Secret names a ServiceAccount refers to, and the rows of of(). */
class CredentialsKubernetesTest {

    private static final UUID RUN = new UUID(7, 7);
    private static final SourceState SOURCE = RbacWorld.source(IdentityConfidence.CONFIRMED);

    private static ObjectState sa(String id, String partition, Applicability a, Map<String, String> facts) {
        return new ObjectState(SOURCE.source(), "k8s.service-account", id, partition, a, List.of(), "OBSERVED",
                new FactVersion(1, RUN, RUN, Instant.EPOCH, facts),
                a == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN ? null : new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()),
                RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED);
    }

    private static Report of(List<ObjectState> objects) {
        return new CredentialsKubernetes().of(SOURCE, objects);
    }

    @Test
    void ofGivesOneRowPerReferencedSecretWithItsFieldAndNotObservedType() {
        Report r = of(List.of(sa("default/builder", "namespace:default", Applicability.CONTEMPORARY,
                Map.of("name", "builder", "referenced_objects", "[\"build-token\"]", "image_pull_refs", "[\"registry\"]", "automount", "true"))));
        assertThat(r.credentials()).hasSize(2);
        assertThat(r.credentials()).extracting(CredentialsKubernetes.Credential::field).containsExactlyInAnyOrder("secrets", "imagePullSecrets");
        assertThat(r.credentials()).allSatisfy(c -> {
            assertThat(c.namespace()).isEqualTo("default");
            assertThat(c.automount()).isTrue();
            assertThat(c.subjectName()).isEqualTo("builder");
        });
        assertThat(r.missing()).isEmpty();
    }

    @Test
    void aServiceAccountWhoseFactsWereNotReadIsNamedInMissingNotARow() {
        Report r = of(List.of(sa("default/ghost", "namespace:default", Applicability.UNCERTAIN, Map.of()))); // no name
        assertThat(r.credentials()).isEmpty();
        assertThat(r.missing()).anySatisfy(m -> assertThat(m.reason()).isEqualTo("k8s-service-account-not-read"));
    }

    @Test
    void anUnreadableReferenceListIsNamedInMissingNeverGuessed() {
        Report r = of(List.of(sa("default/x", "namespace:default", Applicability.CONTEMPORARY,
                Map.of("name", "x", "referenced_objects", "not-json", "image_pull_refs", "[]"))));
        assertThat(r.credentials()).isEmpty();
        assertThat(r.missing()).anySatisfy(m -> assertThat(m.reason()).isEqualTo("k8s-references-unreadable"));
    }

    @Test
    void aServiceAccountNotObservedInACompleteRunIsSkipped() {
        Report r = of(List.of(sa("default/gone", "namespace:default", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN,
                Map.of("name", "gone", "referenced_objects", "[\"t\"]", "image_pull_refs", "[]"))));
        assertThat(r.credentials()).isEmpty();
        assertThat(r.missing()).isEmpty();
    }

    @Test
    void parsesAPlainArray() {
        assertThat(CredentialsKubernetes.parseArray("[\"default-token\",\"builder-dockercfg\"]"))
                .containsExactly("default-token", "builder-dockercfg");
    }

    @Test
    void parsesAnEmptyArray() {
        assertThat(CredentialsKubernetes.parseArray("[]")).isEmpty();
    }

    @Test
    void unescapesQuotesBackslashesAndControls() {
        assertThat(CredentialsKubernetes.parseArray("[\"a\\\"b\",\"c\\\\d\",\"e\\u0009f\"]"))
                .containsExactly("a\"b", "c\\d", "e\tf");
    }

    @Test
    void aMalformedValueIsNullNotGuessed() {
        assertThat(CredentialsKubernetes.parseArray("not an array")).isNull();
        assertThat(CredentialsKubernetes.parseArray("[\"unterminated]")).isNull();
        assertThat(CredentialsKubernetes.parseArray("[\"a\" \"b\"]")).isNull();
        // Only the array-shape guard rejects these: a body not wrapped in [ ... ] is never read as if it were.
        assertThat(CredentialsKubernetes.parseArray("_\"a\"]")).isNull();
        assertThat(CredentialsKubernetes.parseArray("[\"a\"x")).isNull();
    }

    @Test
    void decodeReassemblesChunksInOrder() {
        // The connector splits one JSON array across name, name_2, name_3...
        Map<String, String> facts = Map.of("referenced_objects", "[\"aa", "referenced_objects_2", "a\",\"bb", "referenced_objects_3", "b\"]");
        assertThat(CredentialsKubernetes.decode(facts, "referenced_objects")).containsExactly("aaa", "bbb");
    }

    @Test
    void decodeAbsentIsEmptyAndMalformedIsNull() {
        assertThat(CredentialsKubernetes.decode(Map.of(), "referenced_objects")).isEmpty();
        assertThat(CredentialsKubernetes.decode(Map.of("referenced_objects", "garbage"), "referenced_objects")).isNull();
    }
}
