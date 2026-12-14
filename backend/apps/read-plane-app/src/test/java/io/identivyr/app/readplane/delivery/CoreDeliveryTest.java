package io.identivyr.app.readplane.delivery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.readplane.FakeCore;
import io.identivyr.app.readplane.ReadPlanePki;
import io.identivyr.connector.spi.DeliveryException;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.testsupport.TestServicePki.Store;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Delivery to the core over mutual TLS (M1.1): the read plane presents its service certificate,
 * accepts the core only by its exact service identity, sends idempotent PUTs of canonical JSON,
 * retries only what may be transient and never retries a refusal or a failed handshake.
 */
class CoreDeliveryTest {

    private static final ReadPlanePki PKI = ReadPlanePki.get();
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Duration BACKOFF = Duration.ofMillis(50);

    @Test
    @DisplayName("SR-015: delivers canonical JSON by PUT to the run's resources, authenticated by the read plane's certificate")
    void deliversOverMutualTls() throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            RunStart start = start();
            delivery(core.endpoint(), ReadPlanePki.CORE).start(start);

            assertThat(core.received()).singleElement().satisfies(r -> {
                assertThat(r.method()).isEqualTo("PUT");
                assertThat(r.path()).isEqualTo("/service/v1/observation-runs/" + start.run());
                assertThat(r.contentType()).startsWith("application/json");
                assertThat(r.body()).isEqualTo(CanonicalJson.write(ObservationWireFormat.encode(start)));
                assertThat(r.peer()).hasValue(ReadPlanePki.READ_PLANE);
            });
        }
    }

    @Test
    @DisplayName("SR-015: a server with another service identity is refused, even with a certificate from the service CA")
    void refusesAnotherServiceIdentity() throws Exception {
        try (FakeCore impostor = FakeCore.start(PKI.impostor, PKI.truststore())) {
            assertThatThrownBy(() -> delivery(impostor.endpoint(), ReadPlanePki.CORE).start(start()))
                    .isInstanceOfSatisfying(DeliveryException.class, e -> {
                        assertThat(e.code()).isEqualTo("delivery.tls-handshake-failed");
                        assertThat(e.retryable()).isFalse();
                    });
            assertThat(impostor.received()).isEmpty();
        }
    }

    @Test
    @DisplayName("SR-015: a server certificate from an untrusted CA is refused, whatever identity it claims")
    void refusesAnUntrustedServer() throws Exception {
        try (FakeCore untrusted = FakeCore.start(PKI.untrustedCore, PKI.truststore())) {
            assertThatThrownBy(() -> delivery(untrusted.endpoint(), ReadPlanePki.CORE).start(start()))
                    .isInstanceOfSatisfying(DeliveryException.class,
                            e -> assertThat(e.code()).isEqualTo("delivery.tls-handshake-failed"));
            assertThat(untrusted.received()).isEmpty();
        }
    }

    @Test
    @DisplayName("SR-016: transient failures are retried with the same idempotent request, up to three attempts")
    void retriesTransientFailures() throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respond(503, 502)) {
            delivery(core.endpoint(), ReadPlanePki.CORE).start(start());
            assertThat(core.received()).hasSize(3);
            assertThat(core.received().stream().map(FakeCore.Received::body).distinct()).hasSize(1);
        }
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondAlways(503)) {
            assertThatThrownBy(() -> delivery(core.endpoint(), ReadPlanePki.CORE).start(start()))
                    .isInstanceOfSatisfying(DeliveryException.class, e -> {
                        assertThat(e.code()).isEqualTo("delivery.core-unavailable");
                        assertThat(e.retryable()).isTrue();
                    });
            assertThat(core.received()).hasSize(3);
        }
    }

    @Test
    @DisplayName("SR-016: refusals and conflicts are reported once and never retried")
    void refusalsAreNotRetried() throws Exception {
        for (var expected : List.of(new Object[] {401, "delivery.unauthorized"}, new Object[] {403, "delivery.unauthorized"},
                new Object[] {404, "delivery.unknown-run"}, new Object[] {409, "delivery.conflict"},
                new Object[] {422, "delivery.rejected"}, new Object[] {302, "delivery.unexpected-status"})) {
            try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondAlways((Integer) expected[0])) {
                assertThatThrownBy(() -> delivery(core.endpoint(), ReadPlanePki.CORE).start(start()))
                        .isInstanceOfSatisfying(DeliveryException.class, e -> {
                            assertThat(e.code()).isEqualTo(expected[1]);
                            assertThat(e.retryable()).isFalse();
                        });
                assertThat(core.received()).hasSize(1);
            }
        }
    }

    @Test
    @DisplayName("SR-015: only an https endpoint without query or fragment is accepted; identities are validated")
    void endpointAndIdentityAreValidated() throws Exception {
        SSLContext tls = tls(PKI.readPlane, ReadPlanePki.CORE);
        for (String endpoint : List.of("http://127.0.0.1:1", "https://127.0.0.1:1/?x=1", "https://127.0.0.1:1/#f")) {
            assertThatThrownBy(() -> new CoreDelivery(URI.create(endpoint), tls, TIMEOUT, BACKOFF))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> tls(PKI.readPlane, "https://core.example")).isInstanceOf(IllegalArgumentException.class);
    }

    private static RunStart start() {
        return new RunStart(RunId.random(), new SourceSystemKey("hr"), new ConnectorInstanceId("hr-csv-1"), "hr-csv", "0.1.0",
                DiscoveryMode.FULL, Optional.empty(),
                CoverageBoundary.wholeSource(new SourceSystemKey("hr"), List.of(new ObjectType("hr.employee"))),
                Set.of("FULL_DISCOVERY"), Instant.parse("2026-12-01T09:00:00Z"));
    }

    private static CoreDelivery delivery(URI endpoint, String coreIdentity) throws Exception {
        return new CoreDelivery(endpoint, tls(PKI.readPlane, coreIdentity), TIMEOUT, BACKOFF);
    }

    private static SSLContext tls(Store client, String coreIdentity) throws Exception {
        return ServiceTls.clientContext(client.path(), client.password(), PKI.truststore().path(), PKI.truststore().password(),
                coreIdentity);
    }
}
