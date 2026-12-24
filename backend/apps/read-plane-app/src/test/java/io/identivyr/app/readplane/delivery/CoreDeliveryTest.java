package io.identivyr.app.readplane.delivery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.app.readplane.FakeCore;
import io.identivyr.app.readplane.ReadPlanePki;
import io.identivyr.app.readplane.delivery.CoreDelivery.CompletionWait;
import io.identivyr.connector.spi.DeliveryException;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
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
    private static final Duration TIMEOUT = Duration.ofSeconds(30); // a first handshake on a busy machine can take more than 5 s
    private static final Duration BACKOFF = Duration.ofMillis(50);
    private static final CompletionWait WAIT = new CompletionWait(Duration.ofSeconds(30), Duration.ofMillis(200), 20);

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
            assertThatThrownBy(() -> new CoreDelivery(URI.create(endpoint), tls, TIMEOUT, BACKOFF, WAIT))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> tls(PKI.readPlane, "https://core.example")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("ADR-047: a core that publishes at once (200, 201) is asked once, as before")
    void aSynchronousCoreIsAskedOnce() throws Exception {
        for (int status : new int[] {200, 201}) {
            try (FakeCore core = core().respondToCompletion(status, 500)) {
                delivery(core.endpoint(), ReadPlanePki.CORE).complete(COMPLETION);
                assertThat(core.received()).hasSize(1);
            }
        }
    }

    @Test
    @DisplayName("ADR-047: 202 is not a publication; the same completion is repeated until the core says it is published")
    void receivedIsNotPublished() throws Exception {
        try (FakeCore core = core().respondToCompletion(202, 202, 202, 200)) {
            delivery(core.endpoint(), ReadPlanePki.CORE).complete(COMPLETION);
            assertThat(core.received()).hasSize(4).allSatisfy(r -> {
                assertThat(r.method()).isEqualTo("PUT");
                assertThat(r.path()).isEqualTo("/service/v1/observation-runs/" + COMPLETION.run() + "/completion");
                assertThat(r.body()).isEqualTo(CanonicalJson.write(ObservationWireFormat.encode(COMPLETION)));
            });
        }
    }

    @Test
    @DisplayName("ADR-047: the pause between two requests grows up to its limit")
    void thePauseGrows() throws Exception {
        try (FakeCore core = core().respondToCompletion(202, 202, 202, 202, 202, 200)) {
            long start = System.nanoTime();
            delivery(core.endpoint(), ReadPlanePki.CORE).complete(COMPLETION);
            // 50 + 100 + 200 + 200 + 200 ms; without growth 250 ms, without its limit 1550 ms
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(750), Duration.ofMillis(1500));
        }
    }

    @Test
    @DisplayName("ADR-047: a lost first answer and a core that restarts while it publishes are survived")
    void lostAnswersAndARestart() throws Exception {
        try (FakeCore core = core().respondToCompletion(FakeCore.LOST, 202, 503, FakeCore.LOST, 503, 502, 503, 202, 200)) {
            delivery(core.endpoint(), ReadPlanePki.CORE).complete(COMPLETION);
            // The JDK client may itself repeat an idempotent request whose connection ended without an answer.
            assertThat(core.received()).hasSizeBetween(9, 11);
            assertThat(core.received().stream().map(FakeCore.Received::body).distinct()).hasSize(1);
        }
    }

    @Test
    @DisplayName("ADR-047: once the core has the completion, an interruption and a time limit that a pause oversteps leave it pending")
    void pendingWhateverEndsTheWait() throws Exception {
        try (FakeCore core = core().respondAlways(202)) {
            Thread caller = Thread.currentThread();
            for (int third : new int[] {FakeCore.SLOW, 202}) { // during a request, and during the pause of 200 ms after one
                core.respondToCompletion(202, 202, third);
                CoreDelivery delivery = new CoreDelivery(core.endpoint(), tls(PKI.readPlane, ReadPlanePki.CORE), TIMEOUT, BACKOFF,
                        new CompletionWait(Duration.ofMinutes(5), Duration.ofMinutes(1), 1000));
                int from = core.received().size();
                Thread interrupter = Thread.ofPlatform().start(() -> {
                    while (core.received().size() < from + 3) {
                        Thread.onSpinWait();
                    }
                    try {
                        Thread.sleep(60);
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                    caller.interrupt();
                });
                assertCompletionFails(delivery, "delivery.completion-pending", true);
                assertThat(Thread.interrupted()).isTrue();
                interrupter.join();
            }
            // With pauses of 1 ms and little time, some of these waits end while a pause lasts longer than it was asked to.
            CoreDelivery tight = new CoreDelivery(core.endpoint(), tls(PKI.readPlane, ReadPlanePki.CORE), TIMEOUT, Duration.ofMillis(1),
                    new CompletionWait(Duration.ofMillis(8), Duration.ofMillis(1), 1000));
            // On a busy machine a first request can fail before it is answered: then the core is unreachable, and the cause says why.
            // A core that has the completion is never called unreachable: that would have no failure to name.
            int pending = 0;
            for (int i = 0; i < 600 && pending < 300; i++) {
                DeliveryException e = catchThrowableOfType(DeliveryException.class, () -> tight.complete(COMPLETION));
                assertThat(e.retryable()).isTrue();
                if (e.code().equals("delivery.completion-pending")) {
                    pending++;
                } else {
                    assertThat(e).extracting(DeliveryException::code).isEqualTo("delivery.unreachable");
                    assertThat(e).hasCauseInstanceOf(DeliveryException.class);
                }
            }
            assertThat(pending).isEqualTo(300);
        }
    }

    @Test
    @DisplayName("ADR-047: a handshake that fails is final before the receipt, and a core that is away after it")
    void aHandshakeThatFailsAfterTheReceipt() throws Exception {
        FakeCore core = FakeCore.start(PKI.core, PKI.truststore(), TestPorts.reserve()).respondAlways(202);
        AtomicInteger handshakes = new AtomicInteger();
        Thread replacement = Thread.ofPlatform().daemon().start(() -> {
            while (core.received().size() < 2) {
                Thread.onSpinWait();
            }
            int port = core.endpoint().getPort();
            core.close();
            try (ServerSocket socket = new ServerSocket(port)) {
                while (true) {
                    try (Socket s = socket.accept()) {
                        s.getInputStream().read();
                        handshakes.incrementAndGet();
                        s.getOutputStream().write(new byte[] {21, 3, 3, 0, 2, 2, 40}); // the alert handshake_failure
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        URI endpoint = core.endpoint();
        CoreDelivery delivery = new CoreDelivery(endpoint, tls(PKI.readPlane, ReadPlanePki.CORE), TIMEOUT, BACKOFF,
                new CompletionWait(Duration.ofSeconds(3), Duration.ofMillis(200), 1000));
        assertCompletionFails(delivery, "delivery.completion-pending", true);
        assertThat(replacement.isAlive()).isTrue();
        assertThat(handshakes.get()).isGreaterThan(1);
        assertCompletionFails(delivery(endpoint, ReadPlanePki.CORE), "delivery.tls-handshake-failed", false);
    }

    @Test
    @DisplayName("ADR-047: before the core has the completion, transient failures are given up after three attempts")
    void aCompletionThatIsNeverReceived() throws Exception {
        try (FakeCore core = core().respondAlways(503)) {
            assertCompletionFails(delivery(core.endpoint(), ReadPlanePki.CORE), "delivery.core-unavailable", true);
            assertThat(core.received()).hasSize(3);
        }
    }

    @Test
    @DisplayName("ADR-047: a refusal, a failed publication and a conflict are told apart, and end the wait at once")
    void refusalsAfterTheReceipt() throws Exception {
        try (FakeCore core = core().respondToCompletion(202, 403, 200)) {
            assertCompletionFails(delivery(core.endpoint(), ReadPlanePki.CORE), "delivery.unauthorized", false);
            assertThat(core.received()).hasSize(2);
        }
        try (FakeCore core = core().conflict("{\"error\":\"publication-failed\"}").respondToCompletion(202, 409, 200)) {
            assertCompletionFails(delivery(core.endpoint(), ReadPlanePki.CORE), "delivery.publication-failed", false);
            assertThat(core.received()).hasSize(2);
        }
        try (FakeCore core = core().respondToCompletion(409, 200)) {
            assertCompletionFails(delivery(core.endpoint(), ReadPlanePki.CORE), "delivery.conflict", false);
            assertThat(core.received()).hasSize(1);
        }
    }

    @Test
    @DisplayName("ADR-047: the wait ends at its time limit and at its number of requests, and says that nothing is known yet")
    void theWaitIsBounded() throws Exception {
        try (FakeCore core = core().respondAlways(202)) {
            CoreDelivery bySeconds = new CoreDelivery(core.endpoint(), tls(PKI.readPlane, ReadPlanePki.CORE), TIMEOUT, BACKOFF,
                    new CompletionWait(Duration.ofSeconds(1), Duration.ofMillis(200), 1000));
            long start = System.nanoTime();
            assertCompletionFails(bySeconds, "delivery.completion-pending", true);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(700), Duration.ofSeconds(3));
            int requests = core.received().size();
            assertThat(requests).isBetween(3, 8);
            CoreDelivery byRequests = new CoreDelivery(core.endpoint(), tls(PKI.readPlane, ReadPlanePki.CORE), TIMEOUT, BACKOFF,
                    new CompletionWait(Duration.ofMinutes(5), Duration.ofMillis(60), 5));
            assertCompletionFails(byRequests, "delivery.completion-pending", true);
            assertThat(core.received()).hasSize(requests + 5);
        }
        for (Duration timeout : List.of(Duration.ZERO, Duration.ofSeconds(-1), Duration.ofMinutes(61))) {
            assertThatThrownBy(() -> CompletionWait.upTo(timeout)).isInstanceOf(IllegalArgumentException.class);
        }
    }

    private static final RunCompletion COMPLETION = completion();

    private static RunCompletion completion() {
        List<Coverage> coverage = List.of(Coverage.of(new ObjectType("hr.employee"), CoverageStatus.COMPLETE,
                ConsistencyClass.POINT_IN_TIME, 0, 0));
        return new RunCompletion(RunId.random(), RunOutcome.of(coverage), RunCompletion.consistencyOf(coverage), 0, 0, 0, coverage,
                List.of(), Optional.empty(), Optional.empty(), Optional.empty(), Instant.parse("2026-12-01T09:01:00Z"));
    }

    private static FakeCore core() throws Exception {
        return FakeCore.start(PKI.core, PKI.truststore());
    }

    private static void assertCompletionFails(CoreDelivery delivery, String code, boolean retryable) {
        assertThatThrownBy(() -> delivery.complete(COMPLETION)).isInstanceOfSatisfying(DeliveryException.class, e -> {
            assertThat(e.code()).isEqualTo(code);
            assertThat(e.retryable()).isEqualTo(retryable);
        });
    }

    private static RunStart start() {
        return new RunStart(RunId.random(), new SourceSystemKey("hr"), new ConnectorInstanceId("hr-csv-1"), "hr-csv", "0.1.0",
                DiscoveryMode.FULL, Optional.empty(),
                CoverageBoundary.wholeSource(new SourceSystemKey("hr"), List.of(new ObjectType("hr.employee"))),
                Set.of("FULL_DISCOVERY"), Instant.parse("2026-12-01T09:00:00Z"));
    }

    private static CoreDelivery delivery(URI endpoint, String coreIdentity) throws Exception {
        return new CoreDelivery(endpoint, tls(PKI.readPlane, coreIdentity), TIMEOUT, BACKOFF, WAIT);
    }

    private static SSLContext tls(Store client, String coreIdentity) throws Exception {
        return ServiceTls.clientContext(client.path(), client.password(), PKI.truststore().path(), PKI.truststore().password(),
                coreIdentity);
    }
}
