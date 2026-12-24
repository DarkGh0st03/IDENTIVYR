package io.identivyr.app.readplane.delivery;

import io.identivyr.connector.spi.Delivery;
import io.identivyr.connector.spi.DeliveryException;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunStart;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;

/**
 * Delivers runs to the core's observation-ingest listener over mutual TLS (M1.1; the read plane
 * pushes, the core accepts only authenticated service peers).
 *
 * <p>Every request is an idempotent {@code PUT} of canonical JSON, so a request whose response was
 * lost is safely repeated: up to {@value #ATTEMPTS} attempts for failures that may be transient (no
 * connection, timeout, 5xx). A TLS handshake failure, a refusal (4xx) or a conflict is never retried.
 * A completion is also repeated to learn its outcome, which the core decides after it received it (ADR-047).
 * Nothing but run identifiers and status codes is ever logged or reported.
 */
public final class CoreDelivery implements Delivery {

    static final int ATTEMPTS = 3;
    /** The core's answer for a completion that it received and could not publish (ADR-047). */
    static final String PUBLICATION_FAILED = "{\"error\":\"publication-failed\"}";

    /**
     * How long an outcome is waited for.
     *
     * @param timeout from the first request on
     * @param maxPause the longest pause between two requests
     * @param maxRequests how many requests are made at most, whatever the times
     */
    public record CompletionWait(Duration timeout, Duration maxPause, int maxRequests) {

        public CompletionWait {
            if (timeout.compareTo(Duration.ZERO) <= 0 || timeout.compareTo(Duration.ofHours(1)) > 0) {
                throw new IllegalArgumentException("the completion timeout must be positive and at most one hour");
            }
            if (maxPause.compareTo(Duration.ZERO) <= 0 || maxRequests < 1) {
                throw new IllegalArgumentException("the pause and the number of requests must be positive");
            }
        }

        /** Up to {@code timeout}, with pauses of at most 10 s and at most 500 requests. */
        public static CompletionWait upTo(Duration timeout) {
            return new CompletionWait(timeout, Duration.ofSeconds(10), 500);
        }
    }

    private final HttpClient http;
    private final URI endpoint;
    private final Duration timeout;
    private final Duration backoff;
    private final CompletionWait waiting;

    public CoreDelivery(URI endpoint, SSLContext tls, Duration timeout, Duration backoff, CompletionWait waiting) {
        if (!"https".equals(endpoint.getScheme()) || endpoint.getRawQuery() != null || endpoint.getRawFragment() != null) {
            throw new IllegalArgumentException("the core endpoint must be an https URL without query or fragment");
        }
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        this.http = HttpClient.newBuilder()
                .sslContext(tls)
                .sslParameters(parameters)
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
        this.endpoint = endpoint;
        this.timeout = timeout;
        this.backoff = backoff;
        this.waiting = waiting;
    }

    @Override
    public void start(RunStart start) throws DeliveryException {
        put("/service/v1/observation-runs/" + start.run(), CanonicalJson.write(ObservationWireFormat.encode(start)));
    }

    @Override
    public void batch(ObservationBatch batch) throws DeliveryException {
        put("/service/v1/observation-runs/" + batch.run() + "/batches/" + batch.sequence(),
                CanonicalJson.write(ObservationWireFormat.encode(batch)));
    }

    /**
     * Hands over the completion and waits for its outcome. {@code 202} means that the core stored it and has
     * not decided it yet, which is <b>not</b> a publication: the same request is sent again, with a growing
     * pause, until the core answers {@code 200} or {@code 201} (published, or closed as the failed discovery it
     * reports) or refuses. A core that answers at once, as before ADR-047, is never asked twice.
     *
     * @throws DeliveryException {@code delivery.completion-pending} if the core has the completion and the limits
     *     of {@link CompletionWait} are reached: the run may still be published, without this command
     */
    @Override
    public void complete(RunCompletion completion) throws DeliveryException {
        String path = "/service/v1/observation-runs/" + completion.run() + "/completion";
        String json = CanonicalJson.write(ObservationWireFormat.encode(completion));
        long start = System.nanoTime();
        boolean received = false;
        int failures = 0;
        DeliveryException last = null; // why the core does not have the completion yet
        Duration pause = backoff;
        for (int request = 1;; request++) {
            Duration left = waiting.timeout().minusNanos(System.nanoTime() - start);
            if (request > 1 && !left.isPositive()) { // the pause can last longer than it was asked to
                throw new DeliveryException(received ? "delivery.completion-pending" : "delivery.unreachable", true, last);
            }
            // The first request always has its full time: until it is answered there is nothing to wait for.
            Duration limit = request == 1 || left.compareTo(timeout) > 0 ? timeout : left;
            try {
                int status = send(path, json, limit);
                if (status == 200 || status == 201) {
                    return;
                }
                if (status != 202) {
                    throw classify(status);
                }
                received = true;
                last = null;
            } catch (DeliveryException e) {
                last = received ? null : e;
                // Before the core said that it has the completion, a failure is what it is for any other request.
                // Afterwards a core that is away for a while has lost nothing, and it is asked again.
                // So does one whose connection ends during the handshake; an interruption says nothing of the run.
                boolean away = e.retryable() || e.code().equals("delivery.tls-handshake-failed");
                if (received && e.code().equals("delivery.interrupted")) {
                    throw new DeliveryException("delivery.completion-pending", true, e);
                }
                if (received ? !away : !e.retryable() || ++failures == ATTEMPTS) {
                    throw e;
                }
            }
            left = waiting.timeout().minusNanos(System.nanoTime() - start);
            if (request >= waiting.maxRequests() || left.compareTo(pause) <= 0) {
                throw new DeliveryException(received ? "delivery.completion-pending" : "delivery.unreachable", true, last);
            }
            try {
                pause(pause);
            } catch (DeliveryException e) {
                throw received ? new DeliveryException("delivery.completion-pending", true, e) : e;
            }
            pause = pause.multipliedBy(2).compareTo(waiting.maxPause()) < 0 ? pause.multipliedBy(2) : waiting.maxPause();
        }
    }

    private void put(String path, String json) throws DeliveryException {
        DeliveryException last = null;
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            if (attempt > 1) {
                pause(backoff.multipliedBy(attempt - 1));
            }
            try {
                int status = send(path, json, timeout);
                if (status == 200 || status == 201) {
                    return;
                }
                last = classify(status);
            } catch (DeliveryException e) {
                last = e;
            }
            if (!last.retryable()) {
                throw last;
            }
        }
        throw last;
    }

    /** One request; the status it was answered with, or a {@link DeliveryException} if there was no usable answer. */
    private int send(String path, String json, Duration limit) throws DeliveryException {
        HttpRequest request = HttpRequest.newBuilder(endpoint.resolve(path))
                .timeout(limit)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        try {
            // Only a conflict's body is read, and little of it: it tells a refused delivery from a failed publication.
            HttpResponse<String> response = http.send(request, answer -> answer.statusCode() == 409
                    ? HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8), 1024).apply(answer)
                    : HttpResponse.BodySubscribers.replacing(""));
            if (response.statusCode() == 409 && response.body().equals(PUBLICATION_FAILED)) {
                throw new DeliveryException("delivery.publication-failed", false);
            }
            return response.statusCode();
        } catch (SSLHandshakeException e) {
            throw new DeliveryException("delivery.tls-handshake-failed", false, e);
        } catch (IOException e) {
            throw new DeliveryException("delivery.unreachable", true, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DeliveryException("delivery.interrupted", false, e);
        }
    }

    private static void pause(Duration duration) throws DeliveryException {
        try {
            Thread.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DeliveryException("delivery.interrupted", false, e);
        }
    }

    static DeliveryException classify(int status) {
        return switch (status) {
            case 401, 403 -> new DeliveryException("delivery.unauthorized", false);
            case 404 -> new DeliveryException("delivery.unknown-run", false);
            case 409 -> new DeliveryException("delivery.conflict", false);
            case 400, 411, 413, 415, 422 -> new DeliveryException("delivery.rejected", false);
            default -> status >= 500
                    ? new DeliveryException("delivery.core-unavailable", true)
                    : new DeliveryException("delivery.unexpected-status", false);
        };
    }
}
