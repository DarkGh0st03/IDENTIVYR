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
 * Nothing but run identifiers and status codes is ever logged or reported.
 */
public final class CoreDelivery implements Delivery {

    static final int ATTEMPTS = 3;

    private final HttpClient http;
    private final URI endpoint;
    private final Duration timeout;
    private final Duration backoff;

    public CoreDelivery(URI endpoint, SSLContext tls, Duration timeout, Duration backoff) {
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

    @Override
    public void complete(RunCompletion completion) throws DeliveryException {
        put("/service/v1/observation-runs/" + completion.run() + "/completion",
                CanonicalJson.write(ObservationWireFormat.encode(completion)));
    }

    private void put(String path, String json) throws DeliveryException {
        HttpRequest request = HttpRequest.newBuilder(endpoint.resolve(path))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        DeliveryException last = null;
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            try {
                HttpResponse<Void> response = http.send(request, HttpResponse.BodyHandlers.discarding());
                int status = response.statusCode();
                if (status == 200 || status == 201) {
                    return;
                }
                last = classify(status);
            } catch (SSLHandshakeException e) {
                throw new DeliveryException("delivery.tls-handshake-failed", false, e);
            } catch (IOException e) {
                last = new DeliveryException("delivery.unreachable", true, e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new DeliveryException("delivery.interrupted", false, e);
            }
            if (!last.retryable()) {
                throw last;
            }
            if (attempt < ATTEMPTS) {
                try {
                    Thread.sleep(backoff.multipliedBy(attempt));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new DeliveryException("delivery.interrupted", false, e);
                }
            }
        }
        throw last;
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
