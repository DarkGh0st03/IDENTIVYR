package io.identivyr.app.executor.http;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * HTTPS to one fixed server: its certificate checked against the given trust and its host name, no redirect ever
 * followed (a credential never goes anywhere else), the answer bounded in size, and one time limit for the whole
 * exchange, body included. A request is sent once: the JDK client repeats only {@code GET} by itself.
 */
public final class BoundedHttp {

    static final int MAX_BODY_BYTES = 1024 * 1024;

    /** An answer. */
    public record Response(int status, byte[] body) {
    }

    private final HttpClient client;
    private final URI server;
    private final Duration timeout;

    /** @param server an https origin: no path, query or user information */
    public BoundedHttp(URI server, SSLContext tls, Duration timeout, String... protocols) {
        if (!"https".equals(server.getScheme()) || server.getHost() == null || !"".equals(server.getRawPath())
                || server.getRawQuery() != null || server.getRawFragment() != null || server.getRawUserInfo() != null) {
            throw new IllegalArgumentException("a server must be an https origin without path, query or user info");
        }
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(protocols);
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        this.client = HttpClient.newBuilder().sslContext(tls).sslParameters(parameters).connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build();
        this.server = server;
        this.timeout = timeout;
    }

    public HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(server.resolve(path)).header("Accept", "application/json");
    }

    /** Sends the request. An {@link IOException} says nothing about whether the server received or carried it out. */
    public Response send(HttpRequest request) throws IOException {
        CompletableFuture<HttpResponse<byte[]>> exchange = client.sendAsync(request,
                HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofByteArray(), MAX_BODY_BYTES));
        try {
            HttpResponse<byte[]> response = exchange.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            return new Response(response.statusCode(), response.body());
        } catch (TimeoutException e) {
            exchange.cancel(true);
            throw new HttpTimeoutException("no complete answer in time");
        } catch (ExecutionException e) {
            throw new IOException("the exchange failed", e.getCause());
        } catch (InterruptedException e) {
            exchange.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }
}
