package io.identivyr.app.readplane.connector.midpoint;

import io.identivyr.platform.security.ServiceTls;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Base64;
import java.util.OptionalLong;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/** How the midPoint connector reaches the server: it can only send a {@link Question}, never an address of a caller's choice. */
interface MidpointTransport {

    /** Largest answer accepted for one request. */
    int MAX_BODY_BYTES = 16 * 1024 * 1024;

    /** An answer larger than {@link #MAX_BODY_BYTES}: asking again would not make it smaller. */
    final class TooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        TooLargeException() {
            super("the answer exceeds the limit");
        }
    }

    /**
     * @param total how many objects the search has in all, if midPoint says it
     * @param retryAfter how long the server asks to wait before the next request; zero if it does not say
     */
    record Response(int status, byte[] body, OptionalLong total, Duration retryAfter) {
    }

    Response ask(Question question) throws IOException, InterruptedException;

    /**
     * HTTPS to the server: TLS 1.3, trusting only the authority in {@code caFile}, with host name verification. The password
     * is read from {@code passwordFile} when the transport is created. midPoint keeps no session for its REST service, so it
     * goes with every request, to this server only; redirects are never followed.
     */
    static MidpointTransport https(URI server, String user, Path caFile, Path passwordFile, Duration timeout)
            throws IOException, GeneralSecurityException {
        if (!"https".equals(server.getScheme()) || server.getHost() == null || server.getRawPath() != null && !server.getRawPath().isEmpty()
                || server.getRawQuery() != null || server.getRawFragment() != null || server.getRawUserInfo() != null) {
            throw new IllegalArgumentException("the server must be an https origin without path, query or user info");
        }
        String password = Files.readString(passwordFile, StandardCharsets.US_ASCII).strip();
        if (!Pattern.matches("[!-~]{16,512}", password)) {
            throw new IllegalArgumentException("the password file is empty, malformed or holds fewer than 16 characters");
        }
        SSLContext tls = ServiceTls.trusting(caFile);
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        HttpClient client = HttpClient.newBuilder().sslContext(tls).sslParameters(parameters)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout).build();
        String authorization = "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.US_ASCII));
        return question -> {
            HttpRequest.Builder request = HttpRequest.newBuilder(server.resolve(question.path())).timeout(timeout)
                    .header("Accept", "application/json").header("Authorization", authorization);
            if (question.body().isPresent()) {
                request.header("Content-Type", "application/json");
            }
            request.method(question.method(), question.body().map(b -> HttpRequest.BodyPublishers.ofString(b, StandardCharsets.US_ASCII))
                    .orElseGet(HttpRequest.BodyPublishers::noBody));
            HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = response.body()) {
                byte[] body = in.readNBytes(MAX_BODY_BYTES + 1);
                if (body.length > MAX_BODY_BYTES) {
                    throw new TooLargeException();
                }
                return new Response(response.statusCode(), body, number(response, "X-Total-Count"),
                        Duration.ofSeconds(number(response, "Retry-After").orElse(0)));
            }
        };
    }

    private static OptionalLong number(HttpResponse<?> response, String header) {
        return response.headers().firstValue(header).map(String::strip).filter(h -> h.matches("[0-9]{1,9}"))
                .map(h -> OptionalLong.of(Long.parseLong(h))).orElse(OptionalLong.empty());
    }
}
