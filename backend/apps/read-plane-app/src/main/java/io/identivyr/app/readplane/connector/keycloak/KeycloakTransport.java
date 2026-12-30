package io.identivyr.app.readplane.connector.keycloak;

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
import java.util.Arrays;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

/**
 * How the Keycloak connector reaches the server. It has two operations: signing in, which is the only {@code POST} and
 * goes to the token address of the observed realm, and a {@code GET} of a {@link Route}. There is no operation that
 * takes an address, so nothing outside the closed list of routes can be asked for.
 */
interface KeycloakTransport {

    /** Largest answer accepted for one request. */
    int MAX_BODY_BYTES = 8 * 1024 * 1024;

    /** An answer larger than {@link #MAX_BODY_BYTES}: asking again would not make it smaller. */
    final class TooLargeException extends IOException {
        TooLargeException() {
            super("the answer exceeds the limit");
        }
    }

    /** Status, body, and how long the server asks to wait before the next request; zero if it does not say. */
    record Response(int status, byte[] body, Duration retryAfter) {
    }

    /** Signs in with the client's own credential (grant {@code client_credentials}); the answer holds the access token. */
    Response signIn() throws IOException, InterruptedException;

    Response get(Route route, String accessToken) throws IOException, InterruptedException;

    /**
     * Whether an answer contains the credential this transport signs in with. The connector asks it only about its own
     * client: a Keycloak that shows this secret would show those of the other clients too.
     */
    boolean showsOwnCredential(byte[] body);

    /**
     * HTTPS to the server: TLS 1.3, trusting only the authority in {@code caFile}, with host name verification. The
     * client secret is read from {@code secretFile} when the transport is created; it is sent only to the token address
     * and an access token only to this server, and redirects are never followed.
     */
    static KeycloakTransport https(URI server, String realm, String clientId, Path caFile, Path secretFile, Duration timeout)
            throws IOException, GeneralSecurityException {
        if (!"https".equals(server.getScheme()) || server.getHost() == null || server.getRawPath() != null && !server.getRawPath().isEmpty()
                || server.getRawQuery() != null || server.getRawFragment() != null || server.getRawUserInfo() != null) {
            throw new IllegalArgumentException("the server must be an https origin without path, query or user info");
        }
        String secret = Files.readString(secretFile, StandardCharsets.US_ASCII).strip();
        // A short secret could appear in an answer by chance, and could be guessed. JSON writes a quote or a backslash in
        // another form, in which this secret would not be recognised.
        if (!Pattern.matches("[!#-\\[\\]-~]{16,512}", secret)) {
            throw new IllegalArgumentException("the client secret file is empty, malformed, holds fewer than 16 characters, or a quote or backslash");
        }
        SSLContext tls = ServiceTls.trusting(caFile);
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        HttpClient client = HttpClient.newBuilder().sslContext(tls).sslParameters(parameters)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout).build();
        URI token = server.resolve("/realms/" + Route.encode(realm) + "/protocol/openid-connect/token");
        String form = "grant_type=client_credentials&client_id=" + Route.encode(clientId) + "&client_secret=" + Route.encode(secret);
        byte[] own = secret.getBytes(StandardCharsets.US_ASCII);
        return new KeycloakTransport() {

            @Override
            public Response signIn() throws IOException, InterruptedException {
                return send(HttpRequest.newBuilder(token).header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.US_ASCII)));
            }

            @Override
            public Response get(Route route, String accessToken) throws IOException, InterruptedException {
                return send(HttpRequest.newBuilder(server.resolve(route.path())).header("Authorization", "Bearer " + accessToken).GET());
            }

            @Override
            public boolean showsOwnCredential(byte[] body) {
                return contains(body, own);
            }

            private Response send(HttpRequest.Builder request) throws IOException, InterruptedException {
                HttpResponse<InputStream> response = client.send(request.timeout(timeout).header("Accept", "application/json").build(),
                        HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream in = response.body()) {
                    byte[] body = in.readNBytes(MAX_BODY_BYTES + 1);
                    if (body.length > MAX_BODY_BYTES) {
                        throw new TooLargeException();
                    }
                    return new Response(response.statusCode(), body, response.headers().firstValue("Retry-After").map(String::strip)
                            .filter(h -> h.matches("[0-9]{1,9}")).map(h -> Duration.ofSeconds(Long.parseLong(h))).orElse(Duration.ZERO));
                }
            }
        };
    }

    static boolean contains(byte[] body, byte[] wanted) {
        for (int i = 0; i + wanted.length <= body.length; i++) {
            if (body[i] == wanted[0] && Arrays.equals(body, i, i + wanted.length, wanted, 0, wanted.length)) {
                return true;
            }
        }
        return false;
    }
}
