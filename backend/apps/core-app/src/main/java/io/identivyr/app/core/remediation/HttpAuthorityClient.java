package io.identivyr.app.core.remediation;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The authority's service channel: mutual TLS 1.3 to one pinned service identity, no redirects, small answers. An answer
 * that is not exactly what ADR-052 describes is no answer.
 */
final class HttpAuthorityClient implements AuthorityClient {

    private static final int MAX_ANSWER = 64 * 1024;
    private static final Pattern CODE = Pattern.compile("[a-z][a-z_]{0,63}");
    private static final Pattern WORD = Pattern.compile("[A-Z][A-Z_]{0,31}");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private final HttpClient http;
    private final URI endpoint;
    private final Duration timeout;

    HttpAuthorityClient(URI endpoint, SSLContext tls, Duration timeout) {
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        this.http = HttpClient.newBuilder().sslContext(tls).sslParameters(parameters).connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build();
        this.endpoint = endpoint;
        this.timeout = timeout;
    }

    @Override
    public void submit(UUID operation, String document, String impact, Checkpoint checkpoint) throws RefusedException, UnavailableException {
        accepted(put("/service/v1/operations/" + operation, Map.of("document", document, "impact", impact,
                "ledger", Map.of("sequence", checkpoint.sequence(), "hash", checkpoint.hash()))));
    }

    @Override
    public void checkpoint(Checkpoint checkpoint) throws RefusedException, UnavailableException {
        accepted(put("/service/v1/checkpoints/" + checkpoint.sequence(), Map.of("hash", checkpoint.hash())));
    }

    @Override
    public Optional<Status> status(UUID operation) throws UnavailableException {
        Answer answer = send(request("/service/v1/operations/" + operation).GET().build());
        if (answer.status() == 404 && "not_found".equals(answer.error())) {
            return Optional.empty();
        }
        if (answer.status() != 200) {
            throw new UnavailableException("status " + answer.status());
        }
        try {
            JsonNode body = JSON.readTree(answer.body());
            if (!operation.toString().equals(text(body, "operationId"))) {
                throw new UnavailableException("about another operation");
            }
            List<Attempt> attempts = new ArrayList<>();
            JsonNode listed = body.path("attempts");
            if (!listed.isArray()) {
                throw new UnavailableException("no attempts");
            }
            for (JsonNode a : listed.values()) {
                boolean open = a.path("outcome").isNull();
                if (!a.path("number").isInt() || open != a.path("reportedAt").isNull()) {
                    throw new UnavailableException("an attempt is not valid");
                }
                attempts.add(new Attempt(a.path("number").asInt(), open ? null : match(text(a, "outcome"), WORD),
                        open ? null : Instant.parse(text(a, "reportedAt"))));
            }
            return Optional.of(new Status(match(text(body, "digest"), DIGEST), match(text(body, "state"), WORD), attempts));
        } catch (JacksonException | DateTimeException e) {
            throw new UnavailableException("not readable");
        }
    }

    private static String text(JsonNode object, String name) throws UnavailableException {
        JsonNode value = object.path(name);
        if (!value.isString()) {
            throw new UnavailableException("without " + name);
        }
        return value.asString();
    }

    private static String match(String value, Pattern pattern) throws UnavailableException {
        if (!pattern.matcher(value).matches()) {
            throw new UnavailableException("a value is not valid");
        }
        return value;
    }

    private static void accepted(Answer answer) throws RefusedException, UnavailableException {
        if (answer.status() == 200 || answer.status() == 201 || answer.status() == 204) {
            return;
        }
        // Only the authority's own refusal is one: a 4xx without its code comes from something else on the way.
        if (answer.error() != null && (answer.status() == 400 || answer.status() == 409)) {
            throw new RefusedException(answer.error());
        }
        throw new UnavailableException("status " + answer.status());
    }

    private Answer put(String path, Map<String, Object> body) throws UnavailableException {
        return send(request(path).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body), StandardCharsets.UTF_8)).build());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(endpoint.resolve(path)).timeout(timeout);
    }

    private record Answer(int status, byte[] body, String error) {
    }

    private Answer send(HttpRequest request) throws UnavailableException {
        try {
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] body;
            try (InputStream in = response.body()) {
                body = in.readNBytes(MAX_ANSWER + 1);
            }
            if (body.length > MAX_ANSWER) {
                throw new UnavailableException("too long");
            }
            return new Answer(response.statusCode(), body, response.statusCode() >= 400 ? error(body) : null);
        } catch (IOException e) {
            // The kind only: a message can hold an address or a certificate name.
            throw new UnavailableException(e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UnavailableException("interrupted");
        }
    }

    private static String error(byte[] body) {
        try {
            JsonNode error = JSON.readTree(body).path("error");
            return error.isString() && CODE.matcher(error.asString()).matches() ? error.asString() : null;
        } catch (JacksonException e) {
            return null;
        }
    }
}
