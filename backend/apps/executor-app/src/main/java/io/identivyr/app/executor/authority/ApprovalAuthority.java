package io.identivyr.app.executor.authority;

import io.identivyr.app.executor.http.BoundedHttp;
import io.identivyr.app.executor.http.BoundedHttp.Response;
import io.identivyr.approval.AttemptOutcome;
import java.io.IOException;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The executor's side of the channel with the Approval Authority (ADR-052, ADR-053): mutual TLS, the authority's
 * service identity pinned. Nothing received here is believed: a grant counts only once {@code GrantVerifier} has
 * accepted it.
 */
public final class ApprovalAuthority {

    private static final JsonMapper JSON =
            JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final Pattern CODE = Pattern.compile("[a-z_]{1,40}");

    /** The authority did not give a usable answer. The message is a fixed code. */
    public static final class UnavailableException extends Exception {
        private static final long serialVersionUID = 1L;

        UnavailableException(String code) {
            super(code);
        }
    }

    /** An attempt the authority still waits for; {@code unknown} if its reported outcome was UNKNOWN. */
    public record Open(UUID grantId, boolean unknown) {
    }

    /**
     * An operation this executor may ask a grant for, or, with {@code open}, still owes an outcome for.
     *
     * @param document what the operation is about, for observing only: it is not signed
     */
    public record Work(UUID operationId, String document, Optional<Open> open) {
    }

    /** The answer to a request for a grant. */
    public sealed interface Answer {
    }

    /** Not verified yet. */
    public record Granted(String token, String document) implements Answer {
    }

    /** The authority's reason. */
    public record Denied(String code) implements Answer {
        /** Grants are halted for now. Every other reason is final for a grant that was already issued. */
        public boolean halted() {
            return code.equals("halted");
        }
    }

    private final BoundedHttp http;

    public ApprovalAuthority(BoundedHttp http) {
        this.http = http;
    }

    public List<Work> work() throws UnavailableException {
        Response response = send(http.request("/service/v1/work").GET().build());
        JsonNode operations = response.status() == 200 ? parse(response).path("operations") : null;
        if (operations == null || !operations.isArray()) {
            throw new UnavailableException(response.status() == 200 ? "invalid-answer" : "status-" + response.status());
        }
        List<Work> work = new ArrayList<>();
        for (JsonNode operation : operations.values()) {
            JsonNode open = operation.path("open");
            work.add(new Work(uuid(operation.path("operationId")), operation.path("document").asString(""), open.isNull() ? Optional.empty()
                    : Optional.of(new Open(uuid(open.path("grantId")), !open.path("outcome").isNull()))));
        }
        return work;
    }

    /** Asks for a grant named {@code grantId}. Repeating the call while the grant lasts gives the same grant. */
    public Answer grant(UUID operationId, UUID grantId) throws UnavailableException {
        Response response = send(http.request(attempt(operationId, grantId)).PUT(HttpRequest.BodyPublishers.noBody()).build());
        if (response.status() == 200 || response.status() == 201) {
            JsonNode body = parse(response);
            if (body.path("grant").isString() && body.path("document").isString()) {
                return new Granted(body.path("grant").stringValue(), body.path("document").stringValue());
            }
            throw new UnavailableException("invalid-answer");
        }
        return new Denied(refusal(response));
    }

    /** Reports the outcome of an attempt; empty once acknowledged, otherwise the authority's reason to refuse it. */
    public Optional<String> report(UUID operationId, UUID grantId, AttemptOutcome outcome) throws UnavailableException {
        Response response = send(http.request(attempt(operationId, grantId) + "/outcome").header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(Map.of("outcome", outcome.name())))).build());
        return response.status() == 204 ? Optional.empty() : Optional.of(refusal(response));
    }

    private static String attempt(UUID operationId, UUID grantId) {
        return "/service/v1/operations/" + operationId + "/attempts/" + grantId;
    }

    private static String refusal(Response response) throws UnavailableException {
        int status = response.status();
        String code = status == 400 || status == 404 || status == 409 ? parse(response).path("error").asString("") : "";
        if (!CODE.matcher(code).matches()) {
            throw new UnavailableException("status-" + status);
        }
        return code;
    }

    private Response send(HttpRequest request) throws UnavailableException {
        try {
            return http.send(request);
        } catch (IOException e) {
            throw new UnavailableException("unreachable");
        }
    }

    private static JsonNode parse(Response response) throws UnavailableException {
        try {
            return JSON.readTree(new String(response.body(), StandardCharsets.UTF_8));
        } catch (JacksonException e) {
            throw new UnavailableException("invalid-answer");
        }
    }

    private static UUID uuid(JsonNode value) throws UnavailableException {
        try {
            return UUID.fromString(value.asString(""));
        } catch (IllegalArgumentException e) {
            throw new UnavailableException("invalid-answer");
        }
    }
}
