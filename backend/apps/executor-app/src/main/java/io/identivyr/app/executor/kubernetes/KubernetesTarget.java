package io.identivyr.app.executor.kubernetes;

import io.identivyr.app.executor.http.BoundedHttp;
import io.identivyr.app.executor.http.BoundedHttp.Response;
import io.identivyr.remediation.ObservedRoleBinding;
import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Flow;
import java.util.function.BooleanSupplier;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The target cluster, reduced to the three requests the executor ever makes: read the cluster's identity, read one
 * RoleBinding, delete one RoleBinding with preconditions. Verbs, paths and the resource are fixed here; an
 * operation supplies only a namespace and a name, each encoded as one path segment.
 */
public final class KubernetesTarget {

    private static final JsonMapper JSON =
            JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final String RBAC = "rbac.authorization.k8s.io";

    /** The target could not be read. The message is a fixed code: it never quotes an answer. */
    public static final class UnreadableException extends Exception {
        private static final long serialVersionUID = 1L;

        UnreadableException(String code) {
            super(code);
        }
    }

    /**
     * A RoleBinding as read.
     *
     * @param held whether it has finalizers or is already being deleted: the cluster would acknowledge a deletion and
     *     keep the binding, with its access, until someone else releases it
     */
    public record Found(ObservedRoleBinding binding, boolean held) {
    }

    /** What the cluster's answer to a deletion proves. */
    public enum Deletion {
        /** It acknowledged the deletion of exactly this object. */
        ACKNOWLEDGED,
        /** It refused the request: this request changed nothing. */
        REFUSED,
        /** Anything else, no answer included: it may have happened, now or a little later. */
        UNCERTAIN
    }

    private final BoundedHttp http;
    private final String authorization;

    /** @param token a short-lived service-account token, sent to this server only */
    public KubernetesTarget(BoundedHttp http, String token) {
        if (token.isEmpty() || token.length() > 8192 || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw new IllegalArgumentException("the service-account token is empty or malformed");
        }
        this.http = http;
        this.authorization = "Bearer " + token;
    }

    /** The UID of {@code kube-system}, which identifies the cluster. */
    public String clusterUid() throws UnreadableException {
        JsonNode namespace = object(get("/api/v1/namespaces/kube-system"), "Namespace", "v1");
        if (!"kube-system".equals(text(namespace.path("metadata"), "name"))) {
            throw new UnreadableException("invalid-answer");
        }
        return text(namespace.path("metadata"), "uid");
    }

    /** The binding of that name, or empty only if the cluster itself says that there is none. */
    public Optional<Found> read(String clusterUid, String namespace, String name) throws UnreadableException {
        Response response = get(path(namespace, name));
        if (response.status() == 404) {
            JsonNode status = parse(response);
            // A 404 may also come from something that is not this resource, such as a wrong path or a proxy.
            if ("Status".equals(status.path("kind").asString("")) && "NotFound".equals(status.path("reason").asString(""))
                    && "rolebindings".equals(status.path("details").path("kind").asString(""))
                    && name.equals(status.path("details").path("name").asString(""))) {
                return Optional.empty();
            }
            throw new UnreadableException("invalid-answer");
        }
        JsonNode binding = object(response, "RoleBinding", RBAC + "/v1");
        JsonNode metadata = binding.path("metadata");
        JsonNode role = binding.path("roleRef");
        List<ObservedRoleBinding.Subject> subjects = new ArrayList<>();
        JsonNode list = binding.path("subjects");
        if (!list.isArray() && !list.isMissingNode() && !list.isNull()) {
            throw new UnreadableException("invalid-answer");
        }
        for (JsonNode subject : list.values()) {
            subjects.add(new ObservedRoleBinding.Subject(optional(subject, "apiGroup"), text(subject, "kind"),
                    optional(subject, "namespace"), text(subject, "name")));
        }
        return Optional.of(new Found(new ObservedRoleBinding(clusterUid, text(metadata, "namespace"), text(metadata, "name"),
                text(metadata, "uid"), text(metadata, "resourceVersion"), text(role, "apiGroup"), text(role, "kind"),
                text(role, "name"), subjects),
                !metadata.path("finalizers").isEmpty() || metadata.hasNonNull("deletionTimestamp")));
    }

    /**
     * Asks for the deletion once. The cluster itself refuses it if the UID or the version is no longer the given one.
     *
     * @param ready asked once the connection is open, just before the request is written; if it says no, nothing is
     *     sent. Connecting may take up to the whole timeout, and what was checked before may no longer hold
     */
    public Deletion delete(String namespace, String name, String uid, String resourceVersion, BooleanSupplier ready) {
        byte[] options = JSON.writeValueAsBytes(Map.of("apiVersion", "v1", "kind", "DeleteOptions", "propagationPolicy", "Background",
                "preconditions", Map.of("uid", uid, "resourceVersion", resourceVersion)));
        try {
            Response response = http.send(http.request(path(namespace, name)).header("Authorization", authorization)
                    .header("Content-Type", "application/json")
                    .method("DELETE", new Guarded(HttpRequest.BodyPublishers.ofByteArray(options), ready)).build());
            return switch (response.status()) {
                case 200 -> acknowledges(parse(response), uid) ? Deletion.ACKNOWLEDGED : Deletion.UNCERTAIN;
                // Something in between may answer 4xx for a request that it has passed on: only the API server's own word counts.
                case 400, 401, 403, 404, 409, 422, 429 -> isStatus(parse(response), "Failure") ? Deletion.REFUSED : Deletion.UNCERTAIN;
                default -> Deletion.UNCERTAIN;
            };
        } catch (IOException | UnreadableException e) {
            return Deletion.UNCERTAIN;
        }
    }

    /** A body that is written only if {@code ready} says so when the client, already connected, asks for it. */
    private record Guarded(HttpRequest.BodyPublisher body, BooleanSupplier ready) implements HttpRequest.BodyPublisher {

        @Override
        public long contentLength() {
            return body.contentLength();
        }

        @Override
        public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber) {
            boolean send;
            try {
                send = ready.getAsBoolean();
            } catch (RuntimeException e) {
                send = false;
            }
            if (send) {
                body.subscribe(subscriber);
                return;
            }
            subscriber.onSubscribe(new Flow.Subscription() {
                @Override
                public void request(long n) {
                    // There is nothing to give.
                }

                @Override
                public void cancel() {
                    // There is nothing to stop.
                }
            });
            subscriber.onError(new IOException("not sent"));
        }
    }

    private static boolean isStatus(JsonNode answer, String status) {
        return "Status".equals(answer.path("kind").asString("")) && status.equals(answer.path("status").asString(""));
    }

    private static boolean acknowledges(JsonNode status, String uid) {
        return isStatus(status, "Success") && uid.equals(status.path("details").path("uid").asString(""));
    }

    private Response get(String path) throws UnreadableException {
        try {
            return http.send(http.request(path).header("Authorization", authorization).GET().build());
        } catch (IOException e) {
            throw new UnreadableException("unreachable");
        }
    }

    private static String path(String namespace, String name) {
        return "/apis/" + RBAC + "/v1/namespaces/" + segment(namespace) + "/rolebindings/" + segment(name);
    }

    /** One path segment. The operation's own rules already exclude {@code /}, {@code %}, {@code .} and {@code ..}. */
    static String segment(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static JsonNode object(Response response, String kind, String apiVersion) throws UnreadableException {
        if (response.status() != 200) {
            throw new UnreadableException("status-" + response.status());
        }
        JsonNode body = parse(response);
        if (!kind.equals(body.path("kind").asString("")) || !apiVersion.equals(body.path("apiVersion").asString(""))) {
            throw new UnreadableException("invalid-answer");
        }
        return body;
    }

    private static JsonNode parse(Response response) throws UnreadableException {
        try {
            return JSON.readTree(response.body());
        } catch (JacksonException e) {
            throw new UnreadableException("invalid-answer");
        }
    }

    private static String text(JsonNode parent, String field) throws UnreadableException {
        String value = optional(parent, field);
        if (value.isEmpty()) {
            throw new UnreadableException("invalid-answer");
        }
        return value;
    }

    private static String optional(JsonNode parent, String field) throws UnreadableException {
        JsonNode value = parent.path(field);
        if (value.isMissingNode() || value.isNull()) {
            return "";
        }
        if (!value.isString()) {
            throw new UnreadableException("invalid-answer");
        }
        return value.stringValue();
    }
}
