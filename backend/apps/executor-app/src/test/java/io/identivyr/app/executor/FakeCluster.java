package io.identivyr.app.executor;

import com.sun.net.httpserver.HttpExchange;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.TestServicePki.Store;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A stand-in for the API server that keeps RoleBindings and enforces deletion preconditions as Kubernetes does. The
 * same behaviour is checked against a real cluster in the lab ({@code ExecutorLabCheck}).
 */
final class FakeCluster extends LocalHttps {

    static final String TOKEN = "cluster-token-" + java.util.UUID.randomUUID();
    static final String UID = "c0a80001-0000-4000-8000-000000000001";
    static final String BINDINGS = "/apis/rbac.authorization.k8s.io/v1/namespaces/";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final Map<String, Map<String, Object>> bindings = new HashMap<>();
    final List<String> requests = new ArrayList<>();
    /** Every deletion that took effect, by UID. */
    final List<String> deleted = new ArrayList<>();
    String uid = UID;
    /** Answers instead of the real one, by the beginning of the request; a null reply drops the connection. */
    final Map<String, Reply> overrides = new HashMap<>();
    /** Runs once, just before a deletion is examined. */
    Runnable beforeDelete;
    /** The deletion takes effect, and its answer is this one (or none, with {@code loseAnswer}). */
    Reply deletionReply;
    boolean loseAnswer;

    FakeCluster(Store key) throws Exception {
        super(key, null);
    }

    synchronized void put(RoleBindingDeletion operation) {
        put(operation, Map.of());
    }

    /** The binding of the operation, with some top-level or metadata fields replaced. */
    synchronized void put(RoleBindingDeletion o, Map<String, Object> changes) {
        Map<String, Object> metadata = new LinkedHashMap<>(Map.of("namespace", o.namespace(), "name", o.name(), "uid", o.uid(),
                "resourceVersion", "100"));
        Map<String, Object> binding = new LinkedHashMap<>(Map.of("apiVersion", "rbac.authorization.k8s.io/v1", "kind", "RoleBinding",
                "metadata", metadata,
                "roleRef", Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", o.roleKind().kubernetes(), "name", o.roleName()),
                "subjects", List.of(subject(o.serviceAccountNamespace(), o.serviceAccountName()))));
        changes.forEach((k, v) -> (binding.containsKey(k) ? binding : metadata).put(k, v));
        bindings.put(o.namespace() + "/" + o.name(), binding);
    }

    static Map<String, Object> subject(String namespace, String name) {
        return Map.of("kind", "ServiceAccount", "namespace", namespace, "name", name);
    }

    synchronized void remove(RoleBindingDeletion o) {
        bindings.remove(o.namespace() + "/" + o.name());
    }

    synchronized boolean has(RoleBindingDeletion o) {
        return bindings.containsKey(o.namespace() + "/" + o.name());
    }

    synchronized long deletionsSent() {
        return requests.stream().filter(r -> r.startsWith("DELETE ")).count();
    }

    @Override
    Reply answer(HttpExchange exchange, String request, String body) {
        requests.add(request);
        if (!("Bearer " + TOKEN).equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
            return new Reply(401, status("Failure", "Unauthorized", null, null));
        }
        for (Map.Entry<String, Reply> override : overrides.entrySet()) {
            if (request.startsWith(override.getKey())) {
                return override.getValue();
            }
        }
        if (request.equals("GET /api/v1/namespaces/kube-system")) {
            return new Reply(200, JSON.writeValueAsString(Map.of("apiVersion", "v1", "kind", "Namespace",
                    "metadata", Map.of("name", "kube-system", "uid", uid))));
        }
        String[] parts = request.substring(request.indexOf(' ') + 1).split("/");
        String key = parts[5] + "/" + URLDecoder.decode(parts[7], StandardCharsets.UTF_8);
        String name = key.substring(key.indexOf('/') + 1);
        if (request.startsWith("DELETE ") && beforeDelete != null) {
            beforeDelete.run();
            beforeDelete = null;
        }
        Map<String, Object> binding = bindings.get(key);
        if (binding == null) {
            return new Reply(404, status("Failure", "NotFound", name, null));
        }
        if (request.startsWith("GET ")) {
            return new Reply(200, JSON.writeValueAsString(binding));
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> metadata = (Map<String, Object>) binding.get("metadata");
        JsonNode preconditions = JSON.readTree(body).path("preconditions");
        if (!preconditions.path("uid").asString("").equals(metadata.get("uid"))
                || !preconditions.path("resourceVersion").asString("").equals(metadata.get("resourceVersion"))) {
            return new Reply(409, status("Failure", "Conflict", name, null));
        }
        bindings.remove(key);
        deleted.add((String) metadata.get("uid"));
        if (loseAnswer) {
            return null;
        }
        return deletionReply != null ? deletionReply : new Reply(200, status("Success", null, name, (String) metadata.get("uid")));
    }

    static String status(String status, String reason, String name, String uid) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("group", "rbac.authorization.k8s.io");
        details.put("kind", "rolebindings");
        details.put("name", name);
        details.put("uid", uid);
        Map<String, Object> s = new LinkedHashMap<>(Map.of("apiVersion", "v1", "kind", "Status", "status", status, "details", details));
        if (reason != null) {
            s.put("reason", reason);
        }
        return JSON.writeValueAsString(s);
    }
}
