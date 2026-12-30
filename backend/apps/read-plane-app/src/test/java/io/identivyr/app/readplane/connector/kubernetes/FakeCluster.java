package io.identivyr.app.readplane.connector.kubernetes;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import tools.jackson.databind.json.JsonMapper;

/**
 * An in-memory Kubernetes API server for unit tests: GET of objects, paginated lists with
 * {@code limit} and {@code continue}, and injectable failures. It records every request path.
 */
final class FakeCluster implements KubernetesTransport {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    static final String RBAC = "/apis/rbac.authorization.k8s.io/v1";

    final Map<String, Map<String, Object>> objects = new HashMap<>();
    final Map<String, List<Map<String, Object>>> lists = new HashMap<>();
    final List<String> requests = new ArrayList<>();
    /** Fixed status for a path (without query). */
    final Map<String, Integer> status = new HashMap<>();
    /** Exception for a path (without query). */
    final Map<String, IOException> failures = new HashMap<>();
    /** What happens when a path (without query) is read, before the answer. */
    final Map<String, Runnable> onRead = new HashMap<>();
    /** How many continued requests answer 410 Gone (each restarts the list). */
    final AtomicInteger expireContinues = new AtomicInteger();
    /** Pages after the first carry another resource version. */
    boolean inconsistentPages;
    /** The kube-system UID served at the second identity read, if set. */
    String kubeSystemAfter;
    int kubeSystemReads;
    String resourceVersion = "1000";

    FakeCluster(String kubeSystemUid) {
        objects.put("/api/v1/namespaces/kube-system", namespace("kube-system", kubeSystemUid));
    }

    @Override
    public Response get(String pathAndQuery) throws IOException {
        requests.add(pathAndQuery);
        int q = pathAndQuery.indexOf('?');
        String path = q < 0 ? pathAndQuery : pathAndQuery.substring(0, q);
        Map<String, String> query = query(q < 0 ? "" : pathAndQuery.substring(q + 1));
        onRead.getOrDefault(path, () -> { }).run();
        if (failures.containsKey(path)) {
            throw failures.get(path);
        }
        if (status.containsKey(path)) {
            return new Response(status.get(path), "{\"kind\":\"Status\"}".getBytes(StandardCharsets.UTF_8));
        }
        if (path.equals("/api/v1/namespaces/kube-system")) {
            kubeSystemReads++;
            if (kubeSystemReads > 1 && kubeSystemAfter != null) {
                return json(namespace("kube-system", kubeSystemAfter));
            }
        }
        if (objects.containsKey(path)) {
            return json(objects.get(path));
        }
        if (lists.containsKey(path) || isList(path)) {
            List<Map<String, Object>> items = lists.getOrDefault(path, List.of());
            int limit = Integer.parseInt(query.getOrDefault("limit", "500"));
            int offset = 0;
            if (query.containsKey("continue")) {
                if (expireContinues.get() > 0) {
                    expireContinues.decrementAndGet();
                    return new Response(410, "{\"kind\":\"Status\",\"code\":410}".getBytes(StandardCharsets.UTF_8));
                }
                offset = Integer.parseInt(query.get("continue").substring(1));
            }
            int end = Math.min(items.size(), offset + limit);
            Map<String, Object> metadata = new LinkedHashMap<>();
            metadata.put("resourceVersion", inconsistentPages && offset > 0 ? resourceVersion + "9" : resourceVersion);
            if (end < items.size()) {
                metadata.put("continue", "c" + end);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("kind", "List");
            body.put("metadata", metadata);
            body.put("items", items.subList(offset, end));
            return json(body);
        }
        return new Response(404, "{\"kind\":\"Status\",\"code\":404}".getBytes(StandardCharsets.UTF_8));
    }

    private static boolean isList(String path) {
        return path.endsWith("/serviceaccounts") || path.endsWith("/roles") || path.endsWith("/rolebindings")
                || path.matches("/(api|apis/apps|apis/batch)/v1/namespaces/[^/]+/"
                        + "(pods|replicasets|jobs|deployments|statefulsets|daemonsets|cronjobs)")
                || path.endsWith("/clusterroles") || path.endsWith("/clusterrolebindings");
    }

    private static Map<String, String> query(String q) {
        Map<String, String> out = new HashMap<>();
        for (String part : q.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                out.put(part.substring(0, eq), URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return out;
    }

    private static Response json(Object body) {
        return new Response(200, JSON.writeValueAsBytes(body));
    }

    // --- Fixture builders -------------------------------------------------------------------------

    static Map<String, Object> meta(String namespace, String name, String uid) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        if (namespace != null) {
            m.put("namespace", namespace);
        }
        m.put("uid", uid);
        m.put("creationTimestamp", "2026-12-01T10:00:00Z");
        m.put("annotations", Map.of("kubectl.kubernetes.io/last-applied-configuration", "{\"raw\":\"body\"}"));
        m.put("managedFields", List.of(Map.of("manager", "kubectl")));
        return m;
    }

    static Map<String, Object> namespace(String name, String uid) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("kind", "Namespace");
        o.put("metadata", meta(null, name, uid));
        o.put("status", Map.of("phase", "Active"));
        return o;
    }

    void addNamespace(String name, String uid) {
        objects.put("/api/v1/namespaces/" + name, namespace(name, uid));
    }

    void add(String path, Map<String, Object> item) {
        lists.computeIfAbsent(path, k -> new ArrayList<>()).add(item);
    }

    static Map<String, Object> serviceAccount(String ns, String name, String uid, List<String> referenced,
            List<String> pullRefs, Boolean automount) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("metadata", meta(ns, name, uid));
        if (!referenced.isEmpty()) {
            o.put("secrets", referenced.stream().map(n -> Map.of("name", n)).toList());
        }
        if (!pullRefs.isEmpty()) {
            o.put("imagePullSecrets", pullRefs.stream().map(n -> Map.of("name", n)).toList());
        }
        if (automount != null) {
            o.put("automountServiceAccountToken", automount);
        }
        return o;
    }

    static Map<String, Object> rule(List<String> groups, List<String> resources, List<String> verbs,
            List<String> names, List<String> urls) {
        Map<String, Object> r = new LinkedHashMap<>();
        if (groups != null) {
            r.put("apiGroups", groups);
        }
        if (resources != null) {
            r.put("resources", resources);
        }
        r.put("verbs", verbs);
        if (names != null) {
            r.put("resourceNames", names);
        }
        if (urls != null) {
            r.put("nonResourceURLs", urls);
        }
        return r;
    }

    static Map<String, Object> role(String ns, String name, String uid, List<Map<String, Object>> rules) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("metadata", meta(ns, name, uid));
        o.put("rules", rules);
        return o;
    }

    static Map<String, Object> subject(String kind, String name, String ns) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("kind", kind);
        s.put("name", name);
        if (kind.equals("ServiceAccount")) {
            if (ns != null) {
                s.put("namespace", ns);
            }
        } else {
            s.put("apiGroup", "rbac.authorization.k8s.io");
        }
        return s;
    }

    static Map<String, Object> binding(String ns, String name, String uid, String refKind, String refName,
            List<Map<String, Object>> subjects) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("metadata", meta(ns, name, uid));
        o.put("roleRef", Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", refKind, "name", refName));
        o.put("subjects", subjects);
        return o;
    }
}
