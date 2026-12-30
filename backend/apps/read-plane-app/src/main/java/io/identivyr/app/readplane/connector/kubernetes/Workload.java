package io.identivyr.app.readplane.connector.kubernetes;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * What is kept of one workload: who it runs as, whether the service account's token is mounted, and the
 * <em>names</em> of the objects that it cites.
 *
 * <p>A pod template can hold secrets in clear, in variables, arguments, annotations and probes. {@link #read} is
 * called on each item as soon as its page arrives, and nothing else of the item survives it. It never looks at a
 * value of a variable, a command, an annotation, a label, a probe, an image or a path, and an invalid item leaves
 * a code and its UID, never its text.
 *
 * @param uid empty if the item has no valid one
 * @param problem why the item is rejected whole; every other field is then empty
 * @param citationProblem why {@code references} is not all that the workload cites; the workload itself stays, or a
 *         single wrong name would hide who runs it
 */
record Workload(Kind kind, String uid, Optional<String> problem, Optional<String> citationProblem, String name,
        Optional<String> created, String account, Optional<Owner> owner, boolean finished, Map<String, String> facts, List<Reference> references) {

    static final int MAX_REFERENCES = 200;
    static final String INVALID = "kubernetes.invalid-workload";
    static final String TOO_MANY = "kubernetes.too-many-references";
    static final String INVALID_REFERENCE = "kubernetes.invalid-reference";
    static final String CLAIM = "PersistentVolumeClaim";
    /** Not a claim: a model, from which each pod gets one of its own. A real claim may have the same name. */
    static final String CLAIM_TEMPLATE = "PersistentVolumeClaimTemplate";

    private static final Pattern UID = Pattern.compile("[0-9A-Za-z][0-9A-Za-z-]{0,63}");
    private static final Pattern NAME = Pattern.compile("[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z][A-Za-z0-9]{0,62}");

    /** The kinds that are read, children before their controllers: a controller made in between is still found. */
    enum Kind {
        POD("Pod", "", "/api/v1", "pods"),
        REPLICA_SET("ReplicaSet", "apps", "/apis/apps/v1", "replicasets"),
        JOB("Job", "batch", "/apis/batch/v1", "jobs"),
        DEPLOYMENT("Deployment", "apps", "/apis/apps/v1", "deployments"),
        STATEFUL_SET("StatefulSet", "apps", "/apis/apps/v1", "statefulsets"),
        DAEMON_SET("DaemonSet", "apps", "/apis/apps/v1", "daemonsets"),
        CRON_JOB("CronJob", "batch", "/apis/batch/v1", "cronjobs");

        final String label;
        private final String group;
        private final String api;
        private final String resource;

        Kind(String label, String group, String api, String resource) {
            this.label = label;
            this.group = group;
            this.api = api;
            this.resource = resource;
        }

        /** The pairs that Kubernetes makes. Any other was written by hand, and proves nothing. */
        boolean controls(Kind child) {
            return switch (this) {
                case REPLICA_SET, STATEFUL_SET, DAEMON_SET, JOB -> child == POD;
                case DEPLOYMENT -> child == REPLICA_SET;
                case CRON_JOB -> child == JOB;
                case POD -> false;
            };
        }

        String path(String namespace) {
            return api + "/" + collection(namespace);
        }

        String collection(String namespace) {
            return "namespaces/" + namespace + "/" + resource;
        }
    }

    /** The controller of an item. {@code kind} is empty if it is none that is read and can control the item. */
    record Owner(Optional<Kind> kind, String label, String uid) {
    }

    /** An object that the workload names, all the ways it names it, and whether each of them may do without it. */
    record Reference(String kind, String name, Set<String> ways, boolean optional) {
    }

    /** A rejection: the text of the item must reach no message. */
    private static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;

        Invalid() {
            super(INVALID, null, false, false);
        }
    }

    static Workload read(Kind kind, String namespace, JsonNode item) {
        JsonNode metadata = item.path("metadata");
        String uid = KubernetesApi.text(metadata.path("uid")).filter(v -> UID.matcher(v).matches()).orElse("");
        try {
            if (uid.isEmpty() || !KubernetesApi.text(metadata.path("namespace")).equals(Optional.of(namespace))) {
                throw new Invalid();
            }
            JsonNode spec = object(item.path("spec"));
            JsonNode pod = switch (kind) {
                case POD -> spec;
                case CRON_JOB -> object(object(object(object(spec.path("jobTemplate")).path("spec")).path("template")).path("spec"));
                default -> object(object(spec.path("template")).path("spec"));
            };
            Map<String, String> facts = new TreeMap<>();
            String account = account(pod, facts);
            Optional<Owner> owner = owner(kind, metadata);
            if (idle(kind, spec)) {
                facts.put("idle", "true");
            }
            Citations cited = new Citations();
            // Of a revision of a deployment only what ties it to the deployment is kept.
            if (!revision(kind, owner)) {
                flag(pod.path("automountServiceAccountToken")).ifPresent(v -> facts.put("automount", v.toString()));
                containers(pod, cited);
                volumes(kind, pod, cited, facts);
                if (kind == Kind.STATEFUL_SET) {
                    for (JsonNode claim : array(spec.path("volumeClaimTemplates"))) {
                        cited.add(CLAIM_TEMPLATE, claim.path("metadata").path("name"), "claim-template", false);
                    }
                }
            }
            return new Workload(kind, uid, Optional.empty(), cited.problem(), name(metadata.path("name")),
                    KubernetesApi.text(metadata.path("creationTimestamp")), account, owner, finished(kind, item.path("status")),
                    facts, cited.references());
        } catch (Invalid e) {
            return new Workload(kind, uid, Optional.of(INVALID), Optional.empty(), "", Optional.empty(), "", Optional.empty(),
                    false, Map.of(), List.of());
        }
    }

    /** True for a replica set of a deployment, of which only what ties it to the deployment is read. */
    boolean isRevision() {
        return revision(kind, owner);
    }

    private static boolean revision(Kind kind, Optional<Owner> owner) {
        return kind == Kind.REPLICA_SET && owner.flatMap(Owner::kind).isPresent();
    }

    /** True if it is asked to run nothing now. It may start again: this is not "unused". */
    private static boolean idle(Kind kind, JsonNode spec) throws Invalid {
        return switch (kind) {
            case DEPLOYMENT, STATEFUL_SET, REPLICA_SET -> {
                JsonNode replicas = spec.path("replicas");
                if (!absent(replicas) && !replicas.isIntegralNumber()) {
                    throw new Invalid();
                }
                yield !absent(replicas) && replicas.asLong() == 0;
            }
            case JOB, CRON_JOB -> flag(spec.path("suspend")).orElse(false);
            case POD, DAEMON_SET -> false;
        };
    }

    private static String account(JsonNode pod, Map<String, String> facts) throws Invalid {
        for (String field : List.of("serviceAccountName", "serviceAccount")) {
            JsonNode value = pod.path(field);
            if (!absent(value) && !(value.isString() && value.stringValue().isEmpty())) {
                return name(value);
            }
        }
        facts.put("service_account_implicit", "true");
        return "default";
    }

    private static void containers(JsonNode pod, Citations cited) throws Invalid {
        for (String list : List.of("containers", "initContainers", "ephemeralContainers")) {
            for (JsonNode container : array(pod.path(list))) {
                for (JsonNode variable : array(container.path("env"))) {
                    JsonNode from = variable.path("valueFrom");
                    cited.add("Secret", from.path("secretKeyRef"), "env");
                    cited.add("ConfigMap", from.path("configMapKeyRef"), "env");
                }
                for (JsonNode source : array(container.path("envFrom"))) {
                    cited.add("Secret", source.path("secretRef"), "env-from");
                    cited.add("ConfigMap", source.path("configMapRef"), "env-from");
                }
            }
        }
        for (JsonNode pull : array(pod.path("imagePullSecrets"))) {
            cited.add("Secret", pull, "image-pull");
        }
    }

    private static void volumes(Kind kind, JsonNode pod, Citations cited, Map<String, String> facts) throws Invalid {
        for (JsonNode volume : array(pod.path("volumes"))) {
            JsonNode secret = volume.path("secret");
            if (!absent(secret)) {
                cited.add("Secret", secret.path("secretName"), "volume", optional(secret));
            }
            cited.add("ConfigMap", volume.path("configMap"), "volume");
            JsonNode claim = volume.path("persistentVolumeClaim");
            if (!absent(claim)) {
                cited.add(CLAIM, claim.path("claimName"), "volume", false);
            }
            if (!absent(volume.path("ephemeral"))) {
                cited.add(CLAIM_TEMPLATE, volume.path("name"), "ephemeral-volume", false);
            }
            if (!absent(volume.path("hostPath"))) {
                facts.put("host_path", "true");
            }
            // Admission adds this volume to every pod that gets a token: its certificate bundle is no choice of the workload.
            boolean added = kind == Kind.POD
                    && KubernetesApi.text(volume.path("name")).filter(v -> v.startsWith("kube-api-access-")).isPresent();
            for (JsonNode source : array(volume.path("projected").path("sources"))) {
                cited.add("Secret", source.path("secret"), "projected-volume");
                JsonNode map = source.path("configMap");
                if (!added || !KubernetesApi.text(map.path("name")).equals(Optional.of("kube-root-ca.crt"))) {
                    cited.add("ConfigMap", map, "projected-volume");
                }
                JsonNode token = source.path("serviceAccountToken");
                if (!absent(token)) {
                    // With an audience of its own the API server may refuse it. The audience itself is not kept.
                    boolean audience = KubernetesApi.text(token.path("audience")).filter(v -> !v.isEmpty()).isPresent();
                    facts.put(audience ? "account_volume_audience" : "account_volume", "true");
                }
            }
            for (String driver : List.of("cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos")) {
                cited.add("Secret", volume.path(driver).path("secretRef"), "volume-credential");
            }
            cited.add("Secret", volume.path("csi").path("nodePublishSecretRef"), "volume-credential");
            JsonNode azure = volume.path("azureFile");
            if (!absent(azure)) {
                cited.add("Secret", azure.path("secretName"), "volume-credential", false);
            }
        }
    }

    private static Optional<Owner> owner(Kind child, JsonNode metadata) throws Invalid {
        for (JsonNode reference : array(metadata.path("ownerReferences"))) {
            if (!flag(reference.path("controller")).orElse(false)) {
                continue;
            }
            String uid = KubernetesApi.text(reference.path("uid")).filter(v -> UID.matcher(v).matches()).orElseThrow(() -> new Invalid());
            String version = KubernetesApi.text(reference.path("apiVersion")).orElse("");
            String group = version.contains("/") ? version.substring(0, version.indexOf('/')) : "";
            // Written by whoever makes the object: shown only if it can be nothing but an identifier.
            String label = KubernetesApi.text(reference.path("kind")).filter(v -> IDENTIFIER.matcher(v).matches()).orElse("other");
            for (Kind kind : Kind.values()) {
                if (kind.label.equals(label) && !kind.group.equals(group)) {
                    // The name of a kind of Kubernetes in another group: whoever reads it must not take it for that kind.
                    return Optional.of(new Owner(Optional.empty(), "other", uid));
                }
                if (kind.controls(child) && kind.label.equals(label)) {
                    return Optional.of(new Owner(Optional.of(kind), label, uid));
                }
            }
            return Optional.of(new Owner(Optional.empty(), label, uid));
        }
        return Optional.empty();
    }

    private static boolean finished(Kind kind, JsonNode status) throws Invalid {
        if (kind == Kind.POD) {
            return KubernetesApi.text(status.path("phase")).filter(Set.of("Succeeded", "Failed")::contains).isPresent();
        }
        if (kind == Kind.JOB) {
            for (JsonNode condition : array(status.path("conditions"))) {
                if (KubernetesApi.text(condition.path("type")).filter(Set.of("Complete", "Failed")::contains).isPresent()
                        && KubernetesApi.text(condition.path("status")).filter("True"::equals).isPresent()) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The citations by kind and name. */
    private static final class Citations {
        private final Map<List<String>, Reference> found = new LinkedHashMap<>();
        private Optional<String> problem = Optional.empty();

        /** A reference of the shape {@code {name, optional}}. */
        void add(String kind, JsonNode reference, String way) throws Invalid {
            if (!absent(reference)) {
                add(kind, reference.path("name"), way, optional(reference));
            }
        }

        void add(String kind, JsonNode name, String way, boolean optional) throws Invalid {
            // The API server accepts a reference without a name: it cites nothing.
            if (absent(name) || name.isString() && name.stringValue().isEmpty()) {
                return;
            }
            Optional<String> valid = KubernetesApi.text(name).filter(v -> NAME.matcher(v).matches());
            if (valid.isEmpty()) {
                // No object can have that name, and the API server does not check it everywhere: the workload stays.
                if (problem.isEmpty()) {
                    problem = Optional.of(INVALID_REFERENCE);
                }
                return;
            }
            String n = valid.get();
            found.merge(List.of(kind, n), new Reference(kind, n, Set.of(way), optional), (a, b) -> {
                Set<String> ways = new TreeSet<>(a.ways);
                ways.addAll(b.ways);
                return new Reference(kind, n, ways, a.optional && b.optional);
            });
            if (found.size() > MAX_REFERENCES) {
                problem = Optional.of(TOO_MANY);
            }
        }

        Optional<String> problem() {
            return problem;
        }

        List<Reference> references() {
            // None rather than the first ones: a shortened list would look like a whole one.
            return found.size() > MAX_REFERENCES ? List.of() : List.copyOf(found.values());
        }
    }

    private static boolean absent(JsonNode node) {
        return node.isMissingNode() || node.isNull();
    }

    private static boolean optional(JsonNode reference) throws Invalid {
        return flag(reference.path("optional")).orElse(false);
    }

    private static Optional<Boolean> flag(JsonNode node) throws Invalid {
        if (absent(node)) {
            return Optional.empty();
        }
        if (!node.isBoolean()) {
            throw new Invalid();
        }
        return Optional.of(node.booleanValue());
    }

    private static JsonNode object(JsonNode node) throws Invalid {
        if (!node.isObject()) {
            throw new Invalid();
        }
        return node;
    }

    private static List<JsonNode> array(JsonNode node) throws Invalid {
        if (absent(node)) {
            return List.of();
        }
        if (!node.isArray()) {
            throw new Invalid();
        }
        List<JsonNode> out = new ArrayList<>(node.size());
        for (JsonNode v : node.values()) {
            out.add(object(v));
        }
        return out;
    }

    private static String name(JsonNode node) throws Invalid {
        return KubernetesApi.text(node).filter(v -> NAME.matcher(v).matches()).orElseThrow(() -> new Invalid());
    }
}
