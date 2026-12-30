package io.identivyr.app.readplane.connector.kubernetes;

import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.Failure;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.Found;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.GetFailed;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.GetRead;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.ListFailed;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.ListRead;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.Listed;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.NotFound;
import io.identivyr.connector.spi.Capability;
import io.identivyr.connector.spi.CapabilityDeclaration;
import io.identivyr.connector.spi.Connector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorDescriptor;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.HealthReport;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.connector.spi.Support;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.NativeId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HexFormat;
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
 * Read-only connector for the RBAC configuration of one Kubernetes cluster (M1.2, ADR-039).
 *
 * <ul>
 *   <li><b>Boundary.</b> One {@code cluster} partition (ClusterRoles and ClusterRoleBindings) and one
 *       {@code namespace:<name>} partition per configured namespace (the Namespace itself, its
 *       ServiceAccounts, Roles and RoleBindings). Namespaces are configured explicitly; the connector
 *       never lists namespaces and never reads outside them.
 *   <li><b>Identity.</b> Native ids are Kubernetes UIDs, so an object deleted and recreated under the
 *       same name is a different object. Derived records are keyed by their owner's UID: a policy rule
 *       by the SHA-256 of its canonical form, a binding subject by the SHA-256 of its reference. A
 *       binding subject is the reference written in the binding, not a User or Group inventory object:
 *       Kubernetes has no such inventory, and none is invented.
 *   <li><b>Faithful RBAC.</b> Rules keep apiGroups, resources (with subresources), verbs,
 *       resourceNames and nonResourceURLs, wildcards as written (each list is a set: sorted,
 *       duplicates removed); bindings keep roleRef and every subject; ClusterRoles keep their
 *       aggregation selectors and their aggregate-to labels. No effective permission is computed.
 *   <li><b>Minimal attributes.</b> No annotation, other label, managed field or raw body is kept.
 *       ServiceAccounts keep the <em>names</em> of the objects they reference ({@code secrets} and
 *       {@code imagePullSecrets}) as protected-resource references; nothing is read from those
 *       objects, and the connector's identity cannot read them.
 *   <li><b>Consistency, per entry.</b> One paginated list is one snapshot at one resource version:
 *       every entry derived from one list alone (objects, their rules or subjects, and the
 *       relationships within them) is {@link ConsistencyClass#POINT_IN_TIME}, unless its pages
 *       disagreed on the version ({@link ConsistencyClass#FUZZY}). A relationship that joins two
 *       reads (to a namespace, to the bound role, to a service account) is FUZZY: the reads are at
 *       different versions. The cluster's identity (the UID of {@code kube-system}) is read before
 *       and after; a change stops the run.
 *   <li><b>Unsupported, declared.</b> Incremental discovery (a watch from a stored resource version
 *       is not implemented: FR-008 stays partial), deletion events, change bracketing across lists,
 *       transitive membership (Kubernetes has no groups to expand).
 *   <li><b>Workloads, only if asked</b> (setting {@code workloads}). Who runs as each service account and which
 *       objects it cites by name ({@link Workload}). They are read last, in at most half of the time that is left,
 *       and whatever happens to them the rest is as complete as without them. Their entries are FUZZY: which pods
 *       their controllers account for is a join of several lists.
 * </ul>
 */
public final class KubernetesConnector implements Connector {

    public static final String TYPE = "kubernetes";
    public static final String VERSION = "0.1.0";

    public static final ObjectType NAMESPACE = new ObjectType("k8s.namespace");
    public static final ObjectType SERVICE_ACCOUNT = new ObjectType("k8s.service-account");
    public static final ObjectType ROLE = new ObjectType("k8s.role");
    public static final ObjectType CLUSTER_ROLE = new ObjectType("k8s.cluster-role");
    public static final ObjectType ROLE_BINDING = new ObjectType("k8s.role-binding");
    public static final ObjectType CLUSTER_ROLE_BINDING = new ObjectType("k8s.cluster-role-binding");
    public static final ObjectType POLICY_RULE = new ObjectType("k8s.policy-rule");
    public static final ObjectType BINDING_SUBJECT = new ObjectType("k8s.binding-subject");
    public static final RelationshipType IN_NAMESPACE = new RelationshipType("k8s.in-namespace");
    public static final RelationshipType HAS_RULE = new RelationshipType("k8s.has-rule");
    public static final RelationshipType HAS_SUBJECT = new RelationshipType("k8s.has-subject");
    public static final RelationshipType BINDS_ROLE = new RelationshipType("k8s.binds-role");
    public static final RelationshipType SUBJECT_SERVICE_ACCOUNT = new RelationshipType("k8s.subject-service-account");
    public static final ObjectType WORKLOAD = new ObjectType("k8s.workload");
    public static final ObjectType WORKLOAD_REFERENCE = new ObjectType("k8s.workload-reference");
    public static final RelationshipType RUNS_AS = new RelationshipType("k8s.runs-as");
    public static final RelationshipType CITES = new RelationshipType("k8s.cites");

    public static final List<ObservedType> NAMESPACE_TYPES = List.of(NAMESPACE, SERVICE_ACCOUNT, ROLE, ROLE_BINDING,
            POLICY_RULE, BINDING_SUBJECT, IN_NAMESPACE, HAS_RULE, HAS_SUBJECT, BINDS_ROLE, SUBJECT_SERVICE_ACCOUNT);
    public static final List<ObservedType> CLUSTER_TYPES = List.of(CLUSTER_ROLE, CLUSTER_ROLE_BINDING, POLICY_RULE,
            BINDING_SUBJECT, HAS_RULE, HAS_SUBJECT, BINDS_ROLE, SUBJECT_SERVICE_ACCOUNT);
    /** Of each namespace too, if workloads are asked for. Not {@code k8s.in-namespace}: it would share its entry with the rest. */
    public static final List<ObservedType> WORKLOAD_TYPES = List.of(WORKLOAD, WORKLOAD_REFERENCE, RUNS_AS, CITES);

    static final int MAX_NAMESPACES = 40;
    static final int DEFAULT_PAGE_SIZE = 100;
    static final int DEFAULT_MAX_ITEMS = 20_000;
    /** A list attribute longer than one value is split into at most this many values (name, name_2, ...). */
    static final int MAX_CHUNKS = 4;
    static final String RBAC = "rbac.authorization.k8s.io";
    static final List<String> RULE_LISTS = List.of("api_groups", "resources", "verbs", "resource_names", "non_resource_urls");

    private static final Pattern NAMESPACE_NAME = Pattern.compile("[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?");
    private static final Pattern UID = Pattern.compile("[0-9A-Za-z][0-9A-Za-z-]{0,63}");
    private static final String RBAC_PATH = "/apis/rbac.authorization.k8s.io/v1";
    private static final String AGGREGATE_TO = "rbac.authorization.k8s.io/aggregate-to-";

    /** Opens the transport for one discovery or health check (the token is read at the point of use). */
    @FunctionalInterface
    public interface TransportFactory {
        KubernetesTransport open() throws IOException, GeneralSecurityException;
    }

    private final SourceSystemKey source;
    private final List<String> namespaces;
    private final int pageSize;
    private final int maxItems;
    private final Optional<String> expectedCluster;
    private final boolean workloads;
    private final Clock clock;
    private final TransportFactory transports;
    private final Duration backoff;

    public KubernetesConnector(ConnectorConfiguration configuration, Clock clock, TransportFactory transports)
            throws ConnectorException {
        this(configuration, clock, transports, Duration.ofMillis(250));
    }

    KubernetesConnector(ConnectorConfiguration configuration, Clock clock, TransportFactory transports, Duration backoff)
            throws ConnectorException {
        this.source = configuration.source();
        this.clock = clock;
        this.transports = transports;
        this.backoff = backoff;
        TreeSet<String> names = new TreeSet<>();
        for (String name : configuration.requiredSetting("namespaces").split(",", -1)) {
            String n = name.strip();
            if (!NAMESPACE_NAME.matcher(n).matches() || !names.add(n)) {
                throw ConnectorException.configuration("setting.invalid-namespaces");
            }
        }
        if (names.isEmpty() || names.size() > MAX_NAMESPACES) {
            throw ConnectorException.configuration("setting.invalid-namespaces");
        }
        this.namespaces = List.copyOf(names);
        this.pageSize = intSetting(configuration, "page-size", DEFAULT_PAGE_SIZE, 1, 500);
        this.maxItems = intSetting(configuration, "max-items", DEFAULT_MAX_ITEMS, 1, 200_000);
        this.expectedCluster = configuration.setting("cluster-uid").map(String::strip);
        if (expectedCluster.isPresent() && !UID.matcher(expectedCluster.get()).matches()) {
            throw ConnectorException.configuration("setting.invalid-cluster-uid");
        }
        this.workloads = switch (configuration.setting("workloads").map(String::strip).orElse("false")) {
            case "true" -> true;
            case "false" -> false;
            default -> throw ConnectorException.configuration("setting.invalid-workloads");
        };
    }

    /**
     * The HTTPS transport from the settings {@code api-server} (an https origin), {@code ca-file} (the
     * cluster CA, PEM, absolute path) and {@code request-timeout} (ISO-8601, default PT15S), with the
     * short-lived bearer token in {@code tokenFile}, held in the read plane's credential directory.
     */
    public static TransportFactory https(ConnectorConfiguration configuration, Path tokenFile) throws ConnectorException {
        URI server;
        Path ca;
        Duration timeout;
        try {
            server = URI.create(configuration.requiredSetting("api-server"));
            ca = Path.of(configuration.requiredSetting("ca-file"));
            timeout = Duration.parse(configuration.setting("request-timeout").orElse("PT15S"));
        } catch (IllegalArgumentException | DateTimeParseException e) {
            throw ConnectorException.configuration("setting.invalid-api-server");
        }
        if (!ca.isAbsolute() || timeout.isNegative() || timeout.isZero() || timeout.compareTo(Duration.ofMinutes(2)) > 0) {
            throw ConnectorException.configuration("setting.invalid-api-server");
        }
        return () -> KubernetesTransport.https(server, ca, tokenFile, timeout);
    }

    private static int intSetting(ConnectorConfiguration c, String name, int fallback, int min, int max)
            throws ConnectorException {
        Optional<String> value = c.setting(name);
        if (value.isEmpty()) {
            return fallback;
        }
        try {
            int v = Integer.parseInt(value.get().strip());
            if (v < min || v > max) {
                throw ConnectorException.configuration("setting.invalid-" + name);
            }
            return v;
        } catch (NumberFormatException e) {
            throw ConnectorException.configuration("setting.invalid-" + name);
        }
    }

    @Override
    public ConnectorDescriptor descriptor() {
        return new ConnectorDescriptor(TYPE, VERSION);
    }

    @Override
    public CapabilityDeclaration capabilities() {
        Map<Capability, Support> m = new EnumMap<>(Capability.class);
        m.put(Capability.FULL_DISCOVERY, Support.supported(
                "lists ClusterRoles and ClusterRoleBindings, and the ServiceAccounts, Roles and RoleBindings of each configured namespace"
                        + (workloads ? "; also its workloads" : "")));
        m.put(Capability.PAGINATION, Support.supported("limit and continue; an expired continue token restarts the list"));
        m.put(Capability.INCREMENTAL_DISCOVERY, Support.unsupported(
                "watching from a stored resource version is not implemented; resource versions are opaque and per type"));
        m.put(Capability.DELETION_DETECTION, Support.unsupported(
                "absence from a complete list is reported through coverage, never as a deletion"));
        m.put(Capability.CHANGE_BRACKETING, Support.unsupported("no change marker spans lists of different resource types"));
        m.put(Capability.POINT_IN_TIME_READ, Support.partial(
                "per list: one paginated list is one snapshot; entries that join reads are fuzzy"));
        m.put(Capability.TRANSITIVE_MEMBERSHIP, Support.unsupported(
                "Kubernetes has no group inventory; group membership is asserted by the authenticator"));
        return new CapabilityDeclaration(m);
    }

    @Override
    public CoverageBoundary boundary() {
        List<CoverageBoundary.PartitionScope> scopes = new ArrayList<>();
        scopes.add(new CoverageBoundary.PartitionScope(Partition.CLUSTER, CLUSTER_TYPES));
        List<ObservedType> types = new ArrayList<>(NAMESPACE_TYPES);
        if (workloads) {
            types.addAll(WORKLOAD_TYPES);
        }
        namespaces.forEach(n -> scopes.add(new CoverageBoundary.PartitionScope(Partition.namespace(n), types)));
        return new CoverageBoundary(source, scopes, List.of());
    }

    @Override
    public Map<ObjectType, Set<String>> attributes() {
        Set<String> rule = new TreeSet<>(chunked(RULE_LISTS));
        rule.add("occurrences");
        Set<String> clusterRole = new TreeSet<>(List.of("name", "created", "rule_count", "aggregated"));
        clusterRole.addAll(chunked(List.of("aggregation_selectors", "aggregate_to")));
        Set<String> serviceAccount = new TreeSet<>(List.of("namespace", "name", "created", "automount"));
        serviceAccount.addAll(chunked(List.of("referenced_objects", "image_pull_refs")));
        Set<String> binding = Set.of("name", "created", "role_ref_kind", "role_ref_name", "role_ref_api_group",
                "subject_count");
        Set<String> roleBinding = new TreeSet<>(binding);
        roleBinding.add("namespace");
        Map<ObjectType, Set<String>> m = new LinkedHashMap<>();
        m.put(NAMESPACE, Set.of("name", "phase", "created"));
        m.put(SERVICE_ACCOUNT, serviceAccount);
        m.put(ROLE, Set.of("namespace", "name", "created", "rule_count"));
        m.put(CLUSTER_ROLE, clusterRole);
        m.put(ROLE_BINDING, roleBinding);
        m.put(CLUSTER_ROLE_BINDING, binding);
        m.put(POLICY_RULE, rule);
        m.put(BINDING_SUBJECT, Set.of("kind", "api_group", "name", "namespace", "occurrences"));
        if (workloads) {
            m.put(WORKLOAD, Set.of("kind", "namespace", "name", "created", "service_account", "service_account_implicit", "automount",
                    "account_volume", "account_volume_audience", "host_path", "idle", "finished", "still_running", "controller_kind",
                    "pods_differ", "pods_account_volume", "citations_incomplete"));
            m.put(WORKLOAD_REFERENCE, Set.of("kind", "namespace", "name", "ways", "optional"));
        }
        return m;
    }

    private static List<String> chunked(List<String> names) {
        List<String> out = new ArrayList<>();
        for (String n : names) {
            out.add(n);
            for (int i = 2; i <= MAX_CHUNKS; i++) {
                out.add(n + "_" + i);
            }
        }
        return out;
    }

    @Override
    public HealthReport health() {
        Instant now = clock.instant();
        try {
            KubernetesApi api = new KubernetesApi(transports.open(), clock, now.plusSeconds(30), pageSize, maxItems, backoff);
            GetRead read = api.get("/api/v1/namespaces/kube-system");
            return switch (read) {
                case Found f -> HealthReport.up(clock.instant());
                case NotFound n -> HealthReport.of(HealthStatus.DOWN, ErrorClass.INVALID_SOURCE_DATA, clock.instant());
                case GetFailed g -> HealthReport.of(g.failure().errorClass() == ErrorClass.AUTHORIZATION
                        ? HealthStatus.DEGRADED : HealthStatus.DOWN, g.failure().errorClass(), clock.instant());
            };
        } catch (ConnectorException e) {
            return HealthReport.of(HealthStatus.DOWN, e.errorClass(), clock.instant());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return HealthReport.of(HealthStatus.DOWN, ErrorClass.UNAVAILABLE, clock.instant());
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            return HealthReport.of(HealthStatus.DOWN, ErrorClass.CONFIGURATION, clock.instant());
        }
    }

    // --- Discovery ------------------------------------------------------------------------------

    @Override
    public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
        try {
            return discover(request, sink);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ConnectorException(ErrorClass.UNAVAILABLE, "kubernetes.interrupted");
        }
    }

    private DiscoveryResult discover(DiscoveryRequest request, ObservationSink sink)
            throws ConnectorException, InterruptedException {
        KubernetesTransport transport;
        try {
            transport = transports.open();
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw ConnectorException.configuration("kubernetes.transport-configuration");
        }
        KubernetesApi api = new KubernetesApi(transport, clock, request.deadline(), pageSize, maxItems, backoff);
        String cluster = clusterIdentity(api);
        if (expectedCluster.isPresent() && !expectedCluster.get().equals(cluster)) {
            throw ConnectorException.configuration("kubernetes.cluster-mismatch");
        }

        // Read everything first: each list whole or failed.
        Map<String, GetRead> namespaceReads = new LinkedHashMap<>();
        Map<String, ListRead<JsonNode>> accounts = new HashMap<>();
        Map<String, ListRead<JsonNode>> roles = new HashMap<>();
        Map<String, ListRead<JsonNode>> bindings = new HashMap<>();
        for (String ns : namespaces) {
            GetRead read = api.get("/api/v1/namespaces/" + ns);
            namespaceReads.put(ns, read);
            if (read instanceof Found) {
                accounts.put(ns, api.list("/api/v1/namespaces/" + ns + "/serviceaccounts"));
                roles.put(ns, api.list(RBAC_PATH + "/namespaces/" + ns + "/roles"));
                bindings.put(ns, api.list(RBAC_PATH + "/namespaces/" + ns + "/rolebindings"));
            }
        }
        ListRead<JsonNode> clusterRoles = api.list(RBAC_PATH + "/clusterroles");
        ListRead<JsonNode> clusterBindings = api.list(RBAC_PATH + "/clusterrolebindings");
        if (!cluster.equals(clusterIdentity(api))) {
            throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.cluster-changed");
        }
        Instant observedAt = clock.instant();
        WorkloadReads found = workloads ? workloads(transport, cluster, namespaceReads, request.deadline()) : null;

        Plan plan = new Plan(observedAt);
        // Roles first: bindings resolve their roleRef against them.
        Map<String, String> clusterRoleUids = plan.roles(Partition.CLUSTER, null, "clusterroles", clusterRoles);
        Map<String, Map<String, String>> roleUids = new HashMap<>();
        Map<String, Map<String, String>> accountUids = new HashMap<>();
        Map<String, String> namespaceUids = new HashMap<>();
        for (String ns : namespaces) {
            Partition p = Partition.namespace(ns);
            Optional<String> nsUid = plan.namespace(p, ns, namespaceReads.get(ns));
            if (nsUid.isEmpty()) {
                continue;
            }
            namespaceUids.put(ns, nsUid.get());
            accountUids.put(ns, plan.serviceAccounts(p, ns, accounts.get(ns)));
            roleUids.put(ns, plan.roles(p, ns, "namespaces/" + ns + "/roles", roles.get(ns)));
        }
        Resolver resolver = new Resolver(clusterRoleUids, roleUids, accountUids);
        plan.bindings(Partition.CLUSTER, null, "clusterrolebindings", clusterBindings, resolver);
        for (String ns : namespaces) {
            if (namespaceUids.containsKey(ns)) {
                Partition p = Partition.namespace(ns);
                Map<String, String> bound = plan.bindings(p, ns, "namespaces/" + ns + "/rolebindings", bindings.get(ns), resolver);
                String nsUid = namespaceUids.get(ns);
                plan.inNamespace(p, SERVICE_ACCOUNT, nsUid, accounts.get(ns), accountUids.get(ns));
                plan.inNamespace(p, ROLE, nsUid, roles.get(ns), roleUids.get(ns));
                plan.inNamespace(p, ROLE_BINDING, nsUid, bindings.get(ns), bound);
            }
        }
        if (found != null) {
            Instant now = clock.instant();
            int before = plan.problems.size();
            for (String ns : namespaceUids.keySet().stream().sorted().toList()) {
                plan.workloads(Partition.namespace(ns), ns, found, accountUids.get(ns), admission(accounts.get(ns)), now);
            }
            plan.groupProblems(before);
        }
        plan.emit(request, sink);
        return new DiscoveryResult(plan.coverage(boundary()), cap(plan.problems), Optional.empty(), Optional.empty(),
                Optional.of(cluster));
    }

    /** The lists of workloads by namespace, or why none of them can be used. */
    private record WorkloadReads(Map<String, Map<Workload.Kind, ListRead<Workload>>> byNamespace, Optional<Failure> failure) {
    }

    /**
     * Reads the workloads. Whatever goes wrong here belongs to them alone: the rest was read, and the cluster identified,
     * before. They may take half of the time that is left, so that some remains to deliver what was read.
     */
    private WorkloadReads workloads(KubernetesTransport transport, String cluster, Map<String, GetRead> namespaceReads, Instant deadline)
            throws InterruptedException {
        Instant now = clock.instant();
        Instant until = now.isBefore(deadline) ? now.plus(Duration.between(now, deadline).dividedBy(2)) : deadline;
        KubernetesApi api = new KubernetesApi(transport, clock, until, pageSize, maxItems, backoff);
        Map<String, Map<Workload.Kind, ListRead<Workload>>> out = new HashMap<>();
        try {
            for (String ns : namespaces) {
                if (namespaceReads.get(ns) instanceof Found) {
                    Map<Workload.Kind, ListRead<Workload>> lists = new EnumMap<>(Workload.Kind.class);
                    for (Workload.Kind kind : Workload.Kind.values()) {
                        lists.put(kind, api.list(kind.path(ns), item -> Workload.read(kind, ns, item)));
                    }
                    out.put(ns, lists);
                }
            }
            if (!cluster.equals(clusterIdentity(api))) {
                return new WorkloadReads(Map.of(), Optional.of(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.cluster-changed")));
            }
            return new WorkloadReads(out, Optional.empty());
        } catch (ConnectorException e) {
            return new WorkloadReads(Map.of(), Optional.of(new Failure(e.errorClass(), e.code())));
        }
    }

    /** By name, what admission takes from the service accounts for the pods that do not say it. */
    private static Map<String, WorkloadChains.Account> admission(ListRead<JsonNode> accounts) {
        Map<String, WorkloadChains.Account> out = new HashMap<>();
        if (accounts instanceof Listed<JsonNode> l) {
            for (JsonNode account : l.items()) {
                KubernetesApi.text(account.path("metadata").path("name")).ifPresent(name -> {
                    Set<String> names = new TreeSet<>();
                    account.path("imagePullSecrets").forEach(s -> KubernetesApi.text(s.path("name")).ifPresent(names::add));
                    out.put(name, new WorkloadChains.Account(names, account.path("automountServiceAccountToken").asBoolean(true)));
                });
            }
        }
        return out;
    }

    /** The cluster's identity: the UID of the {@code kube-system} namespace. */
    private static String clusterIdentity(KubernetesApi api) throws ConnectorException, InterruptedException {
        GetRead read = api.get("/api/v1/namespaces/kube-system");
        return switch (read) {
            case Found f -> KubernetesApi.text(f.object().path("metadata").path("uid"))
                    .filter(u -> UID.matcher(u).matches())
                    .orElseThrow(() -> new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.cluster-identity"));
            case NotFound n -> throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.cluster-identity");
            case GetFailed g -> throw new ConnectorException(g.failure().errorClass(), g.failure().code());
        };
    }

    private static List<Problem> cap(List<Problem> problems) {
        if (problems.size() <= RunCompletion.MAX_PROBLEMS) {
            return problems;
        }
        List<Problem> capped = new ArrayList<>(problems.subList(0, RunCompletion.MAX_PROBLEMS - 1));
        capped.add(new Problem(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.more-problems", Optional.empty(),
                problems.size() - capped.size()));
        return capped;
    }

    /** Resolves names to UIDs among what was read; a missing or null map means the list was not read. */
    private record Resolver(Map<String, String> clusterRoles, Map<String, Map<String, String>> roles,
            Map<String, Map<String, String>> accounts) {
    }

    /** An item rejected whole, with its problem code. */
    private static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;

        Rejected(String code) {
            super(code, null, false, false);
            this.code = code;
        }
    }

    // --- The plan: what to emit, and what each entry can claim ---------------------------------

    /** What one coverage entry can claim. */
    private static final class EntryState {
        boolean failed;
        boolean partial;
        ConsistencyClass consistency = ConsistencyClass.POINT_IN_TIME;
        long rejected;
        long planned;
        long emitted;

        void weaken(ConsistencyClass c) {
            consistency = consistency.weakest(c);
        }
    }

    private interface Emission {
        CoverageBoundary.Entry entry();

        void emit(ObservationSink sink) throws ConnectorException;
    }

    private final class Plan {
        final Instant observedAt;
        final List<Emission> emissions = new ArrayList<>();
        final Map<CoverageBoundary.Entry, EntryState> entries = new HashMap<>();
        final List<Problem> problems = new ArrayList<>();

        Plan(Instant observedAt) {
            this.observedAt = observedAt;
        }

        EntryState state(Partition p, ObservedType t) {
            return entries.computeIfAbsent(new CoverageBoundary.Entry(p, t), e -> new EntryState());
        }

        void touch(Partition p, ObservedType... types) {
            for (ObservedType t : types) {
                state(p, t);
            }
        }

        void fail(Partition p, ObservedType... types) {
            for (ObservedType t : types) {
                state(p, t).failed = true;
            }
        }

        void partial(Partition p, ObservedType... types) {
            for (ObservedType t : types) {
                state(p, t).partial = true;
            }
        }

        void problem(Failure f) {
            problems.add(Problem.general(f.errorClass(), f.code()));
        }

        /** The namespace object; if it cannot be read, its whole partition fails. */
        Optional<String> namespace(Partition p, String ns, GetRead read) {
            Failure failure = switch (read) {
                case Found f -> null;
                case NotFound n -> new Failure(ErrorClass.CONFIGURATION, "kubernetes.namespace-not-found");
                case GetFailed g -> g.failure();
            };
            if (failure == null) {
                JsonNode o = ((Found) read).object();
                try {
                    Meta meta = meta(o, null);
                    if (!meta.name.equals(ns)) {
                        throw new Rejected("kubernetes.invalid-item");
                    }
                    Map<String, String> facts = new TreeMap<>();
                    facts.put("name", meta.name);
                    meta.created.ifPresent(c -> facts.put("created", c));
                    KubernetesApi.text(o.path("status").path("phase")).ifPresent(v -> facts.put("phase", v));
                    touch(p, NAMESPACE);
                    planObject(p, NAMESPACE, meta.uid, facts(facts), locator("namespaces/" + ns, null, meta.uid), Set.of());
                    return Optional.of(meta.uid);
                } catch (Rejected r) {
                    failure = new Failure(ErrorClass.INVALID_SOURCE_DATA, r.code);
                }
            }
            problem(failure);
            fail(p, NAMESPACE_TYPES.toArray(ObservedType[]::new));
            return Optional.empty();
        }

        /** ServiceAccounts; returns accepted UIDs by name, or null if the list failed. */
        Map<String, String> serviceAccounts(Partition p, String ns, ListRead<JsonNode> read) {
            touch(p, SERVICE_ACCOUNT);
            if (!(read instanceof Listed<JsonNode> l)) {
                problem(((ListFailed<JsonNode>) read).failure());
                fail(p, SERVICE_ACCOUNT);
                return null;
            }
            Set<Uncertainty> u = listUncertainty(l, p, SERVICE_ACCOUNT);
            Map<String, String> uids = new HashMap<>();
            String collection = "namespaces/" + ns + "/serviceaccounts";
            for (JsonNode item : unique(l, p, SERVICE_ACCOUNT, collection)) {
                try {
                    Meta meta = meta(item, ns);
                    Map<String, String> facts = new TreeMap<>();
                    facts.put("namespace", ns);
                    facts.put("name", meta.name);
                    meta.created.ifPresent(c -> facts.put("created", c));
                    JsonNode automount = item.path("automountServiceAccountToken");
                    if (automount.isBoolean()) {
                        facts.put("automount", Boolean.toString(automount.booleanValue()));
                    } else if (!automount.isMissingNode() && !automount.isNull()) {
                        throw new Rejected("kubernetes.invalid-item");
                    }
                    putList(facts, "referenced_objects", referenceNames(item.path("secrets")));
                    putList(facts, "image_pull_refs", referenceNames(item.path("imagePullSecrets")));
                    planObject(p, SERVICE_ACCOUNT, meta.uid, facts(facts), locator(collection, l, meta.uid), u);
                    uids.put(meta.name, meta.uid);
                } catch (Rejected r) {
                    reject(p, SERVICE_ACCOUNT, r, collection, l, item);
                }
            }
            return uids;
        }

        /**
         * Links each accepted object of a list to its namespace: a join of two reads, so fuzzy. A failed
         * list or a rejected item leaves the entry partial.
         */
        void inNamespace(Partition p, ObjectType type, String nsUid, ListRead<JsonNode> read, Map<String, String> uids) {
            EntryState s = state(p, IN_NAMESPACE);
            s.weaken(ConsistencyClass.FUZZY);
            if (!(read instanceof Listed<JsonNode> l) || uids == null) {
                s.partial = true;
                return;
            }
            if (state(p, type).rejected > 0) {
                s.partial = true;
            }
            String collection = "namespaces/" + p.namespaceName() + "/" + collectionName(type);
            for (String uid : new TreeSet<>(uids.values())) {
                planRelationship(p, IN_NAMESPACE, ref(type, uid), ref(NAMESPACE, nsUid), locator(collection, l, uid),
                        Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
            }
        }

        /** Roles or ClusterRoles with their rules; returns accepted UIDs by name, or null if the list failed. */
        Map<String, String> roles(Partition p, String ns, String collection, ListRead<JsonNode> read) {
            ObjectType type = ns == null ? CLUSTER_ROLE : ROLE;
            touch(p, type, POLICY_RULE, HAS_RULE);
            if (!(read instanceof Listed<JsonNode> l)) {
                problem(((ListFailed<JsonNode>) read).failure());
                fail(p, type, POLICY_RULE, HAS_RULE);
                return null;
            }
            Set<Uncertainty> u = listUncertainty(l, p, type, POLICY_RULE, HAS_RULE);
            Map<String, String> uids = new HashMap<>();
            for (JsonNode item : unique(l, p, type, collection)) {
                try {
                    Meta meta = meta(item, ns);
                    Map<String, Map<String, String>> rules = rules(item.path("rules"));
                    Map<String, String> facts = new TreeMap<>();
                    if (ns != null) {
                        facts.put("namespace", ns);
                    }
                    facts.put("name", meta.name);
                    meta.created.ifPresent(c -> facts.put("created", c));
                    facts.put("rule_count", Integer.toString(item.path("rules").size()));
                    if (ns == null) {
                        aggregation(item, facts);
                    }
                    Facts roleFacts = facts(facts);
                    Map<String, Facts> ruleFacts = new TreeMap<>();
                    for (Map.Entry<String, Map<String, String>> r : rules.entrySet()) {
                        ruleFacts.put(r.getKey(), facts(r.getValue()));
                    }
                    SourceLocator at = locator(collection, l, meta.uid);
                    planObject(p, type, meta.uid, roleFacts, at, u);
                    for (Map.Entry<String, Facts> r : ruleFacts.entrySet()) {
                        String ruleId = meta.uid + ":" + r.getKey();
                        planObject(p, POLICY_RULE, ruleId, r.getValue(), at, u);
                        planRelationship(p, HAS_RULE, ref(type, meta.uid), ref(POLICY_RULE, ruleId), at, u);
                    }
                    uids.put(meta.name, meta.uid);
                } catch (Rejected r) {
                    reject(p, type, r, collection, l, item);
                    partial(p, POLICY_RULE, HAS_RULE);
                }
            }
            return uids;
        }

        /** RoleBindings or ClusterRoleBindings with their subjects and resolved references. */
        Map<String, String> bindings(Partition p, String ns, String collection, ListRead<JsonNode> read, Resolver resolver) {
            ObjectType type = ns == null ? CLUSTER_ROLE_BINDING : ROLE_BINDING;
            touch(p, type, BINDING_SUBJECT, HAS_SUBJECT);
            EntryState bindsRole = state(p, BINDS_ROLE);
            EntryState subjectAccount = state(p, SUBJECT_SERVICE_ACCOUNT);
            bindsRole.weaken(ConsistencyClass.FUZZY);
            subjectAccount.weaken(ConsistencyClass.FUZZY);
            if (!(read instanceof Listed<JsonNode> l)) {
                problem(((ListFailed<JsonNode>) read).failure());
                fail(p, type, BINDING_SUBJECT, HAS_SUBJECT, BINDS_ROLE, SUBJECT_SERVICE_ACCOUNT);
                return null;
            }
            Set<Uncertainty> u = listUncertainty(l, p, type, BINDING_SUBJECT, HAS_SUBJECT);
            Set<Uncertainty> joined = Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE);
            Map<String, String> uids = new HashMap<>();
            for (JsonNode item : unique(l, p, type, collection)) {
                try {
                    Meta meta = meta(item, ns);
                    JsonNode roleRef = item.path("roleRef");
                    String refKind = KubernetesApi.text(roleRef.path("kind")).orElse("");
                    String refName = name(roleRef.path("name"));
                    String refGroup = KubernetesApi.text(roleRef.path("apiGroup")).orElse("");
                    if (!RBAC.equals(refGroup) || !(refKind.equals("ClusterRole") || ns != null && refKind.equals("Role"))) {
                        throw new Rejected("kubernetes.invalid-role-ref");
                    }
                    Map<String, Subject> subjects = subjects(item.path("subjects"), ns);
                    Map<String, String> facts = new TreeMap<>();
                    if (ns != null) {
                        facts.put("namespace", ns);
                    }
                    facts.put("name", meta.name);
                    meta.created.ifPresent(c -> facts.put("created", c));
                    facts.put("role_ref_kind", refKind);
                    facts.put("role_ref_name", refName);
                    facts.put("role_ref_api_group", refGroup);
                    facts.put("subject_count", Integer.toString(item.path("subjects").size()));
                    Facts bindingFacts = facts(facts);
                    Map<String, Facts> subjectFacts = new TreeMap<>();
                    for (Map.Entry<String, Subject> e : subjects.entrySet()) {
                        subjectFacts.put(e.getKey(), facts(e.getValue().facts()));
                    }
                    SourceLocator at = locator(collection, l, meta.uid);
                    planObject(p, type, meta.uid, bindingFacts, at, u);
                    for (Map.Entry<String, Subject> e : subjects.entrySet()) {
                        String subjectId = meta.uid + ":" + e.getKey();
                        planObject(p, BINDING_SUBJECT, subjectId, subjectFacts.get(e.getKey()), at, u);
                        planRelationship(p, HAS_SUBJECT, ref(type, meta.uid), ref(BINDING_SUBJECT, subjectId), at, u);
                        Subject s = e.getValue();
                        // Links only to service accounts inside the boundary; others stay references.
                        if (s.kind.equals("ServiceAccount") && namespaces.contains(s.namespace)) {
                            Map<String, String> accounts = resolver.accounts.get(s.namespace);
                            if (accounts == null) {
                                subjectAccount.partial = true;
                            } else if (accounts.containsKey(s.name)) {
                                planRelationship(p, SUBJECT_SERVICE_ACCOUNT, ref(BINDING_SUBJECT, subjectId),
                                        ref(SERVICE_ACCOUNT, accounts.get(s.name)), at, joined);
                            }
                        }
                    }
                    Map<String, String> targets = refKind.equals("Role") ? resolver.roles.get(ns) : resolver.clusterRoles;
                    if (targets == null) {
                        bindsRole.partial = true;
                    } else if (targets.containsKey(refName)) {
                        planRelationship(p, BINDS_ROLE, ref(type, meta.uid),
                                ref(refKind.equals("Role") ? ROLE : CLUSTER_ROLE, targets.get(refName)), at, joined);
                    }
                    uids.put(meta.name, meta.uid);
                } catch (Rejected r) {
                    reject(p, type, r, collection, l, item);
                    partial(p, BINDING_SUBJECT, HAS_SUBJECT, BINDS_ROLE, SUBJECT_SERVICE_ACCOUNT);
                }
            }
            return uids;
        }

        /** One problem for each class and code from {@code from} on, with the first place and the sum of the counts. */
        void groupProblems(int from) {
            Map<List<Object>, Problem> grouped = new LinkedHashMap<>();
            List<Problem> tail = problems.subList(from, problems.size());
            tail.forEach(p -> grouped.merge(List.of(p.errorClass(), p.code()), p, (a, b) -> new Problem(a.errorClass(), a.code(),
                    a.locator().or(b::locator), a.occurrences() + b.occurrences())));
            tail.clear();
            problems.addAll(grouped.values());
        }

        /** The workloads of a namespace, without the pods, jobs and replica sets that a workload already accounts for. */
        void workloads(Partition p, String ns, WorkloadReads found, Map<String, String> accounts,
                Map<String, WorkloadChains.Account> admission, Instant readAt) {
            ObservedType[] types = WORKLOAD_TYPES.toArray(ObservedType[]::new);
            for (ObservedType t : types) {
                state(p, t).weaken(ConsistencyClass.FUZZY);
            }
            if (found.failure().isPresent()) {
                problem(found.failure().get());
                fail(p, types);
                return;
            }
            Map<Workload.Kind, Listed<Workload>> lists = new EnumMap<>(Workload.Kind.class);
            Set<Workload.Kind> unread = EnumSet.noneOf(Workload.Kind.class);
            found.byNamespace().get(ns).forEach((kind, read) -> {
                if (read instanceof Listed<Workload> l) {
                    listUncertainty(l, p, types);
                    lists.put(kind, l);
                } else {
                    problem(((ListFailed<Workload>) read).failure());
                    unread.add(kind);
                }
            });
            if (lists.isEmpty()) {
                fail(p, types);
                return;
            }
            if (!unread.isEmpty()) {
                partial(p, types);
            }
            if (accounts == null) {
                partial(p, RUNS_AS);
            }
            WorkloadChains chains = new WorkloadChains(lists.values().stream().flatMap(l -> l.items().stream()).toList(), unread,
                    admission);
            lists.forEach((kind, l) -> {
                for (Workload w : l.items()) {
                    SourceLocator at = locator(kind.collection(ns), l, w.uid().isEmpty() ? "invalid" : w.uid());
                    Optional<String> code = chains.repeated(w) ? Optional.of("kubernetes.duplicate-uid") : w.problem();
                    if (code.isPresent()) {
                        rejectWorkload(p, code.get(), at);
                        continue;
                    }
                    switch (chains.outcome(w)) {
                        case ACCOUNTED_FOR -> { }
                        case NOT_KNOWN -> {
                            // To list them all would be as wrong as to say nothing.
                            partial(p, types);
                            problems.add(Problem.at(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.controllers-not-read", at));
                        }
                        case LISTED -> {
                            try {
                                planWorkload(p, ns, w, chains, accounts, at, readAt);
                            } catch (Rejected r) {
                                rejectWorkload(p, r.code, at);
                            }
                        }
                    }
                }
            });
        }

        private void rejectWorkload(Partition p, String code, SourceLocator at) {
            state(p, WORKLOAD).rejected++;
            partial(p, WORKLOAD_TYPES.toArray(ObservedType[]::new));
            problems.add(Problem.at(ErrorClass.INVALID_SOURCE_DATA, code, at));
        }

        private void planWorkload(Partition p, String ns, Workload w, WorkloadChains chains, Map<String, String> accounts,
                SourceLocator at, Instant readAt) throws Rejected {
            Set<Uncertainty> u = Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE);
            Map<String, String> facts = new TreeMap<>(w.facts());
            facts.put("kind", w.kind().label);
            facts.put("namespace", ns);
            facts.put("name", w.name());
            facts.put("service_account", w.account());
            w.created().ifPresent(c -> facts.put("created", c));
            w.owner().ifPresent(o -> facts.put("controller_kind", o.label()));
            if (w.finished()) {
                facts.put("finished", "true");
            }
            if (chains.stillRuns(w) && (w.finished() || facts.containsKey("idle"))) {
                facts.put("still_running", "true");
            }
            if (chains.podsDiffer(w)) {
                facts.put("pods_differ", "true");
            }
            if (chains.podsMountToken(w)) {
                facts.put("pods_account_volume", "true");
            }
            if (w.citationProblem().isPresent()) {
                facts.put("citations_incomplete", "true");
                partial(p, WORKLOAD_REFERENCE, CITES);
                problems.add(Problem.at(ErrorClass.INVALID_SOURCE_DATA, w.citationProblem().get(), at));
            }
            Map<String, Facts> references = new TreeMap<>();
            for (Workload.Reference cited : w.references()) {
                Map<String, String> f = new TreeMap<>(Map.of("kind", cited.kind(), "namespace", ns, "name", cited.name()));
                putList(f, "ways", new TreeSet<>(cited.ways()).stream().toList());
                if (cited.optional()) {
                    f.put("optional", "true");
                }
                references.put(w.uid() + ":" + sha256(json(List.of(cited.kind(), cited.name()))), facts(f));
            }
            planObject(p, WORKLOAD, w.uid(), facts(facts), at, u, readAt);
            references.forEach((id, f) -> {
                planObject(p, WORKLOAD_REFERENCE, id, f, at, u, readAt);
                planRelationship(p, CITES, ref(WORKLOAD, w.uid()), ref(WORKLOAD_REFERENCE, id), at, u, readAt);
            });
            if (accounts != null && accounts.containsKey(w.account())) {
                planRelationship(p, RUNS_AS, ref(WORKLOAD, w.uid()), ref(SERVICE_ACCOUNT, accounts.get(w.account())), at, u, readAt);
            }
        }

        /**
         * The items of a list with unique UIDs: items sharing a UID are all rejected as conflicting (an
         * API server never returns that; it is treated as invalid data, not resolved by guessing).
         */
        List<JsonNode> unique(Listed<JsonNode> l, Partition p, ObjectType type, String collection) {
            Map<String, Integer> counts = new HashMap<>();
            for (JsonNode item : l.items()) {
                KubernetesApi.text(item.path("metadata").path("uid")).ifPresent(uid -> counts.merge(uid, 1, Integer::sum));
            }
            List<JsonNode> out = new ArrayList<>();
            for (JsonNode item : l.items()) {
                Optional<String> uid = KubernetesApi.text(item.path("metadata").path("uid"));
                if (uid.isPresent() && counts.get(uid.get()) > 1) {
                    reject(p, type, new Rejected("kubernetes.duplicate-uid"), collection, l, item);
                    continue;
                }
                out.add(item);
            }
            return out;
        }

        void reject(Partition p, ObjectType type, Rejected r, String collection, Listed<JsonNode> l, JsonNode item) {
            EntryState s = state(p, type);
            s.rejected++;
            s.partial = true;
            String uid = KubernetesApi.text(item.path("metadata").path("uid")).filter(v -> UID.matcher(v).matches())
                    .orElse("invalid");
            problems.add(Problem.at(ErrorClass.INVALID_SOURCE_DATA, r.code, locator(collection, l, uid)));
        }

        /** The uncertainty of observations read from one list: concurrent change if its pages disagreed. */
        Set<Uncertainty> listUncertainty(Listed<?> l, Partition p, ObservedType... types) {
            if (l.restarts() > 0) {
                problems.add(Problem.general(ErrorClass.UNAVAILABLE, "kubernetes.list-restarted"));
            }
            if (l.consistent()) {
                return Set.of();
            }
            problems.add(Problem.general(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.inconsistent-pages"));
            for (ObservedType t : types) {
                state(p, t).weaken(ConsistencyClass.FUZZY);
            }
            return Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE);
        }

        void planObject(Partition p, ObjectType type, String id, Facts facts, SourceLocator at, Set<Uncertainty> u) {
            planObject(p, type, id, facts, at, u, observedAt);
        }

        void planObject(Partition p, ObjectType type, String id, Facts facts, SourceLocator at, Set<Uncertainty> u, Instant when) {
            ObjectObservation o = new ObjectObservation(ObservationId.random(), ref(type, id), facts, at, when, u, p);
            plan(new CoverageBoundary.Entry(p, type), sink -> sink.object(o));
        }

        void planRelationship(Partition p, RelationshipType type, SourceObjectRef from, SourceObjectRef to,
                SourceLocator at, Set<Uncertainty> u) {
            planRelationship(p, type, from, to, at, u, observedAt);
        }

        void planRelationship(Partition p, RelationshipType type, SourceObjectRef from, SourceObjectRef to,
                SourceLocator at, Set<Uncertainty> u, Instant when) {
            RelationshipObservation r = new RelationshipObservation(ObservationId.random(), type, from, to, at, when, u, p);
            plan(new CoverageBoundary.Entry(p, type), sink -> sink.relationship(r));
        }

        private interface Send {
            void to(ObservationSink sink) throws ConnectorException;
        }

        private void plan(CoverageBoundary.Entry entry, Send send) {
            state(entry.partition(), entry.type()).planned++;
            emissions.add(new Emission() {
                @Override
                public CoverageBoundary.Entry entry() {
                    return entry;
                }

                @Override
                public void emit(ObservationSink sink) throws ConnectorException {
                    send.to(sink);
                }
            });
        }

        void emit(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
            for (Emission e : emissions) {
                EntryState s = entries.get(e.entry());
                if (s.failed) {
                    continue;
                }
                if (!clock.instant().isBefore(request.deadline())) {
                    problems.add(Problem.general(ErrorClass.TIMEOUT, "discovery.deadline-reached"));
                    return;
                }
                e.emit(sink);
                s.emitted++;
            }
        }

        /** Coverage for exactly the boundary's entries; an entry never reached is failed, never empty and complete. */
        List<Coverage> coverage(CoverageBoundary boundary) {
            List<Coverage> out = new ArrayList<>();
            for (CoverageBoundary.Entry entry : boundary.entries()) {
                EntryState s = entries.get(entry);
                if (s == null || s.failed) {
                    out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0));
                } else if (s.partial || s.emitted < s.planned) {
                    out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.PARTIAL, s.consistency, s.emitted, s.rejected));
                } else {
                    out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.COMPLETE, s.consistency, s.emitted, 0));
                }
            }
            return out;
        }
    }

    private static String collectionName(ObjectType type) {
        if (type.equals(SERVICE_ACCOUNT)) {
            return "serviceaccounts";
        }
        return type.equals(ROLE) ? "roles" : "rolebindings";
    }

    // --- Items ------------------------------------------------------------------------------------

    private record Meta(String uid, String name, Optional<String> created) {
    }

    /** UID, name and creation time; a namespaced item must be in {@code namespace}, a cluster item in none. */
    private static Meta meta(JsonNode item, String namespace) throws Rejected {
        JsonNode metadata = item.path("metadata");
        String uid = KubernetesApi.text(metadata.path("uid")).filter(v -> UID.matcher(v).matches())
                .orElseThrow(() -> new Rejected("kubernetes.invalid-item"));
        String name = name(metadata.path("name"));
        Optional<String> ns = KubernetesApi.text(metadata.path("namespace"));
        if (namespace == null ? ns.isPresent() : !ns.equals(Optional.of(namespace))) {
            throw new Rejected("kubernetes.invalid-item");
        }
        return new Meta(uid, name, KubernetesApi.text(metadata.path("creationTimestamp")));
    }

    /** An object name: 1 to 253 printable ASCII characters, no slash or percent (a path segment name). */
    private static String name(JsonNode node) throws Rejected {
        String v = KubernetesApi.text(node).orElseThrow(() -> new Rejected("kubernetes.invalid-item"));
        if (v.length() > 253 || v.contains("/") || v.contains("%") || !v.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw new Rejected("kubernetes.invalid-item");
        }
        return v;
    }

    /** Names from a list of {@code {name: ...}} references (only the names, never the objects). */
    private static List<String> referenceNames(JsonNode list) throws Rejected {
        if (list.isMissingNode() || list.isNull()) {
            return List.of();
        }
        if (!list.isArray()) {
            throw new Rejected("kubernetes.invalid-item");
        }
        TreeSet<String> names = new TreeSet<>();
        for (JsonNode r : list.values()) {
            names.add(name(r.path("name")));
        }
        return List.copyOf(names);
    }

    /** A string list field as a set; absent is empty. */
    private static List<String> strings(JsonNode list) throws Rejected {
        if (list.isMissingNode() || list.isNull()) {
            return List.of();
        }
        if (!list.isArray()) {
            throw new Rejected("kubernetes.invalid-rule");
        }
        TreeSet<String> out = new TreeSet<>();
        for (JsonNode v : list.values()) {
            // An empty string is meaningful: the core API group.
            if (!v.isString()) {
                throw new Rejected("kubernetes.invalid-rule");
            }
            out.add(v.stringValue());
        }
        return List.copyOf(out);
    }

    /** The rules of a role, keyed by the SHA-256 of their canonical form; identical rules are counted. */
    static Map<String, Map<String, String>> rules(JsonNode list) throws Rejected {
        if (list.isMissingNode() || list.isNull()) {
            return Map.of();
        }
        if (!list.isArray()) {
            throw new Rejected("kubernetes.invalid-rule");
        }
        Map<String, Map<String, String>> out = new TreeMap<>();
        Map<String, Integer> occurrences = new HashMap<>();
        for (JsonNode rule : list.values()) {
            if (!rule.isObject()) {
                throw new Rejected("kubernetes.invalid-rule");
            }
            List<String> groups = strings(rule.path("apiGroups"));
            List<String> resources = strings(rule.path("resources"));
            List<String> verbs = strings(rule.path("verbs"));
            List<String> resourceNames = strings(rule.path("resourceNames"));
            List<String> urls = strings(rule.path("nonResourceURLs"));
            if (verbs.isEmpty()) {
                throw new Rejected("kubernetes.invalid-rule");
            }
            String digest = ruleDigest(groups, resources, verbs, resourceNames, urls);
            Map<String, String> facts = new TreeMap<>();
            putList(facts, "api_groups", groups);
            putList(facts, "resources", resources);
            putList(facts, "verbs", verbs);
            putList(facts, "resource_names", resourceNames);
            putList(facts, "non_resource_urls", urls);
            out.put(digest, facts);
            occurrences.merge(digest, 1, Integer::sum);
        }
        occurrences.forEach((digest, n) -> {
            if (n > 1) {
                out.get(digest).put("occurrences", Integer.toString(n));
            }
        });
        return out;
    }

    /** SHA-256 of the canonical rule: the five lists, each sorted and unique, as a JSON array of arrays. */
    public static String ruleDigest(List<String> groups, List<String> resources, List<String> verbs,
            List<String> resourceNames, List<String> urls) {
        StringBuilder out = new StringBuilder("[");
        List<List<String>> parts = List.of(groups, resources, verbs, resourceNames, urls);
        for (int i = 0; i < parts.size(); i++) {
            out.append(i == 0 ? "" : ",").append(json(new TreeSet<>(parts.get(i))));
        }
        return sha256(out.append(']').toString());
    }

    /** SHA-256 of a subject reference: {@code [kind, apiGroup, namespace, name]} as JSON. */
    public static String subjectDigest(String kind, String apiGroup, String namespace, String name) {
        return sha256(json(List.of(kind, apiGroup, namespace, name)));
    }

    /** ClusterRole aggregation: the selectors it aggregates by, and the aggregate-to labels it carries. */
    private static void aggregation(JsonNode item, Map<String, String> facts) throws Rejected {
        JsonNode rule = item.path("aggregationRule");
        if (!rule.isMissingNode() && !rule.isNull()) {
            JsonNode selectors = rule.path("clusterRoleSelectors");
            if (!selectors.isArray() && !selectors.isMissingNode() && !selectors.isNull()) {
                throw new Rejected("kubernetes.invalid-item");
            }
            TreeSet<String> canonical = new TreeSet<>();
            if (selectors.isArray()) {
                for (JsonNode selector : selectors.values()) {
                    canonical.add(canonicalJson(selector));
                }
            }
            facts.put("aggregated", "true");
            putList(facts, "aggregation_selectors", List.copyOf(canonical));
        }
        TreeSet<String> labels = new TreeSet<>();
        JsonNode all = item.path("metadata").path("labels");
        if (all.isObject()) {
            for (Map.Entry<String, JsonNode> e : all.properties()) {
                if (e.getKey().startsWith(AGGREGATE_TO) && e.getValue().isString()) {
                    labels.add(e.getKey().substring(AGGREGATE_TO.length()) + "=" + e.getValue().stringValue());
                }
            }
        }
        putList(facts, "aggregate_to", List.copyOf(labels));
    }

    private record Subject(String kind, String apiGroup, String name, String namespace, int occurrences) {

        Map<String, String> facts() {
            Map<String, String> f = new TreeMap<>();
            f.put("kind", kind);
            if (!apiGroup.isEmpty()) {
                f.put("api_group", apiGroup);
            }
            f.put("name", name);
            if (!namespace.isEmpty()) {
                f.put("namespace", namespace);
            }
            if (occurrences > 1) {
                f.put("occurrences", Integer.toString(occurrences));
            }
            return f;
        }
    }

    /**
     * The subjects of a binding, keyed by {@link #subjectDigest}. A service account subject of a
     * RoleBinding without a namespace is in the binding's namespace.
     */
    private static Map<String, Subject> subjects(JsonNode list, String bindingNamespace) throws Rejected {
        if (list.isMissingNode() || list.isNull()) {
            return Map.of();
        }
        if (!list.isArray()) {
            throw new Rejected("kubernetes.invalid-subject");
        }
        Map<String, Subject> out = new TreeMap<>();
        for (JsonNode s : list.values()) {
            String kind = KubernetesApi.text(s.path("kind")).orElseThrow(() -> new Rejected("kubernetes.invalid-subject"));
            String group = KubernetesApi.text(s.path("apiGroup")).orElse("");
            String name = KubernetesApi.text(s.path("name")).orElseThrow(() -> new Rejected("kubernetes.invalid-subject"));
            String namespace = KubernetesApi.text(s.path("namespace")).orElse("");
            if (name.length() > 253) {
                throw new Rejected("kubernetes.invalid-subject");
            }
            switch (kind) {
                case "ServiceAccount" -> {
                    if (!group.isEmpty()) {
                        throw new Rejected("kubernetes.invalid-subject");
                    }
                    if (namespace.isEmpty()) {
                        if (bindingNamespace == null) {
                            throw new Rejected("kubernetes.invalid-subject");
                        }
                        namespace = bindingNamespace;
                    }
                    if (!NAMESPACE_NAME.matcher(namespace).matches()) {
                        throw new Rejected("kubernetes.invalid-subject");
                    }
                }
                case "User", "Group" -> {
                    if (!RBAC.equals(group) || !namespace.isEmpty()) {
                        throw new Rejected("kubernetes.invalid-subject");
                    }
                }
                default -> throw new Rejected("kubernetes.invalid-subject");
            }
            String key = subjectDigest(kind, group, namespace, name);
            Subject previous = out.get(key);
            out.put(key, new Subject(kind, group, name, namespace, previous == null ? 1 : previous.occurrences + 1));
        }
        return out;
    }

    // --- Values -----------------------------------------------------------------------------------

    /** A non-empty list as a JSON array, split over name, name_2, ... when longer than one value. */
    static void putList(Map<String, String> facts, String name, List<String> values) throws Rejected {
        if (values.isEmpty()) {
            return;
        }
        String text = json(values);
        int max = Facts.MAX_VALUE_LENGTH;
        int chunks = (text.length() + max - 1) / max;
        if (chunks > MAX_CHUNKS) {
            throw new Rejected("kubernetes.value-too-long");
        }
        for (int i = 0; i < chunks; i++) {
            String part = text.substring(i * max, Math.min(text.length(), (i + 1) * max));
            facts.put(i == 0 ? name : name + "_" + (i + 1), part);
        }
    }

    private static Facts facts(Map<String, String> values) throws Rejected {
        try {
            return Facts.of(values);
        } catch (InvalidObservationException e) {
            throw new Rejected("kubernetes.invalid-value");
        }
    }

    /** A JSON array of strings, escaped minimally and deterministically. */
    static String json(Collection<String> values) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (String v : values) {
            if (!first) {
                out.append(',');
            }
            first = false;
            quote(out, v);
        }
        return out.append(']').toString();
    }

    private static void quote(StringBuilder out, String v) {
        out.append('"');
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (c < 0x20 || c == 0x7f) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    /** Canonical JSON of a label selector: object keys sorted, arrays in order. */
    private static String canonicalJson(JsonNode node) throws Rejected {
        StringBuilder out = new StringBuilder();
        canonical(node, out, 0);
        return out.toString();
    }

    private static void canonical(JsonNode node, StringBuilder out, int depth) throws Rejected {
        if (depth > 8) {
            throw new Rejected("kubernetes.invalid-item");
        }
        if (node.isObject()) {
            out.append('{');
            boolean first = true;
            for (String key : new TreeSet<>(node.propertyNames())) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                quote(out, key);
                out.append(':');
                canonical(node.get(key), out, depth + 1);
            }
            out.append('}');
        } else if (node.isArray()) {
            out.append('[');
            boolean first = true;
            for (JsonNode v : node.values()) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                canonical(v, out, depth + 1);
            }
            out.append(']');
        } else if (node.isString()) {
            quote(out, node.stringValue());
        } else if (node.isNull()) {
            out.append("null");
        } else {
            throw new Rejected("kubernetes.invalid-item");
        }
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java runtime", e);
        }
    }

    private SourceObjectRef ref(ObjectType type, String id) {
        return new SourceObjectRef(source, type, new NativeId(id));
    }

    /** {@code k8s:<collection>@rv=<version>#<uid>}, or {@code k8s:<path>#<uid>} for one object read. */
    private static SourceLocator locator(String collection, Listed<?> list, String uid) {
        return new SourceLocator("k8s:" + collection + (list == null ? "" : "@rv=" + list.resourceVersion()) + "#" + uid);
    }
}
