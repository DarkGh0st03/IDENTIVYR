package io.identivyr.app.core.projection;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;

/**
 * A small Kubernetes cluster for the tests of remediation: what it holds is changed with plain calls, and {@link #discover}
 * publishes a run of it through the real store, as the Kubernetes connector would. Its clock is the lab's.
 */
public final class RemediationCluster {

    public static final String UID = "cluster-uid-a";
    private static final String NS = "namespace:payments";
    private static final String OTHER_NS = "namespace:shipping";
    private static final List<String> NS_TYPES = List.of("k8s.role", "k8s.role-binding", "k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> CLUSTER_TYPES = List.of("k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule",
            "k8s.binding-subject");
    private static final List<String> NS_RELS = List.of("k8s.has-rule", "k8s.has-subject");

    /** {@code kind/namespace/name}; {@code rule}: {@code groups|resources|verbs|names}, comma separated, as JSON is built from them. */
    private record Binding(String partition, String name, String roleKind, String roleName, int declared, List<String> subjects) {
    }

    private record Role(String uid, String partition, int declared, List<String> rules) {
    }

    public final String source;
    private final ProjectionLab lab;
    private final Map<String, Binding> bindings = new LinkedHashMap<>();
    private final Map<String, Role> roles = new LinkedHashMap<>();
    private final Map<String, CoverageStatus> statuses = new LinkedHashMap<>();
    private Duration clockError = Duration.ZERO;
    private UUID lastRun;
    /** How many pages of objects were read from the projection. */
    public final AtomicInteger pagesRead = new AtomicInteger();

    public RemediationCluster(PlatformTestDatabase db) {
        this(db, true);
    }

    /** @param clusterRoles whether the read plane may read what is outside the namespace */
    public RemediationCluster(PlatformTestDatabase db, boolean clusterRoles) {
        this.source = ProjectionLab.key("remediation");
        List<Grant> grants = new ArrayList<>(List.of(ProjectionLab.grant(NS, NS_TYPES, NS_RELS), ProjectionLab.grant(OTHER_NS, NS_TYPES, NS_RELS)));
        if (clusterRoles) {
            grants.add(ProjectionLab.grant("cluster", CLUSTER_TYPES, NS_RELS));
        }
        this.lab = new ProjectionLab(db).configure(source, source, "kubernetes", UID, grants.toArray(Grant[]::new));
        lab.now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    }

    public RemediationCluster role(String name, String... rules) {
        roles.put("Role/" + name, new Role("role-" + name, NS, rules.length, List.of(rules)));
        return this;
    }

    /** A Role in another namespace. The projection gives it before those of the first namespace. */
    public RemediationCluster roleElsewhere(String name, String... rules) {
        roles.put("elsewhere/" + name, new Role("another-role-" + name, OTHER_NS, rules.length, List.of(rules)));
        return this;
    }

    public RemediationCluster clusterRole(String name, String... rules) {
        roles.put("ClusterRole/" + name, new Role("cluster-role-" + name, "cluster", rules.length, List.of(rules)));
        return this;
    }

    /** The next runs see that the role has rules, and none of them. */
    public RemediationCluster withoutItsRules(String kindAndName) {
        roles.computeIfPresent(kindAndName, (key, r) -> new Role(r.uid(), r.partition(), 1, List.of()));
        return this;
    }

    public RemediationCluster removeRole(String kindAndName) {
        roles.remove(kindAndName);
        return this;
    }

    public RemediationCluster bind(String uid, String name, String role, String... subjects) {
        String[] r = role.split("/", 2);
        bindings.put(uid, new Binding(NS, name, r[0], r[1], subjects.length, List.of(subjects)));
        return this;
    }

    /** A RoleBinding in another namespace. */
    public RemediationCluster bindElsewhere(String uid, String name, String role, String... subjects) {
        bind(uid, name, role, subjects);
        bindings.computeIfPresent(uid, (u, b) -> new Binding(OTHER_NS, b.name(), b.roleKind(), b.roleName(), b.declared(), b.subjects()));
        return this;
    }

    /** A ClusterRoleBinding, to a ClusterRole. */
    public RemediationCluster bindEverywhere(String uid, String name, String clusterRole, String... subjects) {
        bindings.put(uid, new Binding("cluster", name, "ClusterRole", clusterRole, subjects.length, List.of(subjects)));
        return this;
    }

    /** What the binding itself says about the number of its subjects, whatever was read of them. */
    public RemediationCluster declares(String bindingUid, int subjects) {
        bindings.computeIfPresent(bindingUid, (uid, b) -> new Binding(b.partition(), b.name(), b.roleKind(), b.roleName(), subjects, b.subjects()));
        return this;
    }

    public RemediationCluster delete(String bindingUid) {
        bindings.remove(bindingUid);
        return this;
    }

    /** The next runs do not completely cover this type; {@code COMPLETE} ends it. */
    public RemediationCluster coverage(String partition, String type, CoverageStatus status) {
        statuses.put(partition + " " + type, status);
        return this;
    }

    /** How far the read plane's clock is from the core's in the next runs. */
    public RemediationCluster clockError(Duration value) {
        clockError = value;
        return this;
    }

    public UUID discover() {
        return discover(Duration.ZERO);
    }

    /** Begins a run now and publishes it after {@code took}. */
    public UUID discover(Duration took) {
        ProjectionLab.Run run = lab.run(source).clockError(clockError);
        roles.forEach((key, role) -> {
            String type = role.partition().equals("cluster") ? "k8s.cluster-role" : "k8s.role";
            run.observed(role.partition(), type, role.uid(), Map.of("name", key.substring(key.indexOf('/') + 1), "rule_count",
                    Integer.toString(role.declared())));
            for (int i = 0; i < role.rules().size(); i++) {
                Map<String, String> facts = new LinkedHashMap<>();
                String[] parts = role.rules().get(i).split("\\|", -1);
                String[] names = {"api_groups", "resources", "verbs", "resource_names"};
                for (int p = 0; p < parts.length; p++) {
                    if (p == 0 || !parts[p].isEmpty()) {
                        facts.put(names[p], "[\"" + parts[p].replace(",", "\",\"") + "\"]");
                    }
                }
                String id = role.uid() + ":" + role.rules().get(i).hashCode();
                run.observed(role.partition(), "k8s.policy-rule", id, facts);
                run.relationship(role.partition(), "k8s.has-rule", type, role.uid(), "k8s.policy-rule", id);
            }
        });
        bindings.forEach((uid, b) -> {
            String partition = b.partition();
            boolean clusterWide = partition.equals("cluster");
            String type = clusterWide ? "k8s.cluster-role-binding" : "k8s.role-binding";
            Map<String, String> binding = new LinkedHashMap<>(Map.of("name", b.name(), "role_ref_kind", b.roleKind(), "role_ref_name",
                    b.roleName(), "role_ref_api_group", "rbac.authorization.k8s.io", "subject_count", Integer.toString(b.declared())));
            if (!clusterWide) {
                binding.put("namespace", partition.substring("namespace:".length()));
            }
            run.observed(partition, type, uid, binding);
            for (String subject : b.subjects()) {
                String[] s = subject.split("/");
                String id = uid + ":" + Integer.toHexString(subject.hashCode());
                run.observed(partition, "k8s.binding-subject", id, s[0].equals("ServiceAccount")
                        ? Map.of("kind", s[0], "namespace", s[1], "name", s[2])
                        : Map.of("kind", s[0], "api_group", "rbac.authorization.k8s.io", "name", s[2]));
                run.relationship(partition, "k8s.has-subject", type, uid, "k8s.binding-subject", id);
            }
        });
        statuses.forEach((key, status) -> run.status(key.split(" ")[0], key.split(" ")[1], status));
        String status = run.publishAfter(took);
        if (!status.equals("PUBLISHED")) {
            throw new IllegalStateException("the run was " + status);
        }
        lastRun = run.id.value();
        pass(Duration.ofSeconds(1)); // two runs of one instant have no order
        return lastRun;
    }

    /** The core's policy for this source, as configuration. */
    public Map<String, String> policy(String prefix) {
        Map<String, String> p = new LinkedHashMap<>();
        p.put(prefix + "id", source);
        p.put(prefix + "source", source);
        p.put(prefix + "connector-type", "kubernetes");
        p.put(prefix + "modes", "FULL");
        p.put(prefix + "grants[0].partitions", NS + "," + OTHER_NS);
        p.put(prefix + "grants[0].object-types", String.join(",", NS_TYPES));
        p.put(prefix + "grants[0].relationship-types", String.join(",", NS_RELS));
        p.put(prefix + "grants[1].partitions", "cluster");
        p.put(prefix + "grants[1].object-types", String.join(",", CLUSTER_TYPES));
        p.put(prefix + "grants[1].relationship-types", String.join(",", NS_RELS));
        p.put(prefix + "consistency", "POINT_IN_TIME");
        p.put(prefix + "capabilities", "FULL_DISCOVERY,POINT_IN_TIME_READ");
        p.put(prefix + "source-identity", UID);
        return p;
    }

    public UUID lastRun() {
        return lastRun;
    }

    public void pass(Duration time) {
        lab.advance(time);
    }

    public Instant now() {
        return lab.now;
    }

    public Clock clock() {
        return new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return lab.now;
            }
        };
    }

    /** The real projection, at the lab's time whenever it is read. */
    public CurrentStateProjection projection() {
        return new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return lab.projection().read(session -> reader.read((ProjectionSession) Proxy.newProxyInstance(
                        ProjectionSession.class.getClassLoader(), new Class<?>[] {ProjectionSession.class}, (proxy, method, arguments) -> {
                            if (method.getName().equals("objects")) {
                                pagesRead.incrementAndGet();
                            }
                            try {
                                return method.invoke(session, arguments);
                            } catch (InvocationTargetException e) {
                                throw e.getCause();
                            }
                        })));
            }
        };
    }

    public DataSource dataSource() {
        return lab.dataSource;
    }
}
