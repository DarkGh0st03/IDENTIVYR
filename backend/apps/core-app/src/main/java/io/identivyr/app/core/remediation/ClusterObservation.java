package io.identivyr.app.core.remediation;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryCoverage;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RunRef;
import io.identivyr.remediation.NamespaceReading;
import io.identivyr.remediation.ObservedRoleBinding;
import io.identivyr.remediation.ObservedRoleBinding.Subject;
import io.identivyr.remediation.RolePermissions.Rule;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Predicate;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * RoleBindings and roles as the read plane last saw them, read from the current-state projection: each answer in one
 * session, so from one state of the database.
 *
 * <p>What one run read is told apart from what is only remembered: an object counts for a run if that very run observed it,
 * and an absence only if that run may prove one ({@code latestEligibleForAbsence}).
 */
final class ClusterObservation {

    private static final String CLUSTER = "cluster";
    private static final String CLUSTER_ROLE_BINDING = "k8s.cluster-role-binding";
    private static final String ROLE_BINDING = "k8s.role-binding";
    private static final String BINDING_SUBJECT = "k8s.binding-subject";
    private static final String HAS_SUBJECT = "k8s.has-subject";
    private static final String POLICY_RULE = "k8s.policy-rule";
    private static final String HAS_RULE = "k8s.has-rule";
    private static final int PAGE = 1000;
    private static final int MAX_CHUNKS = 4;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final CurrentStateProjection projection;

    ClusterObservation(CurrentStateProjection projection) {
        this.projection = projection;
    }

    /**
     * A binding that exists according to the latest complete and fresh discovery.
     *
     * @param rules empty if the role was not completely observed by the same run
     */
    record Current(ObservedRoleBinding binding, int declaredSubjects, UUID run, Optional<List<Rule>> rules) {
    }

    /**
     * @param run the latest run that covered the namespace's bindings
     * @param rules of the role asked for; empty if that run does not know them, an empty list if the role is not there
     * @param others what every binding that is there gives the ServiceAccount in the namespace; empty if that run does not
     *     know it completely
     * @param othersReadable whether a later run may know it: false if the read plane may not read ClusterRoleBindings
     */
    record After(UUID run, NamespaceReading reading, Optional<List<Rule>> rules, Optional<List<Given>> others, boolean othersReadable) {
    }

    /** @param binding kind, namespace and name, as they are shown */
    record Given(String binding, List<Rule> rules) {
    }

    /** Empty unless the binding is contemporary: observed by the latest evidence, complete, fresh, of the confirmed cluster. */
    Optional<Current> current(String source, String bindingUid) {
        return projection.read(session -> {
            ObjectState binding = first(session, source, ROLE_BINDING, o -> o.nativeId().equals(bindingUid));
            if (binding == null || binding.applicability() != Applicability.CONTEMPORARY) {
                return Optional.<Current>empty();
            }
            UUID run = binding.latestObservation().runId();
            Coverage coverage = new Coverage(session, source);
            String cluster = coverage.clusterOf(binding.partition(), ROLE_BINDING, run);
            if (cluster == null || !coverage.complete(binding.partition(), BINDING_SUBJECT, run)
                    || !coverage.complete(binding.partition(), HAS_SUBJECT, run)) {
                return Optional.empty();
            }
            ObservedRoleBinding observed = binding(cluster, binding, subjects(session, source, binding.partition(), run));
            return Optional.of(new Current(observed, number(binding, "subject_count"), run,
                    rules(session, source, coverage, run, observed.roleKind(), observed.namespace(), observed.roleName())));
        });
    }

    /**
     * What the latest run that covered the namespace saw there. Empty if none did, if it began before {@code from}, or if it
     * is {@code known}: this is asked every few seconds while a run is awaited, and only a new one is worth reading.
     *
     * @param known a run that is not wanted again, or null
     */
    Optional<After> latest(RoleBindingDeletion operation, Instant from, UUID known) {
        String source = operation.source();
        String namespace = operation.namespace();
        return projection.read(session -> {
            String partition = "namespace:" + namespace;
            Coverage coverage = new Coverage(session, source);
            RunRef run = coverage.latest(partition, ROLE_BINDING);
            if (run == null || run.sourceIdentity() == null || run.runId().equals(known)) {
                return Optional.<After>empty();
            }
            // The read plane's clock and the core's: whichever says earlier.
            Instant started = run.startedAtClaim() == null || run.receivedAt().isBefore(run.startedAtClaim()) ? run.receivedAt()
                    : run.startedAtClaim();
            if (started.isBefore(from)) {
                return Optional.empty();
            }
            boolean complete = coverage.complete(partition, ROLE_BINDING, run.runId())
                    && coverage.complete(partition, BINDING_SUBJECT, run.runId())
                    && coverage.complete(partition, HAS_SUBJECT, run.runId());
            Map<String, List<Subject>> subjects = subjects(session, source, partition, run.runId());
            List<ObservedRoleBinding> bindings = new ArrayList<>();
            each(session, source, ROLE_BINDING, o -> {
                if (o.partition().equals(partition) && seenBy(o, run.runId())) {
                    bindings.add(binding(run.sourceIdentity(), o, subjects));
                }
            });
            return Optional.of(new After(run.runId(),
                    new NamespaceReading(run.sourceIdentity(), namespace, started, complete, bindings),
                    rules(session, source, coverage, run.runId(), operation.roleKind().kubernetes(), namespace, operation.roleName()),
                    complete ? others(session, source, coverage, run, bindings, operation) : Optional.empty(),
                    coverage.has(CLUSTER, CLUSTER_ROLE_BINDING)));
        });
    }

    /** What the account gets in the namespace from its RoleBindings and from the ClusterRoleBindings, itself or as one of its groups. */
    private static Optional<List<Given>> others(ProjectionSession session, String source, Coverage coverage, RunRef run,
            List<ObservedRoleBinding> inNamespace, RoleBindingDeletion operation) {
        for (String type : List.of(CLUSTER_ROLE_BINDING, BINDING_SUBJECT, HAS_SUBJECT)) {
            if (!coverage.complete(CLUSTER, type, run.runId())) {
                return Optional.empty();
            }
        }
        List<ObservedRoleBinding> all = new ArrayList<>(inNamespace);
        Map<String, List<Subject>> subjects = subjects(session, source, CLUSTER, run.runId());
        each(session, source, CLUSTER_ROLE_BINDING, o -> {
            if (seenBy(o, run.runId())) {
                all.add(binding(run.sourceIdentity(), o, subjects));
            }
        });
        List<Given> given = new ArrayList<>();
        for (ObservedRoleBinding b : all) {
            if (b.subjects().stream().noneMatch(s -> isAccount(s, operation))) {
                continue;
            }
            Optional<List<Rule>> rules = rules(session, source, coverage, run.runId(), b.roleKind(), b.namespace(), b.roleName());
            if (rules.isEmpty()) {
                return Optional.empty();
            }
            given.add(new Given(b.namespace().isEmpty() ? "ClusterRoleBinding " + b.name() : "RoleBinding " + b.namespace() + "/" + b.name(),
                    rules.get()));
        }
        return Optional.of(given);
    }

    /** The names under which the API server knows a ServiceAccount: itself, its user name, and the groups of every ServiceAccount. */
    private static boolean isAccount(Subject s, RoleBindingDeletion operation) {
        String namespace = operation.serviceAccountNamespace();
        return switch (s.kind()) {
            case "ServiceAccount" -> s.name().equals(operation.serviceAccountName()) && s.namespace().equals(namespace);
            case "User" -> s.name().equals("system:serviceaccount:" + namespace + ":" + operation.serviceAccountName());
            case "Group" -> List.of("system:serviceaccounts", "system:serviceaccounts:" + namespace, "system:authenticated").contains(s.name());
            default -> false;
        };
    }

    /** SHA-256 of the rules whatever their order: they are a set. */
    static String digest(List<Rule> rules) {
        List<String> lines = rules.stream().map(r -> JSON.writeValueAsString(
                List.of(sorted(r.apiGroups()), sorted(r.resources()), sorted(r.verbs()), sorted(r.resourceNames())))).distinct().sorted().toList();
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\n", lines).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    private static List<String> sorted(List<String> values) {
        return values.stream().sorted(Comparator.naturalOrder()).toList();
    }

    // --- Roles

    private static Optional<List<Rule>> rules(ProjectionSession session, String source, Coverage coverage, UUID run, String roleKind,
            String namespace, String roleName) {
        boolean cluster = roleKind.equals("ClusterRole");
        String partition = cluster ? CLUSTER : "namespace:" + namespace;
        String type = cluster ? "k8s.cluster-role" : "k8s.role";
        if (!coverage.complete(partition, type, run) || !coverage.complete(partition, POLICY_RULE, run)
                || !coverage.complete(partition, HAS_RULE, run)) {
            return Optional.empty();
        }
        ObjectState role = first(session, source, type, o -> o.partition().equals(partition) && seenBy(o, run)
                && roleName.equals(o.applicableVersion().facts().get("name")));
        if (role == null) {
            return Optional.of(List.of());
        }
        List<Rule> rules = new ArrayList<>();
        // The native id of a rule starts with the UID of its role.
        each(session, source, POLICY_RULE, o -> {
            if (o.nativeId().startsWith(role.nativeId() + ":") && seenBy(o, run)) {
                Map<String, String> facts = o.applicableVersion().facts();
                rules.add(new Rule(list(facts, "api_groups"), list(facts, "resources"), list(facts, "verbs"), list(facts, "resource_names")));
            }
        });
        return rules.isEmpty() && number(role, "rule_count") > 0 ? Optional.empty() : Optional.of(rules);
    }

    /** A list that the connector wrote as JSON, over {@code name}, {@code name_2} and so on when it is long. */
    private static List<String> list(Map<String, String> facts, String name) {
        StringBuilder text = new StringBuilder(facts.getOrDefault(name, ""));
        for (int i = 2; i <= MAX_CHUNKS; i++) {
            text.append(facts.getOrDefault(name + "_" + i, ""));
        }
        try {
            return text.isEmpty() ? List.of() : JSON.readValue(text.toString(), new TypeReference<List<String>>() { });
        } catch (JacksonException e) {
            throw new IllegalStateException("a published policy rule is not readable");
        }
    }

    // --- Bindings

    private static Map<String, List<Subject>> subjects(ProjectionSession session, String source, String partition, UUID run) {
        Map<String, List<Subject>> subjects = new HashMap<>();
        // The native id of a subject starts with the UID of its binding.
        each(session, source, BINDING_SUBJECT, o -> {
            if (o.partition().equals(partition) && seenBy(o, run)) {
                Map<String, String> f = o.applicableVersion().facts();
                subjects.computeIfAbsent(o.nativeId().substring(0, o.nativeId().lastIndexOf(':')), k -> new ArrayList<>())
                        .add(new Subject(f.getOrDefault("api_group", ""), f.getOrDefault("kind", ""), f.getOrDefault("namespace", ""),
                                f.getOrDefault("name", "")));
            }
        });
        return subjects;
    }

    private static ObservedRoleBinding binding(String cluster, ObjectState o, Map<String, List<Subject>> subjects) {
        Map<String, String> f = o.applicableVersion().facts();
        return new ObservedRoleBinding(cluster, f.getOrDefault("namespace", ""), f.getOrDefault("name", ""), o.nativeId(), "",
                f.getOrDefault("role_ref_api_group", ""), f.getOrDefault("role_ref_kind", ""), f.getOrDefault("role_ref_name", ""),
                subjects.getOrDefault(o.nativeId(), List.of()));
    }

    private static int number(ObjectState o, String fact) {
        try {
            return Integer.parseInt(o.applicableVersion().facts().getOrDefault(fact, ""));
        } catch (NumberFormatException e) {
            throw new IllegalStateException("a published object has no " + fact);
        }
    }

    // --- The projection

    private static boolean seenBy(ObjectState o, UUID run) {
        return o.latestObservation() != null && run.equals(o.latestObservation().runId()) && o.applicableVersion() != null;
    }

    private static ObjectState first(ProjectionSession session, String source, String type, Predicate<ObjectState> wanted) {
        ObjectState[] found = new ObjectState[1];
        each(session, source, type, o -> {
            if (found[0] == null && wanted.test(o)) {
                found[0] = o;
            }
        });
        return found[0];
    }

    /** Every object of a type. Objects are ordered by type first, so the type is one contiguous part. */
    private static void each(ProjectionSession session, String source, String type, Consumer<ObjectState> action) {
        ObjectKey after = new ObjectKey(type, "");
        while (true) {
            // The projection may give fewer than asked: only an empty page is the end.
            List<ObjectState> page = session.objects(source, Optional.of(after), PAGE);
            if (page.isEmpty()) {
                return;
            }
            for (ObjectState o : page) {
                if (!o.type().equals(type)) {
                    return;
                }
                action.accept(o);
            }
            after = new ObjectKey(type, page.getLast().nativeId());
        }
    }

    /** The coverage entries of a source, by partition and type. */
    private static final class Coverage {

        private final Map<List<String>, CoverageEntryState> entries = new HashMap<>();

        Coverage(ProjectionSession session, String source) {
            session.coverage(source).stream().filter(e -> e.entry().partition() != null)
                    .forEach(e -> entries.put(List.of(e.entry().partition(), e.entry().type()), e));
        }

        boolean has(String partition, String type) {
            return entries.containsKey(List.of(partition, type));
        }

        RunRef latest(String partition, String type) {
            CoverageEntryState entry = entries.get(List.of(partition, type));
            return entry == null || entry.latestCoverage() == null ? null : entry.latestCoverage().run();
        }

        /** Whether this run is the latest that covered the entry, and what it did not see is not there. */
        boolean complete(String partition, String type, UUID run) {
            CoverageEntryState entry = entries.get(List.of(partition, type));
            return entry != null && is(entry.latestCoverage(), run) && is(entry.latestEligibleForAbsence(), run);
        }

        String clusterOf(String partition, String type, UUID run) {
            RunRef latest = latest(partition, type);
            return latest != null && latest.runId().equals(run) && complete(partition, type, run) ? latest.sourceIdentity() : null;
        }

        private static boolean is(EntryCoverage coverage, UUID run) {
            return coverage != null && coverage.run().runId().equals(run);
        }
    }
}
