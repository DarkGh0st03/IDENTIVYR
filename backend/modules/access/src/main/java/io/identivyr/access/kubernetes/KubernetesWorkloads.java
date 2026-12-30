package io.identivyr.access.kubernetes;

import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Who runs as each service account of a cluster, and what they cite (FR-010, FR-027, FR-032). It joins what one
 * projection session gives; it computes no access.
 *
 * <p>It never says "unused". A token also works outside the cluster, and a pod that starts and ends between two
 * discoveries is not seen. That nobody was observed is said only where the last reading was whole and recent.
 */
public final class KubernetesWorkloads {

    public static final String WORKLOAD = "k8s.workload";
    public static final String REFERENCE = "k8s.workload-reference";
    public static final String ACCOUNT = "k8s.service-account";
    public static final String NAMESPACE = "k8s.namespace";
    /** The types that {@link #of} needs. */
    public static final Set<String> TYPES = Set.of(WORKLOAD, REFERENCE, ACCOUNT, NAMESPACE);

    /** How the last discovery that was asked for an entry read it. */
    public enum Reading { NOT_ASKED, NEVER_READ, NOT_READ, IN_PART, WHOLE_BUT_OLD, WHOLE;

        /** Only then something that was not seen may be said not to have been observed. */
        public boolean conclusive() {
            return this == WHOLE;
        }

        /** The reading of an entry; {@code null} is an entry that nobody configured. */
        public static Reading of(CoverageEntryState entry) {
            if (entry == null || !entry.inConfiguredScope() || Boolean.FALSE.equals(entry.requestedByLatestAttempt())) {
                return NOT_ASKED;
            }
            EntryResult result = entry.latestResult();
            return switch (result) {
                case NEVER_ATTEMPTED -> NEVER_READ;
                case COMPLETE_ELIGIBLE, COMPLETE_NOT_ELIGIBLE ->
                        entry.freshness() != null && entry.freshness().state() == FreshnessState.FRESH ? WHOLE : WHOLE_BUT_OLD;
                case PARTIAL -> IN_PART;
                case FAILED, UNSUPPORTED, FAILED_RUN, REJECTED_RUN, ABANDONED_RUN -> NOT_READ;
            };
        }
    }

    public enum State { RUNNING,
        /** Itself it asks for nothing or has finished, and a job or a pod that it accounts for has not. */
        STILL_RUNNING, IDLE, FINISHED,
        /** An earlier revision of a deployment, which runs again only if somebody goes back to it. */
        KEPT_REVISION }

    public enum Token { MOUNTED, NOT_MOUNTED,
        /** Mounted for another audience: whether the API server takes it depends on that audience, which is not kept. */
        CUSTOM_AUDIENCE, NOT_DETERMINABLE }

    public enum Conclusion { WORKLOADS_OBSERVED,
        /** Workloads name it, and none of them is asked to run. */
        ONLY_NOT_RUNNING, NONE_OBSERVED, NOT_DETERMINABLE }

    /**
     * @param controller the kind of the controller, {@code null} if it has none
     * @param podsMountToken whether a pod that it accounts for has a token of the account, which {@code token} does not tell
     */
    public record Workload(ObjectState item, String namespace, String kind, String name, String account, State state, Token token,
            String controller, boolean hostPath, boolean podsDiffer, boolean podsMountToken, boolean citationsIncomplete) {
    }

    public record Citation(Workload workload, List<String> ways, boolean optional) {
    }

    /** An object as somebody names it. That it exists was not observed. */
    public record Cited(String namespace, String kind, String name) {
    }

    /**
     * @param item {@code null} if workloads name the account and it was not observed
     * @param throughSecret workloads that cite a secret that the account lists: they may use its token
     */
    public record Account(ObjectState item, String namespace, String name, List<Workload> workloads, List<Citation> throughSecret,
            List<Cited> cites, Conclusion conclusion) {
    }

    /** @param notSeen workloads that an earlier discovery saw and the last one did not */
    public record Place(String namespace, Reading accounts, Reading workloads, Reading citations, int notSeen) {
    }

    public record Report(List<Place> places, List<Account> accounts, SortedMap<Cited, List<Citation>> citations) {

        /** Why it may not be said that nobody was observed to cite {@code cited}; empty if it may. */
        public Set<String> doubts(Cited cited) {
            Set<String> out = new TreeSet<>();
            if (places.stream().noneMatch(p -> p.namespace().equals(cited.namespace()) && p.citations().conclusive() && p.workloads().conclusive())) {
                out.add("citations-not-read-whole-and-recently");
            }
            accounts.stream().filter(a -> a.namespace().equals(cited.namespace())).flatMap(a -> a.workloads().stream()).forEach(w -> {
                if (w.podsDiffer()) {
                    out.add("a-pod-cites-more-than-its-workload");
                }
                if (revision(w.kind(), w.controller())) {
                    out.add("a-replica-set-of-a-deployment-is-not-read-further");
                }
            });
            return out;
        }
    }

    private static final Set<Applicability> OBSERVED = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);
    /** Without these an object cannot be placed: then the reading of its namespace is not whole. */
    private static final Map<String, Set<String>> REQUIRED = Map.of(ACCOUNT, Set.of("namespace", "name"),
            WORKLOAD, Set.of("namespace", "name", "kind", "service_account"), REFERENCE, Set.of("namespace", "name", "kind", "ways"));
    private static final Comparator<Cited> ORDER = Comparator.comparing(Cited::namespace).thenComparing(Cited::kind).thenComparing(Cited::name);

    private KubernetesWorkloads() {
    }

    public static Report of(Collection<ObjectState> objects, Collection<CoverageEntryState> coverage) {
        Map<EntryKey, CoverageEntryState> entries = new HashMap<>();
        coverage.forEach(c -> entries.put(c.entry(), c));
        // Accounts first: a template that says nothing of the token follows its account.
        SortedMap<List<String>, ObjectState> accounts = new TreeMap<>(Comparator.<List<String>, String>comparing(List::getFirst).thenComparing(List::getLast));
        Map<String, Integer> notSeen = new HashMap<>();
        Set<ObjectState> unreadable = new HashSet<>();
        SortedMap<String, String> namespaces = new TreeMap<>();
        coverage.stream().map(c -> c.entry().partition()).filter(p -> p != null && p.startsWith("namespace:"))
                .forEach(p -> namespaces.put(p.substring("namespace:".length()), p));
        for (ObjectState o : objects) {
            if (!seen(o) || !Set.of(ACCOUNT, WORKLOAD, REFERENCE).contains(o.type())) {
                continue;
            }
            if (!REQUIRED.get(o.type()).stream().allMatch(f -> fact(o, f) != null)) {
                unreadable.add(o);
            } else if (o.type().equals(ACCOUNT)) {
                accounts.put(List.of(fact(o, "namespace"), fact(o, "name")), o);
            }
        }
        Map<String, Workload> byId = new TreeMap<>();
        for (ObjectState o : objects) {
            if (o.type().equals(WORKLOAD)) {
                if (seen(o) && !unreadable.contains(o)) {
                    byId.put(o.nativeId(), workload(o, accounts.get(List.of(fact(o, "namespace"), fact(o, "service_account")))));
                } else if (o.applicability() == Applicability.UNKNOWN && o.partition() != null) {
                    notSeen.merge(o.partition(), 1, Integer::sum);
                }
            }
        }
        SortedMap<Cited, List<Citation>> citations = new TreeMap<>(ORDER);
        Map<String, List<Cited>> citedBy = new HashMap<>();
        for (ObjectState o : objects) {
            Workload w = o.type().equals(REFERENCE) && seen(o) && !unreadable.contains(o) ? byId.get(o.nativeId().substring(0, Math.max(0, o.nativeId().indexOf(':')))) : null;
            // A citation is as current as its workload: after a change of the workload the old ones are not seen again.
            if (w != null && o.latestObservation() != null && w.item().latestObservation() != null
                    && o.latestObservation().runId().equals(w.item().latestObservation().runId())) {
                Cited cited = new Cited(fact(o, "namespace"), fact(o, "kind"), fact(o, "name"));
                citations.computeIfAbsent(cited, c -> new ArrayList<>()).add(new Citation(w,
                        JsonStrings.read(fact(o, "ways")).orElse(List.of()), "true".equals(fact(o, "optional"))));
                citedBy.computeIfAbsent(w.item().nativeId(), k -> new ArrayList<>()).add(cited);
            }
        }
        Set<String> spoiled = unreadable.stream().map(ObjectState::partition).filter(Objects::nonNull).collect(Collectors.toSet());
        List<Place> places = namespaces.entrySet().stream().map(e -> {
            String p = e.getValue();
            Function<String, Reading> read = type -> {
                Reading r = Reading.of(entries.get(new EntryKey(p, Kind.OBJECT, type)));
                return r.conclusive() && spoiled.contains(p) ? Reading.IN_PART : r;
            };
            return new Place(e.getKey(), read.apply(ACCOUNT), read.apply(WORKLOAD), read.apply(REFERENCE), notSeen.getOrDefault(p, 0));
        }).toList();
        Map<List<String>, List<Workload>> users = new HashMap<>();
        byId.values().forEach(w -> users.computeIfAbsent(List.of(w.namespace(), w.account()), k -> new ArrayList<>()).add(w));
        users.keySet().forEach(k -> accounts.putIfAbsent(k, null));
        List<Account> out = new ArrayList<>();
        accounts.forEach((key, item) -> {
            String namespace = key.getFirst();
            List<Workload> own = users.getOrDefault(key, List.of()).stream()
                    .sorted(Comparator.comparing(Workload::kind).thenComparing(Workload::name).thenComparing(w -> w.item().nativeId())).toList();
            List<Citation> through = item == null || fact(item, "referenced_objects") == null ? List.of()
                    : JsonStrings.read(fact(item, "referenced_objects")).orElse(List.of()).stream()
                            .flatMap(s -> citations.getOrDefault(new Cited(namespace, "Secret", s), List.of()).stream()).toList();
            Set<Cited> cites = new TreeSet<>(ORDER);
            own.forEach(w -> cites.addAll(citedBy.getOrDefault(w.item().nativeId(), List.of())));
            boolean whole = places.stream().anyMatch(p -> p.namespace().equals(namespace) && p.workloads().conclusive());
            Conclusion conclusion = own.stream().anyMatch(w -> w.state() == State.RUNNING || w.state() == State.STILL_RUNNING) ? Conclusion.WORKLOADS_OBSERVED
                    : !whole ? Conclusion.NOT_DETERMINABLE : own.isEmpty() ? Conclusion.NONE_OBSERVED : Conclusion.ONLY_NOT_RUNNING;
            out.add(new Account(item, namespace, key.getLast(), own, through, List.copyOf(cites), conclusion));
        });
        return new Report(places, out, citations);
    }

    private static Workload workload(ObjectState o, ObjectState account) {
        String kind = fact(o, "kind");
        String controller = fact(o, "controller_kind");
        boolean revision = revision(kind, controller);
        State state = flag(o, "still_running") ? State.STILL_RUNNING : flag(o, "finished") ? State.FINISHED : !flag(o, "idle") ? State.RUNNING : revision ? State.KEPT_REVISION : State.IDLE;
        return new Workload(o, fact(o, "namespace"), kind, fact(o, "name"), fact(o, "service_account"), state,
                revision ? Token.NOT_DETERMINABLE : token(o, kind, account), controller, flag(o, "host_path"), flag(o, "pods_differ"),
                flag(o, "pods_account_volume"), revision || flag(o, "citations_incomplete"));
    }

    /** Of these discovery keeps only whose they are and the account, also when the deployment they name was not found. */
    private static boolean revision(String kind, String controller) {
        return "ReplicaSet".equals(kind) && "Deployment".equals(controller);
    }

    private static Token token(ObjectState o, String kind, ObjectState account) {
        if (flag(o, "account_volume")) {
            return Token.MOUNTED;
        }
        Token without = flag(o, "account_volume_audience") ? Token.CUSTOM_AUDIENCE : Token.NOT_MOUNTED;
        // Of a real pod admission has already decided: what the account says now does not matter.
        if ("Pod".equals(kind)) {
            return without;
        }
        String automount = fact(o, "automount");
        if (automount == null) {
            if (account == null) {
                return Token.NOT_DETERMINABLE;
            }
            automount = fact(account, "automount");
        }
        return "false".equals(automount) ? without : Token.MOUNTED;
    }

    private static boolean seen(ObjectState o) {
        return OBSERVED.contains(o.applicability());
    }

    private static boolean flag(ObjectState o, String name) {
        return "true".equals(fact(o, name));
    }

    private static String fact(ObjectState o, String name) {
        return o.applicableVersion() == null ? null : o.applicableVersion().facts().get(name);
    }
}
