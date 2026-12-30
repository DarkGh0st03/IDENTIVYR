package io.identivyr.access.kubernetes;

import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesReach.Part;
import io.identivyr.access.kubernetes.KubernetesReach.Target;
import io.identivyr.access.kubernetes.RbacRule.Covers;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * What a rule gives through one kind of binding, and which parts of it give nothing or may give nothing (ADR-056 §12). A rule is a
 * product: each of its verbs on each of its resources for each of its names. Every factor is taken alone, and possible requests for it
 * are asked of {@link RbacRule} as the forward question does; what is no request is what {@link KubernetesRequest} refuses. No
 * rule of access is written here.
 *
 * <p>A {@code *} stays. It is tried with one resource of each scope, those the server treats in a way of their own, and one that nobody knows.
 *
 * @param granted whether anything of the rule is granted
 * @param notGranted what the forward question denies, or what is no request
 * @param undecided what it answers with UNKNOWN
 * @param uncertain what is granted, but on something that nobody observed
 */
record RuleParts(boolean granted, List<Part> notGranted, List<Part> undecided, List<Part> uncertain) {

    /** Nothing that a request can have. */
    static final String NOT_A_REQUEST = "not-a-request";
    /** Among the resources of the part, those that belong to the whole cluster: a RoleBinding does not give them. */
    static final String WHOLE_CLUSTER = "resource-of-the-whole-cluster";
    static final String URL_IN_NAMESPACE = "url-through-a-role-binding";
    /** The server never gets a name with the request for a collection, so a rule for names does not cover it. */
    static final String COLLECTION = "collection-request-has-no-name";
    /** A RoleBinding gives its own namespace only. */
    static final String OTHER_NAMESPACE = "another-namespace";
    static final String NAMES_NOTHING = "rule-names-nothing";
    static final String NAME_NOT_KNOWN = "name-not-known-when-authorized";
    static final String NAME_NOT_GIVEN = "request-name-not-given";
    static final String SCOPE_NOT_OBSERVED = "resource-scope-not-observed";
    static final String UNUSUAL_METHOD = "not-a-standard-http-method";

    /** What forming one request and asking the rule about it takes, in steps of {@link Work}. */
    private static final int REQUEST = 10;
    /** What it takes to find out that there is no such request: about as long as ten that there are. */
    private static final int REFUSED = 10 * REQUEST;
    private static final String ANY = "*";
    private static final List<String> VERBS = List.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection");
    /** Checks that the server makes for roles beside the request. */
    private static final List<String> CHECKS = List.of("bind", "escalate");
    private static final String RBAC = "rbac.authorization.k8s.io";
    /** Stand for what nobody knows: a custom resource, an API group, an object. */
    private static final String INVENTED_GROUP = "identivyr.invalid";
    private static final String INVENTED = "identivyr-any";
    /** The resources whose requests or whose names follow a rule of their own. */
    private static final List<Target> SPECIAL = List.of(new Target("", "namespaces"), new Target(RBAC, "clusterroles"), new Target(RBAC, "roles"),
            new Target("certificates.k8s.io", "signers"));

    /** @param namespace of the RoleBinding, or {@code null} through a ClusterRoleBinding */
    static RuleParts of(RbacRule rule, String namespace, Work work) {
        return new Trial(rule, namespace, work).run();
    }

    /** A concrete resource that a rule could be about. */
    private record Asked(String apiGroup, String resource, String subresource) {
    }

    /** The names of a rule that are treated alike, with one of them. Compared by identity: a rule can have thousands. */
    private static final class Names {

        private final String example;
        private final List<String> all;

        Names(String example, List<String> all) {
            this.example = example;
            this.all = all;
        }
    }

    private record Verdict(Covers covers, String reason) {
    }

    /** What several resources, or several URLs, have in common in one part. */
    private record Alike(String reason, List<String> verbs, Set<Names> names) {
    }

    private static final class Trial {

        private final RbacRule rule;
        private final String namespace;
        private final Work work;
        private final boolean anyVerb;
        private final boolean emptyName;
        private final List<Names> names;
        private boolean granted;
        /** By reason and resource: which verbs, and for each the names. */
        private final Map<String, Map<Target, Map<String, Set<Names>>>> no = new TreeMap<>();
        private final Map<String, Map<Target, Map<String, Set<Names>>>> open = new TreeMap<>();
        private final Map<Alike, List<String>> noUrls = new LinkedHashMap<>();
        private final Map<Alike, List<String>> unusual = new LinkedHashMap<>();
        private final Map<Target, Set<String>> scopeNotKnown = new LinkedHashMap<>();

        Trial(RbacRule rule, String namespace, Work work) {
            this.rule = rule;
            this.namespace = namespace;
            this.work = work;
            this.anyVerb = rule.verbs().contains(ANY);
            this.emptyName = rule.names().contains("");
            this.names = names();
        }

        RuleParts run() {
            urls();
            List<String> groups = rule.apiGroups().contains(ANY) ? List.of(ANY) : distinct(rule.apiGroups());
            List<String> resources = rule.resources().contains(ANY) ? List.of(ANY) : distinct(rule.resources());
            for (String group : groups) {
                for (String resource : resources) {
                    target(new Target(group, resource));
                }
            }
            List<Part> notGranted = new ArrayList<>(parts(no));
            notGranted.addAll(ofUrls(noUrls));
            if (rule.urls().isEmpty() && (groups.isEmpty() || resources.isEmpty())) {
                notGranted.add(new Part(NAMES_NOTHING, verbs(), List.of(), List.of(), List.of()));
            }
            Map<Alike, List<Target>> uncertain = new LinkedHashMap<>();
            scopeNotKnown.forEach((t, verbs) -> put(uncertain, new Alike(SCOPE_NOT_OBSERVED, List.copyOf(verbs), Set.of()), t));
            return new RuleParts(granted, List.copyOf(notGranted), parts(open), Stream.concat(ofResources(uncertain).stream(), ofUrls(unusual).stream()).toList());
        }

        private List<String> verbs() {
            return anyVerb ? List.of(ANY) : distinct(rule.verbs());
        }

        private static List<String> distinct(Collection<String> values) {
            return List.copyOf(new TreeSet<>(values));
        }

        /** What one name of a kind gets, every name of it gets: only the kinds are tried, and there are few, however many names a rule has. */
        private List<Names> names() {
            if (rule.names().isEmpty()) {
                return List.of(new Names(null, List.of()));
            }
            Map<String, List<String>> kinds = new TreeMap<>();
            distinct(rule.names()).forEach(n -> kinds.computeIfAbsent(kind(n), k -> new ArrayList<>()).add(n));
            return kinds.values().stream().map(all -> new Names(all.getFirst(), List.copyOf(all))).toList();
        }

        private String kind(String name) {
            if (name.isEmpty() || name.equals(ANY)) {
                return "itself " + name; // A request without a name, and what the server asks for the node of the account.
            }
            if (canBeAsked(name)) {
                return name.equals(namespace) ? "namespace" : "name";
            }
            String asked = ofDomain(name);
            // Of a signer the server compares the domain, which ends at the first slash.
            return asked.equals(name) || !canBeAsked(asked) ? "in no request" : asked.indexOf('/') == asked.length() - 2 ? "domain" : "path";
        }

        private boolean canBeAsked(String name) {
            return request(null, "get", new Asked(INVENTED_GROUP, INVENTED, null), name).isPresent();
        }

        /** A name that a rule for a whole domain covers; any other name as it is. */
        private static String ofDomain(String name) {
            return name.length() > 2 && name.endsWith("/*") ? name.substring(0, name.length() - 1) + "x" : name;
        }

        private void urls() {
            List<String> verbs = verbs();
            for (String url : distinct(rule.urls())) {
                if (namespace != null) {
                    put(noUrls, new Alike(URL_IN_NAMESPACE, verbs, Set.of()), url);
                    continue;
                }
                String prefix = RbacRule.withoutLast('*', url);
                List<String> asked = url.endsWith(ANY) ? List.of(prefix, prefix + "x", prefix + "/x") : List.of(url);
                List<String> none = new ArrayList<>();
                List<String> doubtful = new ArrayList<>();
                for (String verb : verbs) {
                    String method = verb.equals(ANY) ? "get" : verb;
                    RbacRule alone = new RbacRule(List.of(method), List.of(), List.of(), List.of(), List.of(url));
                    Optional<KubernetesRequest> covered = asked.stream().flatMap(u -> formed(() -> KubernetesRequest.url(method, u)).stream())
                            .filter(q -> alone.covers(q) == Covers.YES).findFirst();
                    if (covered.isEmpty()) {
                        none.add(verb);
                    } else {
                        granted = true;
                        if (covered.get().unusualMethod()) {
                            doubtful.add(verb);
                        }
                    }
                }
                if (!none.isEmpty()) {
                    put(noUrls, new Alike(NOT_A_REQUEST, none, Set.of()), url);
                }
                if (!doubtful.isEmpty()) {
                    put(unusual, new Alike(UNUSUAL_METHOD, doubtful, Set.of()), url);
                }
            }
        }

        /** One resource of the rule with each verb and each kind of name. */
        private void target(Target t) {
            boolean wildcard = t.apiGroup().equals(ANY) || t.resource().startsWith(ANY);
            work.steps(REQUEST);
            List<Asked> asked = asked(t);
            // With "*" as the verb, only what the server really asks for these resources: nobody misses a verb that does not exist.
            boolean roles = asked.stream().anyMatch(Trial::isRole);
            List<String> verbs = !anyVerb ? distinct(rule.verbs()) : roles ? Stream.concat(VERBS.stream(), CHECKS.stream()).toList() : VERBS;
            for (Names n : names) {
                Map<String, Set<String>> reasons = new TreeMap<>();
                Set<String> undecided = new TreeSet<>();
                boolean anything = false;
                for (String verb : verbs) {
                    for (Asked a : asked) {
                        if (roles && CHECKS.contains(verb) && !isRole(a)) {
                            continue; // Among the resources of a "*", the server makes this check for roles only.
                        }
                        Verdict v = verdict(verb, t, a, n);
                        if (v.covers() == Covers.YES) {
                            anything = true;
                            granted = true;
                            if (namespace != null && ResourceScope.of(a.apiGroup(), a.resource()) == ResourceScope.NOT_KNOWN) {
                                scopeNotKnown.computeIfAbsent(t, k -> new TreeSet<>()).add(anyVerb ? ANY : verb);
                            }
                        } else if (a.subresource() != null && t.resource().equals(ANY)) {
                            continue; // Tried only to know whether anything is granted.
                        } else if (v.covers() != Covers.NO) {
                            anything = true;
                            undecided.add(v.reason());
                            add(open, v.reason(), t, verb, n);
                        } else {
                            reasons.computeIfAbsent(v.reason(), k -> new TreeSet<>()).add(verb);
                        }
                    }
                }
                boolean nothing = !anything;
                reasons.forEach((reason, of) -> {
                    boolean obvious = reason.equals(NOT_A_REQUEST) && (anyVerb || wildcard) || reason.equals(OTHER_NAMESPACE) && t.resource().startsWith(ANY)
                            // The rule covers the request for a collection by its empty name, whatever else it names.
                            || reason.equals(COLLECTION) && emptyName;
                    if (nothing || !obvious) {
                        boolean all = anyVerb && !roles && of.size() == VERBS.size() || anyVerb && nothing;
                        (all ? List.of(ANY) : of).forEach(verb -> add(no, reason, t, verb, n));
                    }
                });
            }
        }

        private static boolean isRole(Asked a) {
            return a.apiGroup().equals(RBAC) && a.subresource() == null && Set.of("roles", "clusterroles").contains(a.resource());
        }

        private static void add(Map<String, Map<Target, Map<String, Set<Names>>>> to, String reason, Target t, String verb, Names n) {
            to.computeIfAbsent(reason, k -> new LinkedHashMap<>()).computeIfAbsent(t, k -> new TreeMap<>()).computeIfAbsent(verb, k -> new LinkedHashSet<>()).add(n);
        }

        /** Whether this verb is granted on this resource for this name, by the rule of these three alone. */
        private Verdict verdict(String verb, Target t, Asked a, Names n) {
            String name = n.example;
            RbacRule alone = new RbacRule(List.of(verb), List.of(t.apiGroup()), List.of(t.resource()), name == null ? List.of() : List.of(name), List.of());
            boolean formed = false;
            Covers best = Covers.NO;
            for (String asked : examples(name)) {
                for (String place : places(name)) {
                    Optional<KubernetesRequest> q = request(place, verb, a, asked);
                    if (q.isEmpty()) {
                        continue;
                    }
                    formed = true;
                    Covers c = alone.covers(q.get());
                    // The question may give a name, but the request for a collection does not: without an empty name in the rule it is denied.
                    if (c == Covers.ONLY_A_NAME && !emptyName && request(place, verb, a, null).filter(r -> !r.couldNameAnObject()).isPresent()) {
                        c = Covers.NO;
                    }
                    if (c == Covers.YES) {
                        return new Verdict(c, null);
                    }
                    best = best == Covers.NO ? c : best;
                }
            }
            if (best != Covers.NO) {
                return new Verdict(best, best == Covers.ONLY_A_NAME ? NAME_NOT_KNOWN : NAME_NOT_GIVEN);
            }
            if (!formed) {
                boolean elsewhere = namespace != null && examples(name).stream().anyMatch(asked -> request(null, verb, a, asked).isPresent());
                return new Verdict(best, elsewhere ? WHOLE_CLUSTER : NOT_A_REQUEST);
            }
            return new Verdict(best, ResourceScope.of(a.apiGroup(), a.resource()) == ResourceScope.NAMESPACE && namespace != null ? OTHER_NAMESPACE
                    : KubernetesRequest.neverNamed(verb) ? COLLECTION : NOT_A_REQUEST);
        }

        /** Names that a request can carry when the rule has this one, that one first; {@code null}: no name. */
        private List<String> examples(String name) {
            List<String> out = new ArrayList<>();
            if (name == null) {
                out.add(INVENTED);
            } else if (!name.isEmpty()) {
                out.add(ofDomain(name)); // A signer is asked for by its domain too.
            }
            // Also what the question does not name: the server is sent no name, or one that the rule would have to have.
            out.add(null);
            if (namespace != null) {
                out.add(namespace); // Its own namespace is named by itself.
            }
            return out;
        }

        private List<String> places(String name) {
            if (namespace != null) {
                return List.of(namespace);
            }
            List<String> out = new ArrayList<>();
            out.add(null);
            out.add(INVENTED);
            if (name != null && !name.isEmpty()) {
                out.add(name);
            }
            return out;
        }

        /** The resources by which a resource of the rule is tried. */
        private static List<Asked> asked(Target t) {
            String[] parts = t.resource().split("/", 2);
            String sub = parts.length == 1 ? null : parts[1];
            if (!parts[0].equals(ANY)) {
                Set<String> groups = !t.apiGroup().equals(ANY) ? Set.of(t.apiGroup()) : new TreeSet<>(ResourceScope.groupsOf(parts[0]));
                return Stream.concat(groups.stream(), t.apiGroup().equals(ANY) ? Stream.of(INVENTED_GROUP) : Stream.empty())
                        .map(g -> new Asked(g, parts[0], sub)).toList();
            }
            boolean anyGroup = t.apiGroup().equals(ANY);
            String group = anyGroup ? "" : t.apiGroup();
            Set<Asked> out = new LinkedHashSet<>();
            Stream.of(ResourceScope.NAMESPACED, ResourceScope.CLUSTER).flatMap(s -> ResourceScope.anyOf(group, s).stream())
                    .forEach(r -> out.add(new Asked(group, r, sub)));
            SPECIAL.stream().filter(s -> anyGroup || s.apiGroup().equals(group)).forEach(s -> out.add(new Asked(s.apiGroup(), s.resource(), sub)));
            if (anyGroup || !group.isEmpty()) {
                out.add(new Asked(anyGroup ? INVENTED_GROUP : group, INVENTED, sub));
            }
            if (sub == null) {
                List.copyOf(out).forEach(a -> out.add(new Asked(a.apiGroup(), a.resource(), INVENTED)));
            }
            return List.copyOf(out);
        }

        private Optional<KubernetesRequest> request(String namespace, String verb, Asked a, String name) {
            return formed(() -> KubernetesRequest.resource(verb, a.apiGroup(), a.resource(), a.subresource(), namespace, name));
        }

        private Optional<KubernetesRequest> formed(Supplier<KubernetesRequest> request) {
            work.steps(REQUEST);
            try {
                return Optional.of(request.get());
            } catch (IllegalArgumentException e) {
                work.steps(REFUSED);
                return Optional.empty();
            }
        }

        /** The same verbs for the same names, on several resources, are one part. The names are written once, however many resources there are. */
        private static List<Part> parts(Map<String, Map<Target, Map<String, Set<Names>>>> by) {
            Map<Alike, List<Target>> out = new LinkedHashMap<>();
            by.forEach((reason, targets) -> targets.forEach((t, verbs) -> {
                Map<Set<Names>, Set<String>> alike = new LinkedHashMap<>();
                verbs.forEach((verb, names) -> alike.computeIfAbsent(names, k -> new TreeSet<>()).add(verb));
                alike.forEach((names, of) -> put(out, new Alike(reason, List.copyOf(of), names), t));
            }));
            return ofResources(out);
        }

        private static <T> void put(Map<Alike, List<T>> to, Alike alike, T one) {
            to.computeIfAbsent(alike, k -> new ArrayList<>()).add(one);
        }

        private static List<Part> ofResources(Map<Alike, List<Target>> by) {
            return by.entrySet().stream().map(e -> new Part(e.getKey().reason(), e.getKey().verbs(), List.copyOf(e.getValue()),
                    e.getKey().names().stream().flatMap(n -> n.all.stream()).sorted().toList(), List.of())).toList();
        }

        private static List<Part> ofUrls(Map<Alike, List<String>> by) {
            return by.entrySet().stream().map(e -> new Part(e.getKey().reason(), e.getKey().verbs(), List.of(), List.of(), List.copyOf(e.getValue()))).toList();
        }
    }
}
