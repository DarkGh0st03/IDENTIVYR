package io.identivyr.access.kubernetes;

import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.ItemTypes;
import io.identivyr.access.Reads;
import io.identivyr.access.Reason;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The RBAC objects of one cluster as one projection session gives them, joined for evaluation.
 *
 * <p>Roles are found by the kind and the <b>name</b> a binding refers to, as the API server does, never through
 * {@code k8s.binds-role} or {@code k8s.subject-service-account}: those are joins of two reads, which can say
 * nothing about an absence. {@code k8s.has-rule} and {@code k8s.has-subject} come from one list each.
 *
 * <p>Nothing is dropped in silence. An item that was not observed in a complete run is absent, and the coverage of
 * its entry decides whether that may be said. An item whose state is not known, whose facts cannot be read or
 * whose parts are fewer than it declares stays, marked, so that it can prevent a DENIED.
 */
public final class KubernetesFacts {

    static final String CLUSTER = "cluster";
    static final String SERVICE_ACCOUNT = "k8s.service-account";
    static final String ROLE = "k8s.role";
    static final String CLUSTER_ROLE = "k8s.cluster-role";
    static final String ROLE_BINDING = "k8s.role-binding";
    static final String CLUSTER_ROLE_BINDING = "k8s.cluster-role-binding";
    static final String POLICY_RULE = "k8s.policy-rule";
    static final String BINDING_SUBJECT = "k8s.binding-subject";
    static final String HAS_RULE = "k8s.has-rule";
    static final String HAS_SUBJECT = "k8s.has-subject";

    /** Everything {@link Reader} looks at. A type added there is added here. */
    public static final ItemTypes READS = ItemTypes.of(
            Set.of(SERVICE_ACCOUNT, ROLE, CLUSTER_ROLE, ROLE_BINDING, CLUSTER_ROLE_BINDING, POLICY_RULE, BINDING_SUBJECT), Set.of(HAS_RULE, HAS_SUBJECT));

    /** For a loader: the items are taken page by page, so that a large cluster is not in memory twice. */
    public static final Reads BY_PAGE = new Reads(READS, Optional.of(Reader::new));

    /** One item as evidence. Only a usable one can be a premise; the others can only prevent a conclusion. */
    record Evidence(String type, String id, boolean usable, Applicability applicability, Set<String> findings,
            LatestObservation observation, EntryKey entry) {

        /** An allow-list, like the one of a witness step: a state added later is not usable. */
        private static final Set<Applicability> USABLE = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);
    }

    /** A rule of a role; {@code rule} is empty if it cannot be read, and then it could be any rule. */
    record RuleItem(Evidence link, Evidence item, Optional<RbacRule> rule) {
    }

    record Role(Evidence item, List<RuleItem> rules, boolean complete) {
    }

    /** What a role is found by: its kind, {@code cluster} or its namespace, and its name ({@code null} if it cannot be read). */
    record RoleName(String type, String partition, String name) {
    }

    /** A subject of a binding; {@code name} is {@code null} if it cannot be read, and then it could be anybody. */
    record SubjectItem(Evidence link, Evidence item, String kind, String namespace, String name) {
    }

    /** {@code partition}: where it grants. {@code role} is {@code null} if the reference cannot be read. */
    record Binding(Evidence item, String partition, RoleName role, List<SubjectItem> subjects, boolean complete) {
    }

    /**
     * The ServiceAccounts somebody could act as (M2-10), by their user names: those observed, whatever their state, and those a
     * binding names, as an account or as a user, which may not exist. A name the API server would not accept for an account is none.
     *
     * @param gaps for each namespace whose accounts are not all known, why: there can be others in it
     * @param namespaces those observed and those of the accounts and of the groups of accounts that a binding names
     * @param impersonable the names that rules on impersonating accounts are limited to, in whatever namespace
     */
    public record ServiceAccounts(Set<String> users, Map<String, Set<Reason>> gaps, Set<String> namespaces, Set<String> impersonable) {
    }

    /**
     * The bindings of a partition, by their place in its list, so that a question about one user need not look at those of others.
     *
     * @param anybody those with a group or with something that cannot be read: they can be about any user
     * @param byUser all others, by the names of the users and accounts they are about
     */
    private record Named(List<Integer> anybody, Map<String, List<Integer>> byUser) {
    }

    private static final String ACCOUNT_USER = "system:serviceaccount:";
    private static final String ACCOUNT_GROUP = "system:serviceaccounts:";
    private static final Pattern NAMESPACE_NAME = Pattern.compile("[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?");
    private static final Pattern ACCOUNT_NAME = Pattern.compile("(?=.{1,253}$)[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*");

    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,9}");

    private final String source;
    private final List<DependencySet.Entry> entries = new ArrayList<>();
    private final Map<EntryKey, EvidenceScope> scopes = new HashMap<>();
    private final Map<String, List<Binding>> bindings = new HashMap<>();
    private final Map<String, Named> named = new HashMap<>();
    private final Map<RoleName, List<Role>> roles = new HashMap<>();
    private final Set<KubernetesUser.ServiceAccount> accounts = new HashSet<>();
    private final Set<String> accountUsers = new TreeSet<>();
    private final Map<String, Set<Reason>> accountGaps = new TreeMap<>();
    private final Set<String> namespaces = new TreeSet<>();
    private final Set<String> impersonable = new TreeSet<>();
    /** Also those whose state is not known. */
    private final Set<KubernetesUser.ServiceAccount> namedAccounts = new HashSet<>();
    private final Set<Reason> unreadableSubjects = new TreeSet<>();

    /**
     * What is kept of the items while they are read. A rule and a subject are nearly all of a large cluster, and only what they
     * say and their evidence is needed: whether something refers to them is known when everything was read.
     */
    public static final class Reader implements Reads.Reader {

        /** A rule or a subject. The one that it is not is {@code null}. */
        private record Part(Evidence item, Optional<RbacRule> rule, Named subject, long occurrences) {
        }

        /** The facts of a subject, as they are. */
        private record Named(String kind, String namespace, String name) {
        }

        private record Link(Evidence evidence, String to) {
        }

        /** The roles, the bindings and the accounts. */
        private final Map<ObjectKey, ObjectState> items = new HashMap<>();
        private final Map<ObjectKey, Part> parts = new HashMap<>();
        /** By the type of the relationship and the id of what has the part. */
        private final Map<ObjectKey, List<Link>> links = new HashMap<>();
        private final Map<List<Finding>, Set<String>> codesOf = new HashMap<>();
        private final Map<EntryKey, EntryKey> sameEntry = new HashMap<>();
        private final Map<RbacRule, RbacRule> sameRule = new HashMap<>();
        private boolean joined;

        @Override
        public void object(ObjectState o) {
            if (!present(o.applicability())) {
                return;
            }
            ObjectKey key = new ObjectKey(o.type(), o.nativeId());
            switch (o.type()) {
                case POLICY_RULE -> parts.put(key, new Part(evidence(o), RbacRule.of(facts(o)).map(r -> sameRule.computeIfAbsent(r, x -> x)), null, occurrences(o)));
                case BINDING_SUBJECT -> {
                    Map<String, String> f = facts(o);
                    parts.put(key, new Part(evidence(o), Optional.empty(), new Named(f.get("kind"), f.get("namespace"), f.get("name")), occurrences(o)));
                }
                case ROLE, CLUSTER_ROLE, ROLE_BINDING, CLUSTER_ROLE_BINDING, SERVICE_ACCOUNT -> items.put(key, o);
                default -> { }
            }
        }

        @Override
        public void relationship(RelationshipState r) {
            if (present(r.applicability()) && (r.type().equals(HAS_RULE) || r.type().equals(HAS_SUBJECT))) {
                Evidence link = evidence(r.type(), r.from().nativeId() + ">" + r.to().nativeId(), r.applicability(), r.findings(), r.latestObservation(),
                        new EntryKey(r.partition(), Kind.RELATIONSHIP, r.type()));
                links.computeIfAbsent(new ObjectKey(r.type(), r.from().nativeId()), k -> new ArrayList<>()).add(new Link(link, r.to().nativeId()));
            }
        }

        /** Once, when everything was read: what was kept on the way is let go. */
        public KubernetesFacts join(SourceState source, Collection<CoverageEntryState> coverage) {
            if (joined) {
                throw new IllegalStateException("the items were joined already");
            }
            joined = true;
            KubernetesFacts facts = new KubernetesFacts(source, this, coverage);
            Stream.of(items, parts, links, codesOf, sameEntry, sameRule).forEach(Map::clear);
            return facts;
        }

        private List<Link> links(String type, ObjectState from) {
            return links.getOrDefault(new ObjectKey(type, from.nativeId()), List.of()).stream().sorted(Comparator.comparing(Link::to)).toList();
        }

        private Evidence evidence(ObjectState o) {
            return evidence(o.type(), o.nativeId(), o.applicability(), o.findings(), o.latestObservation(), new EntryKey(o.partition(), Kind.OBJECT, o.type()));
        }

        /** The items of an entry have it, and mostly their findings too, in common: one copy of each is kept. */
        private Evidence evidence(String type, String id, Applicability a, List<Finding> findings, LatestObservation observation, EntryKey entry) {
            Set<String> codes = codesOf.computeIfAbsent(findings, all -> {
                Set<String> found = new TreeSet<>();
                all.forEach(f -> found.add(f.code()));
                return Collections.unmodifiableSet(found);
            });
            return new Evidence(type, id, Evidence.USABLE.contains(a) && observation != null, a, codes, observation,
                    sameEntry.computeIfAbsent(entry, e -> e));
        }
    }

    /** From what one projection session says about one source: at least the items of the types of {@link #READS}. */
    public KubernetesFacts(SourceState source, Collection<ObjectState> objects, Collection<RelationshipState> relationships,
            Collection<CoverageEntryState> coverage) {
        this(source, read(objects, relationships), coverage);
    }

    private static Reader read(Collection<ObjectState> objects, Collection<RelationshipState> relationships) {
        Reader reader = new Reader();
        objects.forEach(reader::object);
        relationships.forEach(reader::relationship);
        return reader;
    }

    private KubernetesFacts(SourceState source, Reader read, Collection<CoverageEntryState> coverage) {
        this.source = source.source();
        coverage.forEach(c -> {
            entries.add(DependencySet.Entry.of(source, c));
            scopes.put(c.entry(), c.scope());
        });
        read.items.values().stream().sorted(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId)).forEach(o -> {
            switch (o.type()) {
                case ROLE, CLUSTER_ROLE -> role(o, read);
                case ROLE_BINDING, CLUSTER_ROLE_BINDING -> binding(o, read);
                case SERVICE_ACCOUNT -> {
                    account(o);
                    if (o.partition() != null && facts(o).get("name") != null) {
                        KubernetesUser.ServiceAccount account = new KubernetesUser.ServiceAccount(o.partition().replaceFirst("^namespace:", ""),
                                facts(o).get("name"));
                        namedAccounts.add(account);
                        if (read.evidence(o).usable()) {
                            accounts.add(account);
                        }
                    } else {
                        unreadableSubjects.add(new Reason("subject-not-readable", o.type() + "/" + o.nativeId()));
                    }
                }
                default -> { }
            }
        });
        bindings.values().stream().flatMap(List::stream).flatMap(b -> b.subjects().stream()).filter(s -> s.name() != null).forEach(this::named);
        bindings.forEach((partition, all) -> named.put(partition, byUser(all)));
        roles.values().stream().flatMap(List::stream).flatMap(r -> r.rules().stream()).flatMap(r -> r.rule().stream()).filter(RbacRule::impersonatesAccounts)
                .flatMap(r -> r.names().stream()).filter(n -> ACCOUNT_NAME.matcher(n).matches()).forEach(impersonable::add);
        Set<String> partitions = new TreeSet<>();
        coverage.forEach(c -> partitions.add(c.entry().partition()));
        partitions.stream().filter(p -> p.startsWith("namespace:")).forEach(p -> {
            namespaces.add(p.substring("namespace:".length()));
            EntryKey key = new EntryKey(p, Kind.OBJECT, SERVICE_ACCOUNT);
            Set<Reason> why = DependencySet.resolve(new DependencyRequest(Map.of(this.source, Set.of(key))), entries).blocking();
            if (!why.isEmpty()) {
                gap(p.substring("namespace:".length())).addAll(why);
            }
        });
    }

    private void account(ObjectState o) {
        String namespace = place(o).substring("namespace:".length());
        if (facts(o).get("name") == null) {
            gap(namespace).add(new Reason("facts-not-readable", o.type() + "/" + o.nativeId()));
        } else {
            accountUser(namespace, facts(o).get("name"));
        }
    }

    private void accountUser(String namespace, String name) {
        if (namespace != null && name != null && NAMESPACE_NAME.matcher(namespace).matches() && ACCOUNT_NAME.matcher(name).matches()) {
            accountUsers.add(ACCOUNT_USER + namespace + ":" + name);
            namespaces.add(namespace);
        }
    }

    /** What a subject of a binding says of accounts. RBAC compares user names: a User can be named as an account is. */
    private void named(SubjectItem s) {
        switch (s.kind()) {
            case "ServiceAccount" -> accountUser(s.namespace(), s.name());
            case "User" -> {
                String[] parts = s.name().startsWith(ACCOUNT_USER) ? s.name().substring(ACCOUNT_USER.length()).split(":", -1) : new String[0];
                if (parts.length == 2) {
                    accountUser(parts[0], parts[1]);
                }
            }
            default -> {
                String namespace = s.name().startsWith(ACCOUNT_GROUP) ? s.name().substring(ACCOUNT_GROUP.length()) : "";
                if (NAMESPACE_NAME.matcher(namespace).matches()) {
                    namespaces.add(namespace);
                }
            }
        }
    }

    private Set<Reason> gap(String namespace) {
        return accountGaps.computeIfAbsent(namespace, k -> new TreeSet<>());
    }

    /** Everything but what a complete run did not find: about that one, the coverage of the entry decides. */
    private static boolean present(Applicability a) {
        return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;
    }

    private static Map<String, String> facts(ObjectState o) {
        return o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
    }

    private void role(ObjectState o, Reader read) {
        List<RuleItem> rules = new ArrayList<>();
        long found = 0;
        for (Reader.Link link : read.links(HAS_RULE, o)) {
            Reader.Part rule = read.parts.get(new ObjectKey(POLICY_RULE, link.to()));
            rules.add(new RuleItem(link.evidence(), rule == null ? null : rule.item(), rule == null ? Optional.empty() : rule.rule()));
            found += rule == null ? 0 : rule.occurrences();
        }
        String name = facts(o).get("name");
        roles.computeIfAbsent(new RoleName(o.type(), place(o), name), k -> new ArrayList<>())
                .add(new Role(read.evidence(o), rules, declares(o, "rule_count", found)));
    }

    private void binding(ObjectState o, Reader read) {
        List<SubjectItem> subjects = new ArrayList<>();
        long found = 0;
        for (Reader.Link link : read.links(HAS_SUBJECT, o)) {
            Reader.Part s = read.parts.get(new ObjectKey(BINDING_SUBJECT, link.to()));
            Reader.Named n = s == null ? new Reader.Named(null, null, null) : s.subject();
            boolean readable = n.name() != null && switch (String.valueOf(n.kind())) {
                case "User", "Group" -> true;
                case "ServiceAccount" -> n.namespace() != null;
                default -> false;
            };
            subjects.add(new SubjectItem(link.evidence(), s == null ? null : s.item(), n.kind(), n.namespace(), readable ? n.name() : null));
            found += s == null ? 0 : s.occurrences();
            // The server accepts a user or a group whose name is a space; nothing can be named so here.
            if (!readable || n.name().isBlank()) {
                unreadableSubjects.add(new Reason("subject-not-readable", BINDING_SUBJECT + "/" + link.to()));
            }
        }
        if (!declares(o, "subject_count", found)) {
            unreadableSubjects.add(new Reason("subjects-incomplete", o.type() + "/" + o.nativeId()));
        }
        Map<String, String> f = facts(o);
        String kind = f.get("role_ref_kind");
        String name = f.get("role_ref_name");
        RoleName role = name == null ? null : "ClusterRole".equals(kind) ? new RoleName(CLUSTER_ROLE, CLUSTER, name)
                : "Role".equals(kind) && o.type().equals(ROLE_BINDING) ? new RoleName(ROLE, place(o), name) : null;
        bindings.computeIfAbsent(place(o), k -> new ArrayList<>())
                .add(new Binding(read.evidence(o), place(o), role, subjects, declares(o, "subject_count", found)));
    }

    /** The partition an object grants in. One recorded without a partition is placed by its own facts. */
    private static String place(ObjectState o) {
        return o.type().equals(CLUSTER_ROLE) || o.type().equals(CLUSTER_ROLE_BINDING) ? CLUSTER
                : o.partition() != null ? o.partition() : "namespace:" + facts(o).get("namespace");
    }

    private static long occurrences(ObjectState o) {
        return number(facts(o).getOrDefault("occurrences", "1"));
    }

    /** Whether as many parts were found as the item says it has. */
    private static boolean declares(ObjectState o, String count, long found) {
        long declared = number(facts(o).get(count));
        return declared >= 0 && found >= declared;
    }

    private static long number(String text) {
        return text != null && NUMBER.matcher(text).matches() ? Long.parseLong(text) : -1;
    }

    String source() {
        return source;
    }

    public ServiceAccounts serviceAccounts() {
        return new ServiceAccounts(Collections.unmodifiableSet(accountUsers), Collections.unmodifiableMap(accountGaps),
                Collections.unmodifiableSet(namespaces), Collections.unmodifiableSet(impersonable));
    }

    List<DependencySet.Entry> entries() {
        return entries;
    }

    List<Binding> bindings(String partition) {
        return bindings.getOrDefault(partition, List.of());
    }

    private static Named byUser(List<Binding> all) {
        Named out = new Named(new ArrayList<>(), new HashMap<>());
        for (int i = 0; i < all.size(); i++) {
            Binding b = all.get(i);
            if (b.complete() && b.subjects().stream().allMatch(s -> s.name() != null && (s.kind().equals("User") || s.kind().equals("ServiceAccount")))) {
                for (SubjectItem s : b.subjects()) {
                    List<Integer> of = out.byUser.computeIfAbsent(s.kind().equals("User") ? s.name() : ACCOUNT_USER + s.namespace() + ":" + s.name(),
                            k -> new ArrayList<>());
                    if (of.isEmpty() || !of.getLast().equals(i)) {
                        of.add(i);
                    }
                }
            } else {
                out.anybody.add(i);
            }
        }
        return out;
    }

    /** The bindings of a partition, in their order, without those that name only other users and accounts, all of them readable. */
    List<Binding> bindings(String partition, KubernetesUser user) {
        Named of = named.get(partition);
        if (of == null) {
            return List.of();
        }
        List<Binding> all = bindings.get(partition);
        return Stream.concat(of.anybody.stream(), of.byUser.getOrDefault(user.name(), List.of()).stream()).sorted().map(all::get).toList();
    }

    /** Where there are bindings, in a fixed order: the cluster first. */
    List<String> partitionsWithBindings() {
        return bindings.keySet().stream().sorted().toList();
    }

    /** The subjects of all bindings, those that cannot be read included. */
    Stream<SubjectItem> subjects() {
        return bindings.values().stream().flatMap(List::stream).flatMap(b -> b.subjects().stream());
    }

    Set<KubernetesUser.ServiceAccount> accounts() {
        return namedAccounts;
    }

    /** Why the subjects above may not be all that the bindings and the accounts name. */
    Set<Reason> unreadableSubjects() {
        return unreadableSubjects;
    }

    List<Role> roles(RoleName name) {
        return roles.getOrDefault(name, List.of());
    }

    /** Roles whose name cannot be read, where the named one would be: each could be it. */
    List<Role> namelessRoles(RoleName like) {
        return roles(new RoleName(like.type(), like.partition(), null));
    }

    boolean observed(KubernetesUser.ServiceAccount account) {
        return accounts.contains(account);
    }

    /** Whether all of these items were read under one consistency claim. */
    boolean oneScope(Collection<Evidence> items) {
        Set<EvidenceScope> found = new HashSet<>();
        items.forEach(i -> found.add(scopes.get(i.entry())));
        return found.size() == 1 && !found.contains(null);
    }
}
