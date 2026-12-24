package io.identivyr.access.directory;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryFacts.Edge;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Whether a principal is a member of a group of the same Active Directory domain, directly or through other groups
 * (M2-8, ADR-050): layer L1, forward queries only. CONFIRMED is "member", DENIED "not a member", UNKNOWN "cannot be
 * determined".
 *
 * <p>The search goes from the group down to its members, over {@code ad.member-of}, and the primary group of the
 * principal is added at the end. Each group is visited once, so cycles end. The groups found this way are <b>all</b>
 * those that can lead to the target, as long as each of their member lists was read: a group that nobody read matters
 * only if it is one of them, and then it is named by a list that was read. This is what makes a gap elsewhere harmless.
 *
 * <p>It is the membership the directory stores, not the token of a logon, and not access to anything.
 */
public final class DirectoryMembershipEvaluator implements AccessEvaluator<DirectoryFacts> {

    public static final String NAME = "active-directory-membership";
    public static final String VERSION = "2";
    /** The only action there is. */
    public static final Action MEMBER = new Action("member");
    /** What is taken as given about the domain, for every query. */
    public static final Map<String, String> DOMAIN = Map.of(
            "membership", "stored values of member and primaryGroupID",
            "member-lists", "proven readable by the connector, version " + ConnectorVersion.FIRST_SOUND + " or later");
    public static final int DEFAULT_MAX_STEPS = 1_000_000;
    /** How many reasons or conditions an UNKNOWN names; one more says that there are others. */
    static final int MAX_NAMED = 50;

    /** Principals that are recorded only as members (ADR-040 §4), with the reason why no answer is given about them (M2-R-30). */
    private static final Map<String, String> NOT_REPRESENTABLE = Map.of(
            "ad.foreign-security-principal", "foreign-security-principal-not-representable", "ad.contact", "contact-not-representable");
    private static final Set<String> PRINCIPALS = Set.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP);
    private static final Pattern GUID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    private final Set<String> subtrees;
    private final int maxSteps;

    /** @param subtrees the partitions of the source, as its configured boundary names them */
    public DirectoryMembershipEvaluator(Collection<String> subtrees) {
        this(subtrees, DEFAULT_MAX_STEPS);
    }

    /** @param maxSteps how many memberships one evaluation may look at */
    public DirectoryMembershipEvaluator(Collection<String> subtrees, int maxSteps) {
        if (maxSteps < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        if (subtrees.isEmpty()) {
            throw new IllegalArgumentException("a directory is read in at least one subtree");
        }
        this.subtrees = Collections.unmodifiableSet(new TreeSet<>(subtrees));
        this.maxSteps = maxSteps;
    }

    public static DirectoryMembershipEvaluator of(SourceState source) {
        return new DirectoryMembershipEvaluator(source.configuredBoundary().stream().map(EntryKey::partition).toList());
    }

    /** Both identifiers are {@code objectGUID}s, as the connector writes them. */
    public static AccessQuery query(EntityRef principal, EntityRef group) {
        AccessQuery query = new AccessQuery(new Subject(principal), MEMBER, new Resource(group));
        check(query);
        return query;
    }

    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, DOMAIN, Map.of());
    }

    /**
     * Why the coverage of an entry supports nothing about memberships although it is complete: the connector that read it is
     * too old. Without a coverage the entry already supports nothing, and says why itself.
     */
    public static Optional<Reason> superseded(CoverageEntryState entry) {
        return entry.latestCoverage() != null && !ConnectorVersion.sound(entry.latestCoverage().run().connectorVersion())
                ? Optional.of(Reason.of(ConnectorVersion.SUPERSEDED)) : Optional.empty();
    }

    private static void check(AccessQuery query) {
        EntityRef who = query.subject().ref();
        EntityRef group = query.resource().ref();
        if (!query.action().equals(MEMBER)) {
            throw new IllegalArgumentException("the only action is " + MEMBER.name());
        }
        if (!group.type().equals(DirectoryFacts.GROUP)) {
            throw new IllegalArgumentException("only a group has members");
        }
        if (!isPrincipal(who.type())) {
            throw new IllegalArgumentException("not a principal of a directory");
        }
        // Another spelling of a GUID would match nothing, and the absence of a match would be read as "not a member".
        if (!GUID.matcher(who.nativeId()).matches() || !GUID.matcher(group.nativeId()).matches()) {
            throw new IllegalArgumentException("a directory object is named by its objectGUID, in lower case");
        }
    }

    static boolean isPrincipal(String type) {
        return PRINCIPALS.contains(type) || NOT_REPRESENTABLE.containsKey(type);
    }

    /** Whether the subject of a question can be this one. */
    static boolean answersFor(EntityRef who) {
        return isPrincipal(who.type()) && GUID.matcher(who.nativeId()).matches();
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    /**
     * Every subtree: the query does not say where the groups are that lead to its target. An answer relies on fewer
     * entries, which are those of the groups found.
     */
    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        check(query);
        Set<EntryKey> keys = new TreeSet<>();
        for (String s : subtrees) {
            memberList(keys, s);
            keys.add(new EntryKey(s, Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP));
        }
        return new DependencyRequest(Map.of(query.resource().ref().source(), keys));
    }

    /** What a complete member list rests on: the group is where it was seen, and its list was read. */
    private static void memberList(Set<EntryKey> out, String subtree) {
        out.add(new EntryKey(subtree, Kind.OBJECT, DirectoryFacts.GROUP));
        out.add(new EntryKey(subtree, Kind.RELATIONSHIP, DirectoryFacts.MEMBER_OF));
    }

    @Override
    public AccessResult evaluate(AccessQuery query, DirectoryFacts facts, EvaluationProvenance provenance, Work work) {
        check(query);
        if (!provenance.evaluator().equals(NAME) || !provenance.evaluatorVersion().equals(VERSION) || !provenance.domain().equals(DOMAIN)
                || !provenance.assumptions().isEmpty()) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        EntityRef who = query.subject().ref();
        EntityRef group = query.resource().ref();
        if (!group.source().equals(facts.source())) {
            throw new IllegalArgumentException("the facts are those of another source");
        }
        if (!who.source().equals(group.source())) {
            return unknown(query, provenance, new Reason("cross-domain-membership-not-observed", who.source()));
        }
        if (NOT_REPRESENTABLE.containsKey(who.type())) {
            return unknown(query, provenance, Reason.of(NOT_REPRESENTABLE.get(who.type())));
        }
        for (EntityRef ref : List.of(who, group)) {
            if (facts.contradicts(ref)) {
                return unknown(query, provenance, new Reason("object-type-contradicted", name(ref)));
            }
        }
        return new Evaluation(query, facts, provenance, work).run();
    }

    private AccessResult unknown(AccessQuery query, EvaluationProvenance provenance, Reason reason) {
        return new Unknown(query, layer(), Set.of(reason), Set.of(), provenance);
    }

    private static String name(EntityRef ref) {
        return ref.type() + "/" + ref.nativeId();
    }

    private final class Evaluation {

        private final AccessQuery query;
        private final DirectoryFacts facts;
        private final EvaluationProvenance provenance;
        private final EntityRef who;
        private final EntityRef target;
        private final Work work;
        private int steps;

        Evaluation(AccessQuery query, DirectoryFacts facts, EvaluationProvenance provenance, Work work) {
            this.query = query;
            this.work = work;
            this.facts = facts;
            this.provenance = provenance;
            this.who = query.subject().ref();
            this.target = query.resource().ref();
        }

        AccessResult run() {
            Map<String, Integer> possible = leadingTo(e -> true);
            List<Edge> any = path(possible, e -> true);
            if (any.isEmpty()) {
                return absent(possible, null);
            }
            // The best evidence first (ADR-045 §3): contemporary memberships of one run, then all that are usable.
            Set<UUID> runs = new TreeSet<>();
            facts.parents(who.nativeId()).stream().filter(e -> premise(e) && e.contemporary()).forEach(e -> runs.add(e.run()));
            List<Predicate<Edge>> tiers = new ArrayList<>();
            runs.forEach(r -> tiers.add(e -> premise(e) && e.contemporary() && r.equals(e.run())));
            tiers.add(this::premise);
            for (Predicate<Edge> tier : tiers) {
                List<Edge> path = path(leadingTo(tier), tier);
                if (!path.isEmpty()) {
                    return new Confirmed(query, layer(), witness(path), provenance);
                }
            }
            return absent(possible, any);
        }

        /** An object that is observed with two types is not known well enough to conclude through it. */
        private boolean premise(Edge e) {
            return e.usable() && !facts.contradicts(e.from()) && !facts.contradicts(e.to());
        }

        /** The groups from which such memberships lead to the target, with their distance; the target is at 0. */
        private Map<String, Integer> leadingTo(Predicate<Edge> which) {
            Map<String, Integer> distance = new HashMap<>(Map.of(target.nativeId(), 0));
            Deque<String> todo = new ArrayDeque<>(List.of(target.nativeId()));
            while (!todo.isEmpty()) {
                String group = todo.remove();
                for (Edge e : facts.members(group)) {
                    // The primary group of another account is about that account only.
                    if (!e.name().equals(DirectoryFacts.MEMBER_OF)) {
                        continue;
                    }
                    work.step();
                    if (++steps > maxSteps) {
                        throw new EvaluationRefusedException("directory-max-steps");
                    }
                    if (facts.canHaveMembers(e.from()) && which.test(e)
                            && distance.putIfAbsent(e.from().nativeId(), distance.get(group) + 1) == null) {
                        todo.add(e.from().nativeId());
                    }
                }
            }
            return distance;
        }

        /** The shortest derivation, or none. Among several of the same length the identifiers decide, never the order of arrival. */
        private List<Edge> path(Map<String, Integer> distance, Predicate<Edge> which) {
            List<Edge> out = new ArrayList<>();
            String at = who.nativeId();
            do {
                Optional<Edge> next = facts.parents(at).stream().filter(which).filter(e -> distance.containsKey(e.to().nativeId()))
                        .min(Comparator.comparingInt(e -> distance.get(e.to().nativeId())));
                if (next.isEmpty()) {
                    return List.of();
                }
                out.add(next.get());
                at = next.get().to().nativeId();
            } while (!at.equals(target.nativeId()));
            return out;
        }

        private Witness witness(List<Edge> path) {
            boolean oneRun = path.stream().map(Edge::run).distinct().count() == 1;
            return new Witness(query, path.stream().map(e -> {
                Set<String> findings = new TreeSet<>(e.findings());
                if (!oneRun) {
                    findings.add("cross-consistency-scope");
                }
                return Step.observed(StepKind.MEMBERSHIP, e.name(), e.from(), e.to(), oneRun ? e.applicability() : Applicability.UNCERTAIN,
                        findings, e.run(), e.observation().observationId());
            }).toList());
        }

        /** No usable derivation. DENIED if none is possible either, otherwise UNKNOWN with what leaves it open. */
        private AccessResult absent(Map<String, Integer> leading, List<Edge> possible) {
            Set<Reason> open = new TreeSet<>();
            Set<Condition> residual = new TreeSet<>();
            Set<EntryKey> relied = new TreeSet<>();
            if (possible != null) {
                possible.stream().filter(e -> !premise(e))
                        .forEach(e -> name(open, new Reason(e.usable() ? "object-type-contradicted" : unusable(e), name(e))));
            }
            List<String> groups = leading.keySet().stream().sorted().toList();
            for (String id : groups) {
                String subtree = facts.subtree(id);
                if (subtree == null) {
                    // Whoever it contains is a member of the target, and nobody read whom it contains.
                    name(open, new Reason("member-list-not-observed", facts.type(id) + "/" + id));
                    membership(residual, id);
                } else {
                    memberList(relied, subtree);
                }
            }
            primaryGroup(groups, open, residual, relied);
            relied.stream().filter(facts::superseded).forEach(k -> name(open, new Reason(ConnectorVersion.SUPERSEDED,
                    facts.source() + "/" + k.partition() + "/" + k.type())));
            DependencySet coverage = relied.isEmpty() ? DependencySet.of(List.of())
                    : DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), relied)), facts.entries());
            if (open.isEmpty()) {
                return AccessResult.noPath(query, layer(), coverage, provenance);
            }
            if (!relied.isEmpty()) {
                open.addAll(coverage.blocking());
            }
            return new Unknown(query, layer(), open, residual, provenance);
        }

        /**
         * An account has exactly one primary group, and it is in no member list. If it was read it leads nowhere, because
         * no path was found. If not, it can be any group of the domain: a server accepts only a global or universal one, but
         * the scope and the kind of a group can change while it is somebody's primary group (seen on Samba, ADR-050).
         */
        private void primaryGroup(List<String> groups, Set<Reason> open, Set<Condition> residual, Set<EntryKey> relied) {
            // A group has none. Of an object that nobody observed, only the query says that it is a group.
            if (who.type().equals(DirectoryFacts.GROUP) && facts.knows(who.nativeId())) {
                return;
            }
            List<Edge> all = facts.parents(who.nativeId()).stream().filter(e -> e.name().equals(DirectoryFacts.PRIMARY_GROUP)).toList();
            List<Edge> read = all.stream().filter(Edge::usable).toList();
            if (!read.isEmpty()) {
                read.forEach(e -> relied.add(new EntryKey(e.partition(), Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP)));
                return;
            }
            all.stream().filter(Edge::superseded).forEach(e -> name(open, new Reason(ConnectorVersion.SUPERSEDED, name(e))));
            if (all.stream().noneMatch(Edge::superseded)) {
                name(open, new Reason("primary-group-not-observed", DirectoryMembershipEvaluator.name(who)));
            }
            groups.forEach(id -> membership(residual, id));
        }

        private static String unusable(Edge e) {
            return e.superseded() ? ConnectorVersion.SUPERSEDED : "premise-unknown";
        }

        private static String name(Edge e) {
            return e.name() + "/" + e.from().nativeId() + ">" + e.to().nativeId();
        }

        /** "Is it a member of the target" is the question, not a condition. */
        private void membership(Set<Condition> residual, String group) {
            if (!group.equals(target.nativeId())) {
                residual.add(residual.size() < MAX_NAMED ? Condition.of("member-of", facts.type(group) + "/" + group)
                        : Condition.of("more-conditions", "member-of"));
            }
        }

        private void name(Set<Reason> open, Reason reason) {
            open.add(open.size() < MAX_NAMED ? reason : Reason.of("more-reasons"));
        }
    }
}
