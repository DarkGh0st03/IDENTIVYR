package io.identivyr.access.directory;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Layer;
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
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * The groups that an account, a computer or a group is a member of in its Active Directory domain (FR-049), directly, through other
 * groups or by its primary group. What those groups permit anywhere is not observed, and nothing here says so of anything.
 *
 * <p>The meaning is that of {@link DirectoryMembershipEvaluator}, which answers about one group. It goes from the group down to its
 * members, so asking it about every group would read the large ones again and again. Here one search goes up from the principal, and
 * the comparison of the two is a test: outcome, currency, derivation and reasons, for every group.
 *
 * <p>What makes a "not a member" impossible is often far from the principal: whoever is in a group whose member list was not read is
 * also in every group that contains it. Such causes are not on a line. Each is named once, with the number of groups it leaves open.
 */
public final class DirectoryReach {

    public static final String NAME = "active-directory-membership-reach";
    public static final String VERSION = "1";
    /** How many lines an answer has at most; with one more it is refused, and never cut. */
    public static final int MAX_LINES = 1_000;
    /** How many reasons and groups on the way the lines of an answer write at most. */
    public static final int MAX_VALUES = 20_000;
    private static final int MAX_NAMED = DirectoryMembershipEvaluator.MAX_NAMED;

    /** How the principal comes to be a member; the shortest way with the best evidence is the one that is said. */
    public enum How { DIRECT, PRIMARY_GROUP, NESTED }

    /**
     * One group that memberships lead to.
     *
     * @param confirmed whether they are known; if not, it cannot be told whether the principal is a member
     * @param currency {@code null} if it is not known
     * @param through the groups between the principal and this one, in order
     */
    public record Line(EntityRef group, How how, boolean confirmed, Currency currency, Set<Reason> reasons, List<EntityRef> through) {

        int values() {
            return 1 + reasons.size() + through.size();
        }
    }

    /** Why it cannot be told of {@code groups} observed groups whether the principal is a member. One group can have several causes. */
    public record Cause(Reason reason, int groups) {
    }

    /**
     * @param observed whether anything observed names the principal
     * @param groups how many groups are known in the domain
     * @param undecided of how many of them it cannot be told, those on a line included; it is a member of no other that is not on a line
     * @param undecidedGroups which ones, or empty if there are more than {@link #MAX_LINES}
     */
    public record Answer(EntityRef principal, boolean observed, List<Line> lines, int groups, int undecided, List<EntityRef> undecidedGroups, List<Cause> causes) {
    }

    private final int maxLines;
    private final int maxValues;

    public DirectoryReach() {
        this(MAX_LINES, MAX_VALUES);
    }

    DirectoryReach(int maxLines, int maxValues) {
        this.maxLines = maxLines;
        this.maxValues = maxValues;
    }

    /** What is taken as given about the domain is what the question about one group takes. */
    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, DirectoryMembershipEvaluator.DOMAIN, Map.of());
    }

    /** Whether it can be asked about this one: an account, a computer or a group, by its {@code objectGUID}. A person is none of them. */
    public static boolean supports(EntityRef principal) {
        return DirectoryMembershipEvaluator.answersFor(principal)
                && Set.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).contains(principal.type());
    }

    /**
     * A list without the groups that were not looked at would read as "not a member of them": if the work ends there is none.
     *
     * @throws EvaluationRefusedException if the list is longer than one answer may be
     * @throws Work.ExhaustedException if the work for it is spent
     */
    public Answer of(EntityRef principal, DirectoryFacts facts, EvaluationContext context, Work work) {
        if (!supports(principal) || !principal.source().equals(facts.source())) {
            throw new IllegalArgumentException("only a principal of this directory can be asked about, by its objectGUID");
        }
        return new Listing(principal, facts, DirectoryMembershipEvaluator.provenance(context, facts.source()), work).run();
    }

    private final class Listing {

        private final EntityRef who;
        private final DirectoryFacts facts;
        private final EvaluationProvenance provenance;
        private final Work work;
        private final Set<String> groups = new TreeSet<>();
        private final Set<String> confirmed = new HashSet<>();
        /** Two types were observed for the group, or for the principal: nothing else is said then. */
        private final Set<String> contradicted = new TreeSet<>();
        private final Map<Reason, Set<String>> causes = new LinkedHashMap<>();

        Listing(EntityRef who, DirectoryFacts facts, EvaluationProvenance provenance, Work work) {
            this.who = who;
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            facts.principals().stream().filter(p -> p.type().equals(DirectoryFacts.GROUP)).forEach(p -> groups.add(p.nativeId()));
        }

        Answer run() {
            work.steps(facts.principals().size() + facts.entries().size());
            List<Line> lines = new ArrayList<>();
            if (facts.contradicts(who)) {
                contradicted.addAll(groups);
                cause(new Reason("object-type-contradicted", name(who)), groups);
            } else {
                groups.stream().filter(g -> facts.contradicts(group(g))).forEach(g -> {
                    contradicted.add(g);
                    cause(new Reason("object-type-contradicted", name(group(g))), Set.of(g));
                });
                lines.addAll(lines());
                undecided();
            }
            Set<String> open = new TreeSet<>();
            causes.values().forEach(open::addAll);
            lines.stream().filter(l -> !l.confirmed()).forEach(l -> open.add(l.group().nativeId()));
            open.removeAll(confirmed);
            return new Answer(who, facts.knows(who.nativeId()), List.copyOf(lines), groups.size(), open.size(),
                    open.size() > MAX_LINES ? List.of() : open.stream().map(this::group).toList(),
                    causes.entrySet().stream().map(c -> new Cause(c.getKey(), (int) c.getValue().stream().filter(g -> !confirmed.contains(g)).count()))
                            .filter(c -> c.groups() > 0).toList());
        }

        // --- What memberships lead to -----------------------------------------------------------------------------

        private List<Line> lines() {
            // The best evidence first, as for one group (ADR-045 §3): contemporary memberships of one run, then all that are usable.
            Set<UUID> runs = new TreeSet<>();
            facts.parents(who.nativeId()).stream().filter(e -> premise(e) && e.contemporary()).forEach(e -> runs.add(e.run()));
            List<Predicate<Edge>> tiers = new ArrayList<>();
            runs.forEach(r -> tiers.add(e -> premise(e) && e.contemporary() && r.equals(e.run())));
            tiers.add(this::premise);
            Map<String, Line> out = new TreeMap<>();
            int values = 0;
            for (Predicate<Edge> tier : tiers) {
                Map<String, Edge> way = up(tier);
                for (String g : way.keySet()) {
                    if (!out.containsKey(g) && !contradicted.contains(g)) {
                        values = add(out, g, held(g, path(way, g)), values);
                        confirmed.add(g);
                    }
                }
            }
            Map<String, Edge> way = up(e -> true);
            for (String g : way.keySet()) {
                if (!out.containsKey(g) && !contradicted.contains(g)) {
                    values = add(out, g, inDoubt(g, path(way, g)), values);
                }
            }
            return out.values().stream().sorted(Comparator.comparing((Line l) -> !l.confirmed()).thenComparing(Line::how).thenComparing(l -> l.group().nativeId())).toList();
        }

        private int add(Map<String, Line> to, String group, Line line, int values) {
            if (to.size() == maxLines) {
                throw new EvaluationRefusedException("reach-max-lines");
            }
            if (values + line.values() > maxValues) {
                throw new EvaluationRefusedException("reach-max-values");
            }
            to.put(group, line);
            return values + line.values();
        }

        /**
         * Every group that such memberships lead to, with the last step of the shortest way. The memberships of one member are sorted and
         * the nearest are taken first, so among ways of one length the identifiers decide, as they do for one group.
         */
        private Map<String, Edge> up(Predicate<Edge> which) {
            Map<String, Edge> last = new HashMap<>();
            Deque<String> todo = new ArrayDeque<>(List.of(who.nativeId()));
            boolean first = true;
            while (!todo.isEmpty()) {
                String at = todo.remove();
                for (Edge e : facts.parents(at)) {
                    work.step();
                    // The primary group is about the account alone, and an account has no members.
                    if ((first || e.name().equals(DirectoryFacts.MEMBER_OF) && facts.canHaveMembers(e.from())) && which.test(e)
                            && last.putIfAbsent(e.to().nativeId(), e) == null) {
                        if (!e.to().nativeId().equals(who.nativeId())) {
                            todo.add(e.to().nativeId());
                        }
                    }
                }
                first = false;
            }
            return last;
        }

        private List<Edge> path(Map<String, Edge> last, String group) {
            Deque<Edge> out = new ArrayDeque<>();
            String at = group;
            do {
                work.step();
                Edge e = last.get(at);
                out.push(e);
                at = e.from().nativeId();
            } while (!at.equals(who.nativeId()));
            return List.copyOf(out);
        }

        private boolean premise(Edge e) {
            return e.usable() && !facts.contradicts(e.from()) && !facts.contradicts(e.to());
        }

        private Line held(String group, List<Edge> path) {
            boolean oneRun = path.stream().map(Edge::run).distinct().count() == 1;
            AccessQuery query = DirectoryMembershipEvaluator.query(who, group(group));
            Confirmed c = new Confirmed(query, Layer.L1, new Witness(query, path.stream().map(e -> {
                Set<String> findings = new TreeSet<>(e.findings());
                if (!oneRun) {
                    findings.add("cross-consistency-scope");
                }
                return Step.observed(StepKind.MEMBERSHIP, e.name(), e.from(), e.to(), oneRun ? e.applicability() : Applicability.UNCERTAIN, findings,
                        e.run(), e.observation().observationId());
            }).toList()), provenance);
            return new Line(group(group), how(path), true, c.currency().orElseThrow(), c.reasons(), through(path));
        }

        /** The memberships on the way that are in doubt. What else leaves the group open is among the causes. */
        private Line inDoubt(String group, List<Edge> path) {
            Set<Reason> why = new TreeSet<>();
            path.stream().filter(e -> !premise(e)).map(e -> new Reason(e.usable() ? "object-type-contradicted" : e.superseded() ? ConnectorVersion.SUPERSEDED
                    : "premise-unknown", name(e))).forEach(r -> why.add(why.size() < MAX_NAMED ? r : Reason.of("more-reasons")));
            return new Line(group(group), how(path), false, null, Collections.unmodifiableSet(why), through(path));
        }

        private static How how(List<Edge> path) {
            return path.size() > 1 ? How.NESTED : path.getFirst().name().equals(DirectoryFacts.PRIMARY_GROUP) ? How.PRIMARY_GROUP : How.DIRECT;
        }

        private static List<EntityRef> through(List<Edge> path) {
            return path.stream().limit(path.size() - 1).map(Edge::to).toList();
        }

        // --- What leaves a group open ----------------------------------------------------------------------------------

        private void undecided() {
            // By the group whose member list was not read: whoever is in it is in everything above it.
            Set<String> unread = new TreeSet<>();
            Map<String, Set<String>> read = new TreeMap<>();
            Set<String> containers = new HashSet<>(groups);
            facts.principals().stream().filter(facts::canHaveMembers).forEach(p -> containers.add(p.nativeId()));
            for (String id : containers) {
                String subtree = facts.subtree(id);
                if (subtree == null) {
                    unread.add(id);
                } else {
                    read.computeIfAbsent(subtree, k -> new HashSet<>()).add(id);
                }
            }
            Set<String> more = new LinkedHashSet<>();
            int named = 0;
            for (String id : unread) {
                Set<String> above = named < MAX_NAMED ? above(Set.of(id)) : Set.of();
                if (named == MAX_NAMED) {
                    more.add(id);
                } else if (above.stream().anyMatch(g -> !confirmed.contains(g))) {
                    named++;
                    cause(new Reason("member-list-not-observed", facts.type(id) + "/" + id), above);
                }
            }
            if (!more.isEmpty()) {
                cause(new Reason("more-reasons", "member-list-not-observed"), above(more));
            }
            read.forEach((subtree, ids) -> {
                Set<Reason> why = why(List.of(new EntryKey(subtree, Kind.OBJECT, DirectoryFacts.GROUP), new EntryKey(subtree, Kind.RELATIONSHIP, DirectoryFacts.MEMBER_OF)));
                if (!why.isEmpty()) {
                    Set<String> above = above(ids);
                    why.forEach(r -> cause(r, above));
                }
            });
            primaryGroup();
        }

        /** An account has exactly one primary group, and it is in no member list. If it was not read it can be any group. */
        private void primaryGroup() {
            if (who.type().equals(DirectoryFacts.GROUP) && facts.knows(who.nativeId())) {
                return;
            }
            List<Edge> all = facts.parents(who.nativeId()).stream().filter(e -> e.name().equals(DirectoryFacts.PRIMARY_GROUP)).toList();
            Set<Reason> why = new TreeSet<>();
            if (all.stream().anyMatch(Edge::usable)) {
                why.addAll(why(all.stream().filter(Edge::usable).map(e -> new EntryKey(e.partition(), Kind.RELATIONSHIP, DirectoryFacts.PRIMARY_GROUP)).distinct().toList()));
            } else if (all.stream().anyMatch(Edge::superseded)) {
                all.stream().filter(Edge::superseded).forEach(e -> why.add(new Reason(ConnectorVersion.SUPERSEDED, name(e))));
            } else {
                why.add(new Reason("primary-group-not-observed", name(who)));
            }
            why.forEach(r -> cause(r, groups));
        }

        /** Why these entries do not support that something is absent. */
        private Set<Reason> why(Collection<EntryKey> entries) {
            Set<Reason> out = new TreeSet<>(DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), new TreeSet<>(entries))), facts.entries()).blocking());
            entries.stream().filter(facts::superseded).forEach(k -> out.add(new Reason(ConnectorVersion.SUPERSEDED, facts.source() + "/" + k.partition() + "/" + k.type())));
            return out;
        }

        /** These, and every group that contains one of them, by whatever memberships could be there. */
        private Set<String> above(Collection<String> from) {
            Set<String> out = new HashSet<>(from);
            Deque<String> todo = new ArrayDeque<>(from);
            while (!todo.isEmpty()) {
                for (Edge e : facts.parents(todo.remove())) {
                    work.step();
                    if (e.name().equals(DirectoryFacts.MEMBER_OF) && facts.canHaveMembers(e.from()) && out.add(e.to().nativeId())) {
                        todo.add(e.to().nativeId());
                    }
                }
            }
            out.retainAll(groups);
            return out;
        }

        private void cause(Reason why, Set<String> of) {
            Set<String> to = causes.computeIfAbsent(why, k -> new HashSet<>());
            of.stream().filter(g -> !contradicted.contains(g) || why.code().equals("object-type-contradicted")).forEach(to::add);
        }

        // --- Names -----------------------------------------------------------------------------------------------------

        private EntityRef group(String id) {
            return new EntityRef(facts.source(), DirectoryFacts.GROUP, id);
        }

        private static String name(EntityRef ref) {
            return ref.type() + "/" + ref.nativeId();
        }

        private static String name(Edge e) {
            return e.name() + "/" + e.from().nativeId() + ">" + e.to().nativeId();
        }
    }
}
