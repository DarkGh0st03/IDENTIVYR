package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Grant;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.Reach.Path;
import io.identivyr.access.postgresql.Reach.Through;
import io.identivyr.access.postgresql.RoleStep.Kind;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * What a role has directly on the databases, schemas, relations and columns that were observed (FR-049).
 *
 * <p><b>The facts give the candidates, the evaluator of today gives the verdict.</b> One pass over the grants leaves out only what
 * is certainly not held; each privilege that is left is a question to {@link PostgresqlEvaluator}, whose outcome, reasons and
 * derivation are on the line. No rule of access is decided here a second time: the pass can be wrong only by leaving out too much.
 *
 * <p>Objects and roles are named by their OIDs alone, as in every answer about access: no display name is in it.
 *
 * <p>What holds for every object of a kind is said once ({@link Everywhere}), and what cannot be told about the objects that are not
 * listed is said for their partition ({@link Rest}): silence never means "no".
 */
public final class PostgresqlReach {

    public static final String NAME = "postgresql-privileges-reach";
    public static final String VERSION = "1";
    /** How many lines an answer has at most; with one more it is refused, and never cut. */
    public static final int MAX_LINES = 1_000;
    /** How many privileges, roles on the way and reasons the lines of an answer write at most. */
    public static final int MAX_VALUES = 20_000;
    private static final int MAX_NAMED = PostgresqlEvaluator.MAX_NAMED;
    private static final List<String> TYPES = List.of(PostgresqlFacts.DATABASE, PostgresqlFacts.SCHEMA, PostgresqlFacts.RELATION);
    private static final Map<String, String> PREDEFINED = Map.of("6181", "pg-read-all-data", "6182", "pg-write-all-data", "6337", "pg-maintain");
    private static final Comparator<ObjectState> ORDER = Comparator.comparing((ObjectState o) -> TYPES.indexOf(o.type()))
            .thenComparing(ObjectState::partition).thenComparing(ObjectState::nativeId);

    /**
     * What a rule of the server gives on every object of one type, or could give.
     *
     * @param rule {@code superuser}, or the predefined role
     * @param privilege {@code null} for every one that an object of the type has
     * @param doubt why it is not known whether the role has it, or {@code null} if it has
     * @param through the roles from the subject to the predefined role; empty in doubt
     * @param objects the observed objects it is about, by partition
     */
    public record Everywhere(String rule, String privilege, String type, Reason doubt, List<EntityRef> through, Map<String, Count> objects) {
    }

    /**
     * @param contemporary of how many objects it is known as of now, and {@code uncertain} of how many not; both 0 for a doubt
     * @param otherwise on how many of them the role certainly holds the privilege also by a grant or as the owner: taking away the rule
     *         does not take away those. Not counted for a superuser
     */
    public record Count(int objects, int contemporary, int uncertain, int otherwise) {

        private Count plus(Count o) {
            return new Count(objects + o.objects, contemporary + o.contemporary, uncertain + o.uncertain, otherwise + o.otherwise);
        }
    }

    /**
     * One privilege on one object, as the forward question answers it.
     *
     * @param currency {@code null} if it is not known
     * @param by {@code granted}, {@code granted-to-public}, or the rule that gives it; {@code null} if it is not known
     * @param through the roles whose privileges it inherits, in order; empty if it is its own or everybody's
     * @param grant the entry of the object's privileges, or {@code null} if a rule gives it
     */
    public record Held(String privilege, boolean confirmed, Currency currency, Set<Reason> reasons, String by, List<EntityRef> through, EntityRef grant) {
    }

    /** The role as which the subject owns an object: itself, or one whose privileges it inherits. An owner can always grant itself what it took away. */
    public record Owner(EntityRef role, Reason doubt) {
    }

    /**
     * @param column the number of the column that the privileges are on, or 0 for the object
     * @param kind of a relation; {@code null} for the others
     */
    public record Line(EntityRef object, int column, String partition, String kind, Owner owner, List<Held> privileges) {

        int values() {
            return 1 + privileges.stream().mapToInt(p -> 1 + p.reasons().size() + p.through().size()).sum();
        }
    }

    /**
     * What holds for the privileges on the objects of a partition that no line and no {@link Everywhere} names: not held, if {@code why}
     * says nothing of the privilege; otherwise it is not known of at least one object.
     *
     * @param type of the objects: a partition holds those of one
     * @param unreadable how many objects nothing can be said about, not even for a superuser; {@code why} names them
     */
    public record Rest(String partition, String type, int objects, int listed, int unreadable, int notEvaluated, List<Doubt> why) {
    }

    /** @param privileges the ones it is about; empty for every one */
    public record Doubt(Reason reason, Set<String> privileges) {
    }

    /** A role that the subject can switch to and whose privileges it does not have without that. {@code null}: it could be any. */
    public record Other(EntityRef role, Boolean superuser, Reason doubt) {
    }

    /**
     * @param superuser {@code null} if it is not known
     * @param complete whether the current evidence leaves out no direct privilege within the boundary that was asked about
     */
    public record Answer(EntityRef role, boolean observed, Boolean superuser, String within, boolean complete, Set<Reason> why,
            List<Everywhere> everywhere, List<Line> lines, List<Rest> partitions, List<Other> otherRoles) {
    }

    private final PostgresqlEvaluator direct = new PostgresqlEvaluator();
    private final int maxLines;
    private final int maxValues;

    public PostgresqlReach() {
        this(MAX_LINES, MAX_VALUES);
    }

    PostgresqlReach(int maxLines, int maxValues) {
        this.maxLines = maxLines;
        this.maxValues = maxValues;
    }

    /** What is taken as given about the server is what the forward question takes. */
    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, PostgresqlEvaluator.DOMAIN, Map.of());
    }

    /** Whether it can be asked about this one. PUBLIC is no role. */
    public static boolean supports(EntityRef role) {
        return PostgresqlRequest.answersFor(role);
    }

    /** Whether a partition can be asked about: a database, or a schema. */
    public static boolean isBoundary(String partition) {
        return partition.startsWith("database:") && !partition.endsWith(":") || partition.startsWith("schema:") && !partition.endsWith(":");
    }

    /**
     * @param within a partition of a database or of a schema, or {@code null} for every one that is read. What contains it counts too
     * @param objects those that {@code facts} was made from, and {@code relationships} too
     * @throws EvaluationRefusedException if the list is longer than one answer may be
     */
    public Answer of(EntityRef role, String within, Collection<ObjectState> objects, Collection<RelationshipState> relationships, PostgresqlFacts facts,
            EvaluationContext context, Work work) {
        if (!supports(role) || !role.source().equals(facts.source())) {
            throw new IllegalArgumentException("only a role of this source can be asked about, by its OID");
        }
        if (within != null && !isBoundary(within)) {
            throw new IllegalArgumentException("the boundary is a database or a schema");
        }
        return new Listing(role, within, objects, relationships, facts, PostgresqlEvaluator.provenance(context, facts.source()), work).run();
    }

    private final class Listing {

        private final EntityRef who;
        private final String within;
        private final PostgresqlFacts facts;
        private final EvaluationProvenance provenance;
        private final Work work;
        private final Item role;
        private final List<ObjectState> objects;
        private final Map<String, Reach> reaches = new HashMap<>();
        private final Map<String, Set<Reason>> why = new TreeMap<>();
        private final Collection<RelationshipState> relationships;
        /** By partition; the privileges are {@code null} for every one. */
        private final Map<String, Map<Reason, Set<String>>> rest = new TreeMap<>();
        private final Map<String, Integer> unreadable = new HashMap<>();
        private final Map<String, Integer> listed = new HashMap<>();
        private final Map<String, Integer> left = new HashMap<>();
        private final Map<List<String>, Everywhere> everywhere = new LinkedHashMap<>();
        private final List<Line> lines = new ArrayList<>();
        private int values;

        Listing(EntityRef who, String within, Collection<ObjectState> objects, Collection<RelationshipState> relationships, PostgresqlFacts facts,
                EvaluationProvenance provenance, Work work) {
            this.who = who;
            this.within = within;
            this.relationships = relationships;
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            this.role = facts.item(PostgresqlFacts.ROLE, who.nativeId());
            // One the facts do not hold was not found by a complete run. A catalog is not evaluated, here as in the forward question.
            this.objects = objects.stream().filter(o -> TYPES.contains(o.type()) && inside(o) && facts.item(o.type(), o.nativeId()) != null)
                    .filter(o -> !o.type().equals(PostgresqlFacts.RELATION) || !request(o, "SELECT", 0).onSystemRelation()).sorted(ORDER).toList();
        }

        private boolean inside(ObjectState o) {
            if (within == null || o.partition().equals(within)) {
                return true;
            }
            if (within.startsWith("schema:")) {
                // The schema and the database that contain it: without them nothing in it can be used.
                String database = database(within);
                return o.type().equals(PostgresqlFacts.SCHEMA) && o.partition().equals("database:" + database) && called(o, within.substring(within.indexOf('.') + 1))
                        || o.type().equals(PostgresqlFacts.DATABASE) && called(o, database);
            }
            return o.partition().startsWith("schema:") && database(o.partition()).equals(database(within))
                    || o.type().equals(PostgresqlFacts.DATABASE) && called(o, database(within));
        }

        Answer run() {
            objects.forEach(o -> rest.computeIfAbsent(o.partition(), k -> new TreeMap<>()));
            facts.entries().stream().map(e -> e.state().entry().partition()).filter(p -> p != null && counts(p)).forEach(p -> rest.computeIfAbsent(p, k -> new TreeMap<>()));
            relationships.stream().filter(this::onNothingObserved).forEach(x -> open(rest.computeIfAbsent(x.partition(), k -> new TreeMap<>()),
                    new Reason("object-not-observed", x.to().type() + "/" + x.to().nativeId()), null));
            if (within == null) {
                because(Reason.of("only-configured-databases-and-schemas"));
            } else if (!rest.containsKey(within)) {
                because(new Reason("boundary-not-observed", within));
            }
            boolean observed = role != null;
            boolean supported = ServerVersion.supports(facts.predefined());
            boolean usable = observed && role.item().usable() && supported;
            Boolean superuser = usable ? PostgresqlFacts.bool(role.facts().get("superuser")) : null;
            if (!supported) {
                everyPartition(new Reason("out-of-domain", "server-version")); // Not even of a superuser: the forward question says the same.
            } else if (!observed) {
                everyPartition(new Reason("subject-not-observed", PostgresqlFacts.ROLE + "/" + who.nativeId()));
            } else if (!usable) {
                everyPartition(new Reason("premise-unknown", role.item().name()));
            } else if (superuser == null) {
                everyPartition(new Reason("facts-not-readable", role.item().name()));
            }
            if (usable && !Boolean.TRUE.equals(superuser) && ServerVersion.of(facts.predefined()).isEmpty()) {
                everyPartition(Reason.of("server-version-not-determined"));
            }
            List<Other> others = new ArrayList<>();
            int next = 0;
            try {
                work.steps(facts.entries().size() + 1);
                if (usable && !Boolean.TRUE.equals(superuser)) {
                    others.addAll(others());
                }
                for (; next < objects.size(); next++) {
                    if (!usable) {
                        decidable(objects.get(next));
                    } else if (Boolean.TRUE.equals(superuser)) {
                        everything(objects.get(next));
                    } else {
                        examine(objects.get(next));
                    }
                }
            } catch (Work.ExhaustedException e) {
                because(Reason.of("work-limit-reached"));
            }
            objects.subList(next, objects.size()).forEach(o -> {
                left.merge(o.partition(), 1, Integer::sum);
                open(o, Reason.of("work-limit-reached"), null);
            });
            rest.forEach((p, open) -> {
                // A superuser needs nothing of this for what was read; what was not read is still missing from the list.
                if (Boolean.TRUE.equals(superuser) && !unreadable.containsKey(p)) {
                    coverage(p).omissions().forEach(this::because);
                } else {
                    coverage(p).blocking().forEach(r -> open(open, r, null));
                }
            });
            everywhere.values().stream().filter(e -> e.doubt() != null).forEach(e -> because(e.doubt()));
            rest.values().forEach(open -> open.keySet().forEach(this::because));
            lines.sort(Comparator.comparing(l -> l.owner() == null)); // Stable: what it owns first.
            Set<Reason> reasons = new TreeSet<>();
            why.values().forEach(reasons::addAll);
            return new Answer(who, observed, superuser, within, reasons.isEmpty(),
                    Collections.unmodifiableSet(reasons), List.copyOf(everywhere.values()), List.copyOf(lines), partitions(), others);
        }

        private boolean counts(String partition) {
            return within == null || partition.equals(within) || partition.equals(PostgresqlFacts.CLUSTER)
                    || within.startsWith("schema:") && partition.equals("database:" + database(within))
                    || within.startsWith("database:") && partition.startsWith("schema:")
                            && database(partition).equals(database(within));
        }

        private List<Rest> partitions() {
            Map<String, Integer> all = new HashMap<>();
            objects.forEach(o -> all.merge(o.partition(), 1, Integer::sum));
            return rest.entrySet().stream().map(e -> new Rest(e.getKey(), typeIn(e.getKey()), all.getOrDefault(e.getKey(), 0), listed.getOrDefault(e.getKey(), 0),
                    unreadable.getOrDefault(e.getKey(), 0), left.getOrDefault(e.getKey(), 0), e.getValue().entrySet().stream()
                            .map(d -> new Doubt(d.getKey(), d.getValue() == null ? Set.of() : Collections.unmodifiableSet(d.getValue()))).toList())).toList();
        }

        private static String typeIn(String partition) {
            return partition.equals(PostgresqlFacts.CLUSTER) ? PostgresqlFacts.DATABASE : partition.startsWith("database:") ? PostgresqlFacts.SCHEMA : PostgresqlFacts.RELATION;
        }

        /** A grant on something that was never observed: nothing can be said about that object either. */
        private boolean onNothingObserved(RelationshipState r) {
            return r.type().equals(PostgresqlFacts.ACL_ON) && r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN && counts(r.partition())
                    && TYPES.contains(r.to().type()) && facts.item(r.to().type(), r.to().nativeId()) == null;
        }

        /** What the forward question about an object of this partition relies on. The names in it play no part. */
        private DependencySet coverage(String partition) {
            Target target = partition.equals(PostgresqlFacts.CLUSTER) ? Target.DATABASE : partition.startsWith("database:") ? Target.SCHEMA : Target.RELATION;
            PostgresqlRequest any = new PostgresqlRequest(target, partition, "1", target == Target.DATABASE ? "1" : "1.1", 0,
                    target == Target.RELATION ? "SELECT" : "CREATE");
            return DependencySet.resolve(direct.dependencies(any.askedFor(who.source(), who.nativeId())), facts.entries());
        }

        // --- What holds everywhere ------------------------------------------------------------------------------

        private void everything(ObjectState o) {
            work.step();
            if (decidable(o)) {
                everywhere("superuser", null, o, null, List.of(), currency(o, first(o)), false);
            }
        }

        private void everywhere(String rule, String privilege, ObjectState o, Reason doubt, List<EntityRef> through, Currency currency, boolean otherwise) {
            everywhere.computeIfAbsent(Arrays.asList(rule, privilege, o.type(), doubt == null ? null : doubt.toString()),
                    k -> new Everywhere(rule, privilege, o.type(), doubt, through, new TreeMap<>())).objects()
                    .merge(o.partition(), new Count(1, currency == Currency.CONTEMPORARY ? 1 : 0, currency == Currency.UNCERTAIN ? 1 : 0, otherwise ? 1 : 0), Count::plus);
        }

        /** Of something that is held. Roles and what is inside a database are never read at one moment (OD-06). */
        private Currency currency(ObjectState o, String privilege) {
            return !o.partition().equals(PostgresqlFacts.CLUSTER) ? Currency.UNCERTAIN : ask(o, privilege, 0).currency();
        }

        /** Whether the forward question can answer about the object at all; if not, the partition says why. */
        private boolean decidable(ObjectState o) {
            Item item = facts.item(o.type(), o.nativeId());
            if (!item.item().usable()) {
                open(o, new Reason("premise-unknown", item.item().name()), null);
            } else if (o.type().equals(PostgresqlFacts.RELATION) && !PostgresqlRequest.knownKind(item.facts().get("kind"))) {
                open(o, new Reason("facts-not-readable", item.item().name()), null);
            } else {
                return true;
            }
            unreadable.merge(o.partition(), 1, Integer::sum);
            return false;
        }

        // --- One object -------------------------------------------------------------------------------------------

        /** The objects of one database share the roles that the subject inherits there: its owner is {@code pg_database_owner} in it alone. */
        private Reach reach(String database) {
            return reaches.computeIfAbsent(database, d -> new Reach(facts, List.of(who.nativeId()), Through.INHERIT, d, work::step, work));
        }

        private void examine(ObjectState o) {
            work.step();
            if (!decidable(o)) {
                return;
            }
            Item item = facts.item(o.type(), o.nativeId());
            Reach reach = reach(request(o, first(o), 0).database());
            List<String> privileges = privileges(o, item);
            Set<String> certain = new TreeSet<>();
            Map<Integer, Set<String>> candidates = candidates(o, item, privileges, reach, certain);
            Set<String> given = predefined(o, privileges, reach, certain);
            Set<String> whole = new TreeSet<>(given);
            List<Line> found = new ArrayList<>();
            Owner owner = owner(o, reach);
            List<Held> held = new ArrayList<>();
            for (String p : candidates.getOrDefault(0, Set.of())) {
                if (!given.contains(p)) {
                    Held h = ask(o, p, 0);
                    if (h != null) {
                        held.add(h);
                        if (h.confirmed()) {
                            whole.add(p);
                        }
                    }
                }
            }
            if (owner != null || !held.isEmpty()) {
                found.add(line(o, item, 0, owner, held));
            }
            candidates.forEach((column, wanted) -> {
                if (column > 0) {
                    List<Held> own = wanted.stream().filter(p -> !whole.contains(p) && Target.COLUMN.privileges.contains(p)).map(p -> ask(o, p, column))
                            .filter(h -> h != null).toList();
                    if (!own.isEmpty()) {
                        found.add(line(o, item, column, null, own));
                    }
                }
            });
            if (lines.size() + found.size() > maxLines) {
                throw new EvaluationRefusedException("reach-max-lines");
            }
            values += found.stream().mapToInt(Line::values).sum();
            if (values > maxValues) {
                throw new EvaluationRefusedException("reach-max-values");
            }
            lines.addAll(found);
            if (!found.isEmpty()) {
                listed.merge(o.partition(), 1, Integer::sum);
            }
        }

        private Line line(ObjectState o, Item item, int column, Owner owner, List<Held> held) {
            return new Line(new EntityRef(o.source(), o.type(), o.nativeId()), column, o.partition(), item.facts().get("kind"), owner, List.copyOf(held));
        }

        /**
         * The privileges that some way could give to this role by name, by column; 0 is the object. A way that nobody can place, and a
         * holder that nobody can name, are said of the partition instead: they would make a line of every object, for every role.
         *
         * @param certain filled with the privileges on the object that a grant or the ownership gives for certain
         */
        private Map<Integer, Set<String>> candidates(ObjectState o, Item item, List<String> privileges, Reach reach, Set<String> certain) {
            Map<Integer, Set<String>> out = new TreeMap<>();
            String state = item.facts().get("acl_state");
            boolean listed = false;
            boolean observed = false;
            for (Grant g : facts.grants(item)) {
                work.step();
                boolean whole = g.column() == 0;
                listed |= whole && g.on() != null;
                observed |= whole && g.usable();
                boolean anybody = !g.toPublic() && !Link.known(g.grantee());
                boolean mine = g.toPublic() || !anybody && named(reach, Reach.id(g.grantee()));
                if (!mine && !anybody && reach.anyRole == null) {
                    continue;
                }
                Set<String> of = new TreeSet<>(privileges);
                of.removeIf(p -> g.usable() && !g.privileges().contains(p));
                Reason doubt = !g.usable() ? unusable(g) : whole && !"explicit".equals(state) ? new Reason("contradictory-facts", item.item().name()) : null;
                if (mine && Link.known(g.on())) {
                    out.computeIfAbsent(Math.max(g.column(), 0), k -> new TreeSet<>()).addAll(of);
                    if (whole && doubt == null && (g.toPublic() || reach.sure.containsKey(Reach.id(g.grantee())))) {
                        certain.addAll(of);
                    }
                } else {
                    open(o, doubt, of);
                    open(o, g.toPublic() || anybody || reach.sure.containsKey(Reach.id(g.grantee())) ? null : reach.doubt(Reach.id(g.grantee())), of);
                }
            }
            Reason contradiction = observed ? new Reason("contradictory-facts", item.item().name()) : null;
            if ("default".equals(state)) {
                builtInDefaults(o, item, privileges, reach, contradiction, out, certain);
            } else if (!"empty".equals(state) && !("explicit".equals(state) && listed)) {
                open(o, new Reason("explicit".equals(state) ? "facts-incomplete" : "facts-not-readable", item.item().name()), null);
            }
            return out;
        }

        private void builtInDefaults(ObjectState o, Item item, List<String> privileges, Reach reach, Reason contradiction, Map<Integer, Set<String>> out,
                Set<String> certain) {
            List<Link> owners = facts.owners(o.type(), o.nativeId());
            open(o, Reach.noSoleOwner(owners, item.item().name()), null);
            Link sole = Reach.soleOwner(owners);
            for (Link owner : owners) {
                if (named(reach, Reach.id(owner))) {
                    out.computeIfAbsent(0, k -> new TreeSet<>()).addAll(privileges);
                    if (owner == sole && contradiction == null && reach.sure.containsKey(Reach.id(owner))) {
                        certain.addAll(privileges);
                    }
                } else if (reach.anyRole != null && sole != null) {
                    open(o, reach.anyRole, null);
                    open(o, contradiction != null ? contradiction : owner == sole ? null : new Reason("premise-unknown", owner.item().name()), null);
                }
            }
            if (o.type().equals(PostgresqlFacts.DATABASE)) {
                privileges.stream().filter(p -> !p.equals("CREATE")).forEach(out.computeIfAbsent(0, k -> new TreeSet<>())::add);
            }
        }

        /** Why a grant is in doubt, as the forward question says it. */
        private static Reason unusable(Grant g) {
            if (g.on() == null || !g.toPublic() && g.grantee() == null) {
                return new Reason("facts-incomplete", g.item().name());
            }
            return Stream.of(g.item(), g.on().item(), g.toPublic() ? g.item() : g.grantee().item()).filter(e -> !e.usable()).findFirst()
                    .map(e -> new Reason("premise-unknown", e.name())).orElse(new Reason("facts-not-readable", g.item().name()));
        }

        /** Whether the facts lead to the role by name. */
        private static boolean named(Reach reach, String role) {
            return reach.sure.containsKey(role) || reach.possible.containsKey(role);
        }

        /** What the predefined roles give on this object, which goes in no line. */
        private Set<String> predefined(ObjectState o, List<String> privileges, Reach reach, Set<String> otherwise) {
            Set<String> out = new TreeSet<>();
            for (String p : privileges) {
                for (String oid : predefinedFor(o.type(), p)) {
                    Path path = reach.sure.get(oid);
                    if (path != null) {
                        everywhere(PREDEFINED.get(oid), p, o, null, roles(path.steps()), currency(o, p), otherwise.contains(p));
                        out.add(p);
                    } else if (reach.possible.containsKey(oid)) {
                        everywhere(PREDEFINED.get(oid), p, o, reach.possible.get(oid), List.of(), null, otherwise.contains(p));
                    } else {
                        open(o, reach.anyRole, Set.of(p));
                    }
                }
            }
            return out;
        }

        private static List<String> predefinedFor(String type, String privilege) {
            if (type.equals(PostgresqlFacts.SCHEMA)) {
                return privilege.equals("USAGE") ? List.of("6181", "6182") : List.of();
            }
            return !type.equals(PostgresqlFacts.RELATION) ? List.of() : switch (privilege) {
                case "SELECT" -> List.of("6181");
                case "INSERT", "UPDATE", "DELETE" -> List.of("6182");
                case "MAINTAIN" -> List.of("6337");
                default -> List.of();
            };
        }

        private Owner owner(ObjectState o, Reach reach) {
            for (Link l : facts.owners(o.type(), o.nativeId())) {
                String id = Reach.id(l);
                if (named(reach, id)) {
                    return new Owner(ref(id), !l.item().usable() ? new Reason("premise-unknown", l.item().name()) : reach.possible.get(id));
                }
            }
            return null;
        }

        // --- The question of today --------------------------------------------------------------------------------

        private static String first(ObjectState o) {
            return o.type().equals(PostgresqlFacts.RELATION) ? "SELECT" : "CREATE";
        }

        private List<String> privileges(ObjectState o, Item item) {
            Target target = o.type().equals(PostgresqlFacts.DATABASE) ? Target.DATABASE : o.type().equals(PostgresqlFacts.SCHEMA) ? Target.SCHEMA : Target.RELATION;
            return target.privileges.stream().filter(p -> target != Target.RELATION || request(o, p, 0).existsFor(item.facts().get("kind")))
                    .filter(p -> !p.equals("MAINTAIN") || facts.predefined().containsKey("6337")).sorted().toList();
        }

        private PostgresqlRequest request(ObjectState o, String privilege, int column) {
            Target target = o.type().equals(PostgresqlFacts.DATABASE) ? Target.DATABASE : o.type().equals(PostgresqlFacts.SCHEMA) ? Target.SCHEMA
                    : column > 0 ? Target.COLUMN : Target.RELATION;
            String id = o.nativeId();
            return new PostgresqlRequest(target, o.partition(), target == Target.DATABASE ? id : id.substring(0, id.indexOf('.')), id, column, privilege);
        }

        /** {@code null} if it is denied. */
        private Held ask(ObjectState o, String privilege, int column) {
            AccessQuery query = request(o, privilege, column).askedFor(who.source(), who.nativeId());
            AccessResult r = direct.evaluate(query, facts, provenance, work);
            if (r.outcome() == Outcome.DENIED) {
                return null;
            }
            if (!(r instanceof Confirmed c)) {
                return new Held(privilege, false, null, r.reasons(), null, List.of(), null);
            }
            EntityRef grant = null;
            String by = null;
            for (Step s : c.witness().steps()) {
                if (s.kind() == StepKind.RULE && !s.name().equals("owner-is-pg-database-owner")) {
                    by = s.name().equals("public-is-every-role") ? "granted-to-public" : s.name();
                } else if (s.kind() == StepKind.DECLARATION && s.name().equals(PostgresqlFacts.ACL_ENTRY)) {
                    grant = s.from();
                    by = by == null ? "granted" : by;
                }
            }
            return new Held(privilege, true, r.currency().orElseThrow(), r.reasons(), by, roles(c.witness().steps()), grant);
        }

        /** The roles that a derivation goes through, in order. */
        private static List<EntityRef> roles(List<Step> steps) {
            return steps.stream().filter(s -> s.kind() == StepKind.MEMBERSHIP && s.name().equals(PostgresqlFacts.ROLE)).map(Step::to).toList();
        }

        // --- Other roles --------------------------------------------------------------------------------------------

        private List<Other> others() {
            Reach own = new Reach(facts, List.of(who.nativeId()), Through.INHERIT, null, work::step, work);
            return facts.roleSteps(who.nativeId(), work).stream().filter(s -> s.kind() == Kind.SET_ROLE && (s.role() == null || !own.sure.containsKey(s.role())))
                    .map(s -> {
                        Item item = s.role() == null ? null : facts.item(PostgresqlFacts.ROLE, s.role());
                        return new Other(s.role() == null ? null : ref(s.role()),
                                item == null || !item.item().usable() ? null : PostgresqlFacts.bool(item.facts().get("superuser")), s.doubt());
                    }).toList();
        }

        private EntityRef ref(String oid) {
            return new EntityRef(facts.source(), PostgresqlFacts.ROLE, oid);
        }

        // --- Reasons ------------------------------------------------------------------------------------------------

        private void open(ObjectState o, Reason r, Set<String> privileges) {
            if (r != null) {
                open(rest.get(o.partition()), r, privileges);
            }
        }

        /** @param privileges {@code null} for every one */
        private static void open(Map<Reason, Set<String>> to, Reason r, Set<String> privileges) {
            Reason as = to.containsKey(r) || to.size() < MAX_NAMED ? r : Reason.of("more-reasons");
            if (privileges == null || to.containsKey(as) && to.get(as) == null) {
                to.put(as, null);
            } else {
                to.computeIfAbsent(as, k -> new TreeSet<>()).addAll(privileges);
            }
        }

        private void because(Reason r) {
            add(why.computeIfAbsent(r.code(), k -> new TreeSet<>()), r);
        }

        /** What is not known about the subject itself is not known about any object. */
        private void everyPartition(Reason r) {
            because(r);
            rest.values().forEach(of -> open(of, r, null));
        }

        private static void add(Set<Reason> to, Reason r) {
            if (to.size() < MAX_NAMED) {
                to.add(r);
            } else if (!to.contains(r)) {
                to.add(new Reason("more-reasons", r.code()));
            }
        }

        /** One whose name is not known may be the one that was asked about. */
        private static boolean called(ObjectState o, String name) {
            String known = o.applicableVersion() == null ? null : o.applicableVersion().facts().get("name");
            return known == null || known.equals(name);
        }

        /** The database of a partition of one, or of a schema: names in partitions are canonical, and hold no dot. */
        private static String database(String partition) {
            String names = partition.substring(partition.indexOf(':') + 1);
            return names.contains(".") ? names.substring(0, names.indexOf('.')) : names;
        }
    }
}
