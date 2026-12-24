package io.identivyr.access.postgresql;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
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
import io.identivyr.access.postgresql.PostgresqlFacts.Evidence;
import io.identivyr.access.postgresql.PostgresqlFacts.Grant;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.Reach.Path;
import io.identivyr.access.postgresql.Reach.Through;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * Whether a role holds one privilege on one object, as it is and without switching role (M2-6, ADR-049): layer L1,
 * forward queries only.
 *
 * <p>PostgreSQL only grants, so one derivation is enough: SUPERUSER of the role itself, an entry of the object's
 * privileges for the role, for PUBLIC or for a role it inherits from, the built-in default while the object has no
 * privileges of its own, or a predefined role. A DENIED needs all of them excluded, on complete coverage. PUBLIC can be the
 * subject too: then only what is given to PUBLIC counts.
 *
 * <p><b>One privilege is not access to the data.</b> USAGE on the schema, CONNECT, the login and row security are other
 * questions, and a DENIED says by its reasons what it leaves open: paths that are not modelled, a role the subject may switch
 * to, a role it may grant to itself, columns granted one by one.
 */
public final class PostgresqlEvaluator implements AccessEvaluator<PostgresqlFacts> {

    public static final String NAME = "postgresql-privileges";
    public static final String VERSION = "1";
    /** What is taken as given about the server, for every query. */
    public static final Map<String, String> DOMAIN = Map.of("server", "PostgreSQL 16 to 19, unmodified", "access-hooks", "none");
    public static final int DEFAULT_MAX_STEPS = 1_000_000;
    /** How many reasons an UNKNOWN names; one more says that there are others. */
    static final int MAX_NAMED = 50;
    static final String CROSS_SCOPE = "cross-consistency-scope";
    /** Views, functions of another role, and what a predefined role may do on the server's machine: on every DENIED. */
    static final String INDIRECT = "indirect-paths-not-modelled";

    private static final String READ_ALL = "6181";
    private static final String WRITE_ALL = "6182";
    private static final String MAINTAIN_ALL = "6337";
    private static final String TO_PUBLIC = "PUBLIC";

    /** A grant of the privilege asked for takes about as long as eight others (measured): so much more than its one step. */
    private static final int GRANT = 7;

    private final int maxSteps;

    public PostgresqlEvaluator() {
        this(DEFAULT_MAX_STEPS);
    }

    /** @param maxSteps how many memberships and grants one evaluation may look at */
    public PostgresqlEvaluator(int maxSteps) {
        if (maxSteps < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        this.maxSteps = maxSteps;
    }

    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, DOMAIN, Map.of());
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    /** Roles and memberships always; the owner of the database for {@code pg_database_owner}; then where the object is. */
    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        PostgresqlRequest q = PostgresqlRequest.of(query);
        Set<EntryKey> keys = new TreeSet<>();
        entries(keys, PostgresqlFacts.CLUSTER, Kind.OBJECT, PostgresqlFacts.ROLE, PostgresqlFacts.MEMBERSHIP);
        entries(keys, PostgresqlFacts.CLUSTER, Kind.RELATIONSHIP, PostgresqlFacts.MEMBER, PostgresqlFacts.GRANTED_ROLE);
        if (q.target() != Target.ROLE) {
            entries(keys, PostgresqlFacts.CLUSTER, Kind.OBJECT, PostgresqlFacts.DATABASE);
            entries(keys, PostgresqlFacts.CLUSTER, Kind.RELATIONSHIP, PostgresqlFacts.OWNED_BY);
            entries(keys, q.partition(), Kind.OBJECT, q.objectType(), PostgresqlFacts.ACL_ENTRY);
            entries(keys, q.partition(), Kind.RELATIONSHIP, PostgresqlFacts.OWNED_BY, PostgresqlFacts.ACL_ON, PostgresqlFacts.ACL_GRANTEE);
        }
        return new DependencyRequest(Map.of(query.resource().ref().source(), keys));
    }

    private static void entries(Set<EntryKey> out, String partition, Kind kind, String... types) {
        Stream.of(types).forEach(t -> out.add(new EntryKey(partition, kind, t)));
    }

    @Override
    public AccessResult evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
        if (!provenance.evaluator().equals(NAME) || !provenance.evaluatorVersion().equals(VERSION) || !provenance.domain().equals(DOMAIN)
                || !provenance.assumptions().isEmpty()) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        if (!query.resource().ref().source().equals(facts.source())) {
            throw new IllegalArgumentException("the facts are those of another source");
        }
        return new Evaluation(query, PostgresqlRequest.of(query), facts, provenance, work).run();
    }

    static boolean uncertain(Step s) {
        return s.applicability() == Applicability.UNCERTAIN;
    }

    private static long uncertain(Witness w) {
        return w.steps().stream().filter(PostgresqlEvaluator::uncertain).count();
    }

    static Step step(StepKind kind, String name, EntityRef from, EntityRef to, Evidence e) {
        return Step.observed(kind, name, from, to, e.applicability(), e.findings(), e.observation().runId(), e.observation().observationId());
    }

    /**
     * A way to hold the privilege: whoever {@code holder} is or leads to has it. {@code holder} is {@code null} if it cannot be
     * told; {@code doubt} says why it is only possible, and is {@code null} if it is certain.
     */
    private record Way(String holder, Reason doubt, List<Evidence> premises, List<Step> steps, boolean onOneColumn) {
    }

    /** A certain way and the path to its holder; {@code uncertain} and {@code length} are the least that the witness will have, without the role itself. */
    private record Held(Path path, Way way, long uncertain, int length, int order) {
    }

    private final class Evaluation {

        private final AccessQuery query;
        private final PostgresqlRequest request;
        private final PostgresqlFacts facts;
        private final EvaluationProvenance provenance;
        private final String subject;
        private final EntityRef who;
        /** Why a derivation that was not found cannot be excluded. */
        private final Set<Reason> open = new TreeSet<>();
        private final Work work;
        private int steps;

        Evaluation(AccessQuery query, PostgresqlRequest request, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
            this.query = query;
            this.work = work;
            this.request = request;
            this.facts = facts;
            this.provenance = provenance;
            this.who = query.subject().ref();
            this.subject = who.nativeId();
        }

        AccessResult run() {
            if (!ServerVersion.supports(facts.predefined())) {
                return unknown("out-of-domain", "server-version");
            }
            if (request.onSystemRelation()) {
                return unknown("out-of-domain", "system-relation");
            }
            boolean everybody = who.type().equals(PostgresqlRequest.PUBLIC_TYPE);
            Item role = everybody ? null : facts.item(PostgresqlFacts.ROLE, subject);
            Item object = facts.item(request.objectType(), request.object());
            if (object != null && !request.partition().equals(object.partition())) {
                object = null;
            }
            if (!everybody) {
                undecidable("subject-not-observed", role, who);
            }
            undecidable("object-not-observed", object, query.resource().ref());
            if (!open.isEmpty()) {
                return undecided();
            }
            Optional<ServerVersion> version = ServerVersion.of(facts.predefined());
            Optional<AccessResult> none = request.onRelation() ? notARequest(object, version) : Optional.empty();
            if (none.isPresent()) {
                return none.get();
            }
            if (everybody) {
                if (version.isEmpty()) {
                    open("server-version-not-determined", "");
                }
                // The server refuses to make PUBLIC a member of a role.
                return request.target() != Target.ROLE ? privilege(null, object) : open.isEmpty() ? noPath(Set.of(Reason.of(INDIRECT))) : undecided();
            }
            Boolean superuser = PostgresqlFacts.bool(role.facts().get("superuser"));
            if (Boolean.TRUE.equals(superuser)) {
                return confirmed(Path.at(subject), new Way(subject, null, List.of(object.item()), List.of(
                        Step.rule("superuser-bypasses-every-check", who, ref(object)), declared(object, columnNotObserved(object))), false), role);
            }
            if (superuser == null) {
                open("facts-not-readable", role.item().name());
            }
            if (version.isEmpty()) {
                open("server-version-not-determined", "");
            }
            return request.target() == Target.ROLE ? membership(role, object) : privilege(role, object);
        }

        private void undecidable(String missing, Item item, EntityRef ref) {
            if (item == null) {
                open(missing, ref.type() + "/" + ref.nativeId());
            } else if (!item.item().usable()) {
                open("premise-unknown", item.item().name());
            }
        }

        /** An UNKNOWN because no statement needs the privilege there, or because it cannot be told whether one does. */
        private Optional<AccessResult> notARequest(Item object, Optional<ServerVersion> version) {
            String kind = object.facts().get("kind");
            if (!PostgresqlRequest.knownKind(kind)) {
                return Optional.of(unknown("facts-not-readable", object.item().name()));
            }
            if (request.target() == Target.COLUMN && kind.equals("sequence")) {
                return Optional.of(unknown("columns-not-observed", object.item().name()));
            }
            if (!request.existsFor(kind)) {
                return Optional.of(unknown("no-such-request", kind + "/" + request.privilege()));
            }
            if (request.privilege().equals("MAINTAIN") && !facts.predefined().containsKey(MAINTAIN_ALL)) {
                return Optional.of(version.isPresent() ? unknown("no-such-request", "server-version/MAINTAIN")
                        : unknown("server-version-not-determined", ""));
            }
            return Optional.empty();
        }

        // --- Roles --------------------------------------------------------------------------------------------

        private AccessResult membership(Item role, Item object) {
            Reach reach = new Reach(facts, List.of(subject), switch (request.privilege()) {
                case "USAGE" -> Through.INHERIT;
                case "SET" -> Through.SET;
                default -> Through.MEMBER;
            }, null, this::step, work);
            Path path = reach.sure.get(request.object());
            if (path != null) {
                return confirmed(path, new Way(request.object(), null, List.of(), List.of(declared(object, null)), false), role);
            }
            if (reach.leadsTo(request.object())) {
                open(reach.doubt(request.object()));
            }
            if (!open.isEmpty()) {
                return undecided();
            }
            Set<Reason> limits = new TreeSet<>(Set.of(Reason.of(INDIRECT)));
            otherRoles(limits, List.of(new Way(request.object(), null, List.of(), List.of(), false)), List.of(), null);
            return noPath(limits);
        }

        // --- Privileges -----------------------------------------------------------------------------------------

        /** @param role {@code null} for PUBLIC, which leads to no role */
        private AccessResult privilege(Item role, Item object) {
            List<Link> owners = facts.owners(request.objectType(), request.object());
            List<Way> ways = ways(object, owners);
            Reach reach = role == null ? null : new Reach(facts, List.of(subject), Through.INHERIT, request.database(), this::step, work);
            List<Held> found = new ArrayList<>();
            Set<Reason> limits = new TreeSet<>(Set.of(Reason.of(INDIRECT)));
            for (Way w : ways) {
                boolean certain = TO_PUBLIC.equals(w.holder()) || reach != null && w.holder() != null && reach.sure.containsKey(w.holder());
                boolean possible = certain || w.holder() == null || reach != null && reach.leadsTo(w.holder());
                if (w.onOneColumn()) {
                    if (possible) {
                        limits.add(Reason.of("granted-on-columns"));
                    }
                } else if (certain && w.doubt() == null) {
                    Path path = TO_PUBLIC.equals(w.holder()) ? Path.at(subject) : reach.sure.get(w.holder());
                    found.add(held(path, w, found.size()));
                } else if (possible) {
                    open(w.doubt());
                    open(certain || w.holder() == null ? null : reach.doubt(w.holder()));
                }
            }
            if (!found.isEmpty()) {
                return best(found, role);
            }
            if (!open.isEmpty()) {
                return undecided();
            }
            if (request.target() != Target.DATABASE) {
                limits.add(Reason.of(CROSS_SCOPE));
            }
            if ("sequence".equals(object.facts().get("kind")) && request.privilege().equals("SELECT")) {
                limits.add(Reason.of("columns-not-observed"));
            }
            if (role != null) {
                otherRoles(limits, ways.stream().filter(w -> !w.onOneColumn()).toList(), owners, request.database());
            }
            return noPath(limits);
        }

        private Held held(Path path, Way way, int order) {
            long uncertain = path.uncertain + way.steps().stream().limit(way.steps().size() - 1).filter(PostgresqlEvaluator::uncertain).count()
                    + (mixed() || uncertain(way.steps().getLast()) ? 1 : 0);
            return new Held(path, way, uncertain, path.length + way.steps().size(), order);
        }

        /**
         * The one with the best witness. A witness is as long as its path, so only those are written out that could be the best:
         * what is known before is no worse than what the witness then has.
         */
        private Confirmed best(List<Held> found, Item role) {
            found.sort(Comparator.comparingLong(Held::uncertain).thenComparingInt(Held::length));
            int own = role == null ? 0 : 1;
            long doubt = role != null && uncertain(declared(PostgresqlFacts.ROLE, who, who, role.item())) ? 1 : 0;
            Confirmed best = null;
            int order = 0;
            for (Held h : found) {
                if (best != null) {
                    int before = Long.compare(h.uncertain() + doubt, uncertain(best.witness()));
                    if (before > 0 || before == 0 && h.length() + own > best.witness().steps().size()) {
                        break;
                    }
                }
                Confirmed next = confirmed(h.path(), h.way(), role);
                int better = best == null ? -1 : PREFERENCE.compare(next.witness(), best.witness());
                if (better < 0 || better == 0 && h.order() < order) {
                    best = next;
                    order = h.order();
                }
            }
            return best;
        }

        /** Every way to hold the privilege on the object that the facts and the rules of the server give, for anybody. */
        private List<Way> ways(Item object, List<Link> owners) {
            List<Way> out = new ArrayList<>();
            String finding = columnNotObserved(object);
            String state = object.facts().get("acl_state");
            boolean builtIn = "default".equals(state);
            boolean listed = false;
            boolean observed = false;
            for (Grant g : facts.grants(object)) {
                step();
                boolean whole = g.column() == 0;
                listed |= whole && g.on() != null;
                observed |= whole && g.usable();
                boolean here = g.column() <= 0 || g.column() == request.column();
                boolean oneColumn = !here && request.target() == Target.RELATION;
                if (!here && !oneColumn || g.usable() && !g.privileges().contains(request.privilege())) {
                    continue;
                }
                work.steps(GRANT);
                Reason doubt = !g.usable() ? unusable(g)
                        : whole && !"explicit".equals(state) ? new Reason("contradictory-facts", object.item().name()) : null;
                String holder = g.toPublic() ? TO_PUBLIC : Link.known(g.grantee()) ? Reach.id(g.grantee()) : null;
                out.add(doubt != null ? new Way(holder, doubt, List.of(), List.of(), oneColumn)
                        : new Way(holder, null, g.toPublic() ? List.of(g.item(), g.on().item(), object.item())
                                : List.of(g.grantee().item(), g.item(), g.on().item(), object.item()),
                                List.of(g.toPublic() ? Step.rule("public-is-every-role", who, ref(g.item()))
                                                : declared(PostgresqlFacts.ACL_GRANTEE, role(holder), ref(g.item()), g.grantee().item()),
                                        declared(PostgresqlFacts.ACL_ENTRY, ref(g.item()), ref(g.item()), g.item()),
                                        declared(PostgresqlFacts.ACL_ON, ref(g.item()), ref(object), g.on().item()), declared(object, finding)), oneColumn));
            }
            Reason contradiction = observed ? new Reason("contradictory-facts", object.item().name()) : null;
            if (builtIn) {
                builtInDefaults(out, object, owners, contradiction, finding);
            } else if ("explicit".equals(state) && !listed) {
                out.add(new Way(null, new Reason("facts-incomplete", object.item().name()), List.of(), List.of(), false));
            } else if (!Set.of("explicit", "empty").contains(String.valueOf(state))) {
                out.add(new Way(null, new Reason("facts-not-readable", object.item().name()), List.of(), List.of(), false));
            }
            predefinedRoles().forEach((oid, rule) -> out.add(new Way(oid, null, List.of(object.item()),
                    List.of(Step.rule(rule, role(oid), ref(object)), declared(object, finding)), false)));
            return out;
        }

        /**
         * Only columns with grants of their own are recorded. The privilege on a relation covers each of its columns, whether or
         * not the number that was asked about is one of them.
         */
        private String columnNotObserved(Item object) {
            return request.target() != Target.COLUMN || facts.grants(object).stream().anyMatch(g -> g.usable() && g.column() == request.column())
                    ? null : "column-not-observed";
        }

        /** While an object has no privileges of its own: everything for the owner, and for PUBLIC what the kind of object gives. */
        private void builtInDefaults(List<Way> out, Item object, List<Link> owners, Reason contradiction, String finding) {
            Reason nobody = Reach.noSoleOwner(owners, object.item().name());
            if (nobody != null) {
                out.add(new Way(null, nobody, List.of(), List.of(), false));
            }
            Link sole = Reach.soleOwner(owners);
            for (Link o : sole == null ? List.<Link>of() : owners) {
                Reason doubt = contradiction != null ? contradiction : o != sole ? new Reason("premise-unknown", o.item().name()) : null;
                out.add(new Way(Reach.id(o), doubt, List.of(o.item(), object.item()), doubt != null ? List.of()
                        : List.of(declared(PostgresqlFacts.OWNED_BY, role(Reach.id(o)), ref(object), o.item()),
                                Step.rule("owner-has-the-default-privileges", ref(object), ref(object)), declared(object, finding)), false));
            }
            if (request.target() == Target.DATABASE && !request.privilege().equals("CREATE")) {
                out.add(new Way(TO_PUBLIC, contradiction, List.of(object.item()), List.of(
                        Step.rule("public-has-the-default-privileges", who, ref(object)), declared(object, finding)), false));
            }
        }

        private Map<String, String> predefinedRoles() {
            if (request.target() == Target.SCHEMA && request.privilege().equals("USAGE")) {
                return Map.of(READ_ALL, "pg-read-all-data", WRITE_ALL, "pg-write-all-data");
            }
            return switch (request.privilege()) {
                case "SELECT" -> Map.of(READ_ALL, "pg-read-all-data");
                case "INSERT", "UPDATE", "DELETE" -> Map.of(WRITE_ALL, "pg-write-all-data");
                case "MAINTAIN" -> Map.of(MAINTAIN_ALL, "pg-maintain");
                default -> Map.of();
            };
        }

        private static Reason unusable(Grant g) {
            if (g.on() == null || !g.toPublic() && g.grantee() == null) {
                return new Reason("facts-incomplete", g.item().name());
            }
            return Stream.of(g.item(), g.on().item(), g.toPublic() ? g.item() : g.grantee().item()).filter(e -> !e.usable()).findFirst()
                    .map(e -> new Reason("premise-unknown", e.name())).orElse(new Reason("facts-not-readable", g.item().name()));
        }

        // --- What a DENIED leaves open ---------------------------------------------------------------------------

        /**
         * The privilege is not held, but the role could get it by a statement of its own: as another role, by granting itself
         * one it administers, or by granting itself what it owns. Which of these counts as access is not decided here (OD-07).
         */
        private void otherRoles(Set<Reason> limits, List<Way> ways, List<Link> owners, String database) {
            Reach set = new Reach(facts, List.of(subject), Through.SET, database, this::step, work);
            holds(set, ways, database).ifPresent(r -> limits.add(new Reason("identity-switch-available", PostgresqlFacts.ROLE + "/" + r)));
            Reach any = new Reach(facts, List.of(subject), Through.ANY_OPTION, database, this::step, work);
            // For CONNECT both are said: whoever is refused a session switches in none, and can still change the grants from another database.
            boolean session = request.target() == Target.DATABASE && request.privilege().equals("CONNECT");
            if (session || limits.stream().noneMatch(l -> l.code().equals("identity-switch-available"))) {
                holds(any, ways, database).ifPresent(r -> limits.add(new Reason("role-change-available", PostgresqlFacts.ROLE + "/" + r)));
            }
            owners.stream().map(Reach::id).filter(any::leadsTo).findFirst()
                    .ifPresent(o -> limits.add(new Reason("owner-can-grant", PostgresqlFacts.ROLE + "/" + o)));
        }

        /** One of these roles, other than the subject, as which the privilege is held or could be; "any" if it cannot be told which. */
        private Optional<String> holds(Reach as, List<Way> ways, String database) {
            Set<String> roles = new TreeSet<>(as.sure.keySet());
            roles.addAll(as.possible.keySet());
            roles.remove(subject);
            for (String r : roles) {
                Item item = facts.item(PostgresqlFacts.ROLE, r);
                if (item == null || !"false".equals(item.facts().get("superuser"))) {
                    return Optional.of(r);
                }
            }
            if (roles.isEmpty()) {
                return Optional.empty();
            }
            // SET ROLE asks what the user of the session may become, whoever it is at that moment: a switch adds nothing by inheritance.
            Through then = request.target() == Target.ROLE && request.privilege().equals("SET") ? Through.SET : Through.INHERIT;
            Reach reach = new Reach(facts, roles, then, database, this::step, work);
            return ways.stream().map(Way::holder).filter(reach::leadsTo).findFirst()
                    .map(h -> reach.sure.containsKey(h) ? reach.sure.get(h).origin : roles.size() == 1 ? roles.iterator().next() : "any");
        }

        // --- Results ------------------------------------------------------------------------------------------------

        private Confirmed confirmed(Path path, Way way, Item role) {
            work.steps(path.length);
            List<Evidence> premises = new ArrayList<>(path.premises());
            premises.addAll(way.premises());
            List<Step> all = new ArrayList<>();
            if (role != null) {
                premises.add(role.item());
                all.add(declared(PostgresqlFacts.ROLE, who, who, role.item()));
            }
            all.addAll(path.steps());
            all.addAll(way.steps());
            Step last = all.removeLast();
            all.add(mixed() || !facts.oneScope(premises) ? qualified(last, CROSS_SCOPE) : last);
            return new Confirmed(query, layer(), new Witness(query, all), provenance);
        }

        /** OD-06: the roles and the privileges of a database's objects are never known to be of one moment. */
        private boolean mixed() {
            return !request.partition().equals(PostgresqlFacts.CLUSTER);
        }

        private AccessResult noPath(Set<Reason> limits) {
            return AccessResult.noPath(query, layer(), coverage(), limits, provenance);
        }

        private AccessResult undecided() {
            Set<Reason> reasons = new TreeSet<>(coverage().blocking());
            reasons.addAll(open);
            return new Unknown(query, layer(), reasons, Set.of(), provenance);
        }

        private AccessResult unknown(String code, String detail) {
            return new Unknown(query, layer(), Set.of(new Reason(code, detail)), Set.of(), provenance);
        }

        private DependencySet coverage() {
            return DependencySet.resolve(dependencies(query), facts.entries());
        }

        private void step() {
            work.step();
            if (++steps > maxSteps) {
                throw new EvaluationRefusedException("postgresql-max-steps");
            }
        }

        private void open(String code, String detail) {
            open(new Reason(code, detail));
        }

        private void open(Reason why) {
            if (why != null && !open.contains(why)) {
                open.add(open.size() < MAX_NAMED ? why : Reason.of("more-reasons"));
            }
        }

        private EntityRef role(String oid) {
            return new EntityRef(facts.source(), PostgresqlFacts.ROLE, oid);
        }

        private EntityRef ref(Item item) {
            return ref(item.item());
        }

        private EntityRef ref(Evidence e) {
            return new EntityRef(facts.source(), e.type(), e.id());
        }

        private static Step declared(String name, EntityRef from, EntityRef to, Evidence e) {
            return PostgresqlEvaluator.step(StepKind.DECLARATION, name, from, to, e);
        }

        /** The last step: the object as it was observed is the one that was asked about. */
        private Step declared(Item object, String finding) {
            Step s = declared(object.item().type(), ref(object), query.resource().ref(), object.item());
            return finding == null ? s : qualified(s, finding);
        }
    }

    /** The same step, not contemporary although its fact may be. */
    static Step qualified(Step s, String finding) {
        Set<String> findings = new TreeSet<>(s.findings());
        findings.add(finding);
        return Step.observed(s.kind(), s.name(), s.from(), s.to(), Applicability.UNCERTAIN, findings, s.runId(), s.observationId());
    }

    /** Contemporary premises before others, then the shortest; the ids decide the rest, so that the order of the facts does not. */
    private static final Comparator<Witness> PREFERENCE = Comparator
            .<Witness>comparingLong(PostgresqlEvaluator::uncertain)
            .thenComparingInt(w -> w.steps().size())
            .thenComparing(w -> String.join(" ", w.steps().stream().map(s -> s.name() + ":" + s.to().type() + "/" + s.to().nativeId()).toList()));
}
