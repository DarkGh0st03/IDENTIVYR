package io.identivyr.access.postgresql;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Evidence;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.PostgresqlFacts.Membership;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * The roles some roles lead to through memberships of one kind, in three values (ADR-049 §3): those that observed facts
 * lead to, each with its best derivation, and those that only what is not known could lead to, each with one cause.
 *
 * <p>The owner of a database is a member of {@code pg_database_owner} in that database and in no other. No
 * {@code pg_auth_members} row says so, and the server lets nobody else be one.
 */
final class Reach {

    /** What a membership has to allow, by its own options. The attribute {@code NOINHERIT} of a role is only a default for new grants. */
    enum Through {
        /** The privileges of the role, without doing anything. */
        INHERIT(m -> m.option("inherit_option")),
        /** {@code SET ROLE}. */
        SET(m -> m.option("set_option")),
        /** Being a member at all. */
        MEMBER(m -> Boolean.TRUE),
        /** Anything that leads to the privileges of the role, a grant to itself by {@code ADMIN OPTION} included. */
        ANY_OPTION(m -> any(m.option("inherit_option"), m.option("set_option"), m.option("admin_option")));

        /** {@code null}: it cannot be told. */
        private final Function<Membership, Boolean> allows;

        Through(Function<Membership, Boolean> allows) {
            this.allows = allows;
        }

        private static Boolean any(Boolean... options) {
            Boolean out = Boolean.FALSE;
            for (Boolean o : options) {
                if (Boolean.TRUE.equals(o)) {
                    return true;
                }
                out = o == null ? null : out;
            }
            return out;
        }
    }

    /**
     * A derivation: how a role was reached. {@code origin} is the role it started from; {@code last} and {@code rests} are the
     * steps and the premises since {@code before}, which is {@code null} at the origin.
     */
    static final class Path {

        /** Contemporary premises before others, then the shortest; then ids, so that the order of the facts does not matter. */
        private static final Comparator<Path> BEST = Comparator.<Path>comparingLong(p -> p.uncertain).thenComparingInt(p -> p.length)
                .thenComparingInt(p -> p.before == null ? -1 : p.before.rank).thenComparing(p -> p.by).thenComparing(p -> p.role);

        final String role;
        final String origin;
        private final Path before;
        private final List<Step> last;
        private final List<Evidence> rests;
        private final String by;
        final long uncertain;
        final int length;
        private int rank;

        private Path(String role, String origin, Path before, List<Step> last, List<Evidence> rests, String by) {
            this.role = role;
            this.origin = origin;
            this.before = before;
            this.last = last;
            this.rests = rests;
            this.by = by;
            this.uncertain = (before == null ? 0 : before.uncertain) + last.stream().filter(PostgresqlEvaluator::uncertain).count();
            this.length = (before == null ? 0 : before.length) + last.size();
        }

        static Path at(String role) {
            return new Path(role, role, null, List.of(), List.of(), "");
        }

        private Path to(String next, List<Evidence> premises, List<Step> steps) {
            return new Path(next, origin, this, steps, premises, premises.getFirst().id());
        }

        List<Step> steps() {
            return all(p -> p.last);
        }

        List<Evidence> premises() {
            return all(p -> p.rests);
        }

        private <T> List<T> all(Function<Path, List<T>> part) {
            Deque<List<T>> parts = new ArrayDeque<>();
            for (Path p = this; p != null; p = p.before) {
                parts.push(part.apply(p));
            }
            List<T> out = new ArrayList<>();
            parts.forEach(out::addAll);
            return out;
        }
    }

    /** How many steps the derivation over one membership takes, by measure. */
    static final int DERIVATION = 14;

    private final PostgresqlFacts facts;
    private final Through through;
    private final List<Link> databaseOwners;
    private final Runnable step;
    private final Work work;
    final Map<String, Path> sure = new TreeMap<>();
    final Map<String, Reason> possible = new TreeMap<>();
    /** Why every role is possible, or {@code null}. */
    Reason anyRole;

    /**
     * @param step counts every membership that is looked at
     * @param work also takes what a derivation costs more than a look
     * @param database whose owner counts as {@code pg_database_owner}, or {@code null} for no database
     */
    Reach(PostgresqlFacts facts, Collection<String> from, Through through, String database, Runnable step, Work work) {
        this.facts = facts;
        this.through = through;
        this.databaseOwners = database == null ? List.of() : facts.owners(PostgresqlFacts.DATABASE, database);
        this.step = step;
        this.work = work;
        PriorityQueue<Path> next = new PriorityQueue<>(Path.BEST);
        from.forEach(r -> next.add(Path.at(r)));
        while (!next.isEmpty()) {
            Path p = next.poll();
            if (sure.putIfAbsent(p.role, p) == null) {
                p.rank = sure.size();
                certain(p, next);
            }
        }
        Deque<String> open = new ArrayDeque<>(sure.keySet());
        Reason nobody = database == null ? null : noSoleOwner(databaseOwners, PostgresqlFacts.DATABASE + "/" + database);
        if (nobody != null) {
            possible(PostgresqlRequest.DATABASE_OWNER, nobody, open);
        }
        facts.anybodysMemberships().forEach(m -> uncertain(m, null, open));
        while (!open.isEmpty()) {
            String role = open.poll();
            facts.memberships(role).forEach(m -> uncertain(m, possible.get(role), open));
            for (Link owner : databaseOwners) {
                if (id(owner).equals(role)) {
                    possible(PostgresqlRequest.DATABASE_OWNER, soleOwner(databaseOwners) == owner ? possible.get(role)
                            : new Reason("premise-unknown", owner.item().name()), open);
                }
            }
        }
    }

    boolean leadsTo(String role) {
        return sure.containsKey(role) || possible.containsKey(role) || anyRole != null;
    }

    /** Why it is not certain that a role is reached. Only for one that may be. */
    Reason doubt(String role) {
        return possible.getOrDefault(role, anyRole);
    }

    private void certain(Path p, PriorityQueue<Path> next) {
        for (Membership m : facts.memberships(p.role)) {
            step.run();
            if (m.usable() && Boolean.TRUE.equals(through.allows.apply(m)) && known(id(m.role()))
                    && !sure.containsKey(id(m.role()))) { // Roles are taken best first: what comes later is not better.
                work.steps(DERIVATION);
                Item role = facts.item(PostgresqlFacts.ROLE, id(m.role()));
                next.add(p.to(id(m.role()), List.of(m.member().item(), m.item(), m.role().item(), role.item()), steps(p.role, m, role)));
            }
        }
        Link owner = soleOwner(databaseOwners);
        if (owner != null && id(owner).equals(p.role) && known(PostgresqlRequest.DATABASE_OWNER)) {
            Item role = facts.item(PostgresqlFacts.ROLE, PostgresqlRequest.DATABASE_OWNER);
            String owned = owner.item().id();
            EntityRef database = new EntityRef(facts.source(), PostgresqlFacts.DATABASE, owned.substring(0, owned.indexOf('>')));
            next.add(p.to(PostgresqlRequest.DATABASE_OWNER, List.of(owner.item(), role.item()), List.of(
                    membership(PostgresqlFacts.OWNED_BY, ref(p.role), database, owner.item()),
                    Step.rule("owner-is-pg-database-owner", database, ref(role.item())),
                    membership(PostgresqlFacts.ROLE, ref(role.item()), ref(role.item()), role.item()))));
        }
    }

    /** From a member to the role, for a membership and a role that are usable. */
    List<Step> steps(String member, Membership m, Item role) {
        return List.of(membership(PostgresqlFacts.MEMBER, ref(member), ref(m.item()), m.member().item()),
                membership(PostgresqlFacts.MEMBERSHIP, ref(m.item()), ref(m.item()), m.item()),
                membership(PostgresqlFacts.GRANTED_ROLE, ref(m.item()), ref(role.item()), m.role().item()),
                membership(PostgresqlFacts.ROLE, ref(role.item()), ref(role.item()), role.item()));
    }

    /** @param from why its member is only possible, or {@code null} */
    private void uncertain(Membership m, Reason from, Deque<String> open) {
        step.run();
        Boolean allows = through.allows.apply(m);
        if (m.usable() && Boolean.FALSE.equals(allows)) {
            return;
        }
        Reason why = !m.usable() ? unusable(m) : allows == null ? new Reason("facts-not-readable", m.item().name()) : from;
        if (!Link.known(m.role())) {
            anyRole = anyRole == null ? why : anyRole;
        } else {
            possible(id(m.role()), why, open);
        }
    }

    /** @param why {@code null} if the step itself is certain: then only the role it leads to can be in doubt */
    private void possible(String role, Reason why, Deque<String> open) {
        if (sure.containsKey(role) || possible.containsKey(role)) {
            return;
        }
        Item item = facts.item(PostgresqlFacts.ROLE, role);
        possible.put(role, why != null ? why : new Reason(item == null ? "unresolved-reference" : "premise-unknown", PostgresqlFacts.ROLE + "/" + role));
        open.add(role);
    }

    static Reason unusable(Membership m) {
        return m.member() == null || m.role() == null ? new Reason("facts-incomplete", m.item().name())
                : new Reason("premise-unknown", List.of(m.item(), m.member().item(), m.role().item()).stream().filter(e -> !e.usable())
                        .findFirst().orElseThrow().name());
    }

    private boolean known(String role) {
        Item item = facts.item(PostgresqlFacts.ROLE, role);
        return item != null && item.item().usable();
    }

    /** The owner, if exactly one is observed; one whose state is not known does not contradict it. {@code null} otherwise. */
    static Link soleOwner(List<Link> owners) {
        List<Link> usable = owners.stream().filter(o -> o.item().usable()).toList();
        return usable.size() == 1 ? usable.getFirst() : null;
    }

    /**
     * Why it cannot be told who owns an object, or {@code null} if it can. It always has exactly one owner, so when the one that
     * was observed is in doubt it could be anybody.
     */
    static Reason noSoleOwner(List<Link> owners, String object) {
        if (soleOwner(owners) != null) {
            return null;
        }
        return owners.isEmpty() ? new Reason("facts-incomplete", object) : owners.stream().map(Link::item).filter(o -> !o.usable()).findFirst()
                .map(o -> new Reason("premise-unknown", o.name())).orElse(new Reason("ambiguous-owner", object));
    }

    /** The native id at the end of a link. */
    static String id(Link link) {
        return link.to().substring(link.to().indexOf(' ') + 1);
    }

    private EntityRef ref(String role) {
        return new EntityRef(facts.source(), PostgresqlFacts.ROLE, role);
    }

    private EntityRef ref(Evidence e) {
        return new EntityRef(facts.source(), e.type(), e.id());
    }

    private static Step membership(String name, EntityRef from, EntityRef to, Evidence e) {
        return PostgresqlEvaluator.step(StepKind.MEMBERSHIP, name, from, to, e);
    }
}
