package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * L3 of a question about rows: whether the role can log in to the database (ADR-049 §12). What is observed can only refuse it:
 * NOLOGIN, a limit of no connection, a database that takes none, and a password that is no longer valid. That a login succeeds
 * is never observed, so it is CONFIRMED only under a {@link LoginAssumption}.
 */
public final class LoginEvaluator extends RowLayer {

    public static final String NAME = "postgresql-login";
    static final String NOT_OBSERVED = "pg-hba-not-observed";

    public LoginEvaluator() {
        super(NAME, 1);
    }

    @Override
    public Layer layer() {
        return Layer.L3;
    }

    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        RowRequest.of(query);
        return entries(query, PostgresqlFacts.CLUSTER, List.of(PostgresqlFacts.ROLE, PostgresqlFacts.DATABASE), List.of(), Set.of());
    }

    @Override
    AccessResult answer(Question q) {
        String database = q.request.privilege().database();
        Set<Reason> refused = refusals(q, database);
        if (!refused.isEmpty()) {
            return q.noPath(Set.of(Reason.of(PostgresqlEvaluator.INDIRECT)));
        }
        LoginAssumption assumed = LoginAssumption.in(q.provenance.assumptions()).orElse(null);
        if (!q.open.isEmpty()) {
            return q.undecided();
        }
        if (assumed == null) {
            q.open(Reason.of(NOT_OBSERVED));
            if (expired(q, q.facts.item(PostgresqlFacts.ROLE, q.who.nativeId()))) {
                q.open(Reason.of("password-expired"));
            }
            return q.undecided(Condition.of("login-admitted", PostgresqlFacts.DATABASE + "/" + database));
        }
        Item role = q.facts.item(PostgresqlFacts.ROLE, q.who.nativeId());
        Item in = q.facts.item(PostgresqlFacts.DATABASE, database);
        return q.confirmed(List.of(q.declared(role.item(), q.who, q.who), Step.assumption(LoginAssumption.KEY, q.who, q.ref(in.item())),
                q.declared(in.item(), q.ref(in.item()), q.ref(in.item())), Step.rule("database-of-the-relation", q.ref(in.item()), q.query.resource().ref())));
    }

    /** Why a login that is DENIED is. */
    Set<Reason> refusals(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance) {
        Question q = question(query, facts, provenance, Work.unlimited());
        return refusals(q, q.request.privilege().database());
    }

    /** Every observed reason for which the server refuses the login. What cannot be told goes to the open points of the question. */
    private static Set<Reason> refusals(Question q, String database) {
        Set<Reason> out = new TreeSet<>();
        if (!ServerVersion.supports(q.facts.predefined())) {
            q.open("out-of-domain", "server-version");
            return out;
        }
        Item role = q.needed("subject-not-observed", PostgresqlFacts.ROLE, q.who.nativeId());
        Item db = q.needed("object-not-observed", PostgresqlFacts.DATABASE, database);
        Boolean superuser = role == null ? null : PostgresqlFacts.bool(role.facts().get("superuser"));
        if (role != null) {
            if (Boolean.FALSE.equals(q.read(role, "can_login"))) {
                out.add(Reason.of("role-cannot-log-in"));
            }
            noConnection(q, role, superuser, "role-connection-limit-is-zero", out);
            if (LoginAssumption.in(q.provenance.assumptions()).equals(Optional.of(LoginAssumption.PASSWORD)) && expired(q, role)) {
                out.add(Reason.of("password-expired"));
            }
        }
        if (db != null) {
            if (Boolean.FALSE.equals(q.read(db, "allow_connections"))) {
                out.add(Reason.of("database-takes-no-connection"));
            }
            if ("-2".equals(db.facts().get("connection_limit"))) {
                out.add(Reason.of("database-is-invalid")); // Left behind by a DROP DATABASE that was interrupted.
            }
            noConnection(q, db, superuser, "database-connection-limit-is-zero", out);
        }
        return out;
    }

    /** A limit of 0 lets nobody in but a superuser. Whether a higher one is reached is part of the assumption. */
    private static void noConnection(Question q, Item item, Boolean superuser, String code, Set<Reason> out) {
        String limit = item.facts().get("connection_limit");
        if (limit == null || !limit.matches("-?[0-9]{1,10}")) {
            q.open("facts-not-readable", item.item().name());
        } else if (limit.equals("0") && Boolean.FALSE.equals(superuser)) {
            out.add(Reason.of(code));
        } else if (limit.equals("0") && superuser == null) {
            q.open("facts-not-readable", PostgresqlFacts.ROLE + "/" + q.who.nativeId());
        }
    }

    private static boolean expired(Question q, Item role) {
        String until = role.facts().get("valid_until");
        if (until == null || until.equals("infinity")) {
            return false;
        }
        try {
            return until.equals("-infinity") || Instant.parse(until).isBefore(q.provenance.evaluatedAt());
        } catch (DateTimeParseException e) {
            q.open("facts-not-readable", role.item().name());
            return false;
        }
    }
}
