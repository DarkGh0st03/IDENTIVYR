package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.EntityRef;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import java.util.Arrays;

/**
 * "Can this role, logged in as itself, do this to the rows of this relation?" (ADR-049 §10). The statements are the plainest
 * ones: {@code SELECT *}, an {@code INSERT} or {@code UPDATE} of any column, and an {@code UPDATE} or {@code DELETE} without
 * {@code WHERE} or {@code RETURNING}, which would need SELECT as well.
 *
 * @param privilege on the relation, as the evaluator of single privileges is asked for it
 */
public record RowRequest(Command command, PostgresqlRequest privilege) {

    /** The name is the action of the query. */
    public enum Command {
        READ_ROWS("SELECT", "select"),
        INSERT_ROWS("INSERT", "insert"),
        UPDATE_ROWS("UPDATE", "update"),
        DELETE_ROWS("DELETE", "delete");

        final String privilege;
        /** As the connector names it in a policy. */
        final String policy;

        Command(String privilege, String policy) {
            this.privilege = privilege;
            this.policy = policy;
        }
    }

    public static RowRequest of(AccessQuery query) {
        Command command = Arrays.stream(Command.values()).filter(c -> c.name().equals(query.action().name())).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("not something to do with rows"));
        PostgresqlRequest privilege = PostgresqlRequest.of(new AccessQuery(query.subject(), new Action(command.privilege), query.resource()));
        if (privilege.target() != Target.RELATION) {
            throw new IllegalArgumentException("only a relation has rows");
        }
        return new RowRequest(command, privilege);
    }

    public AccessQuery askedFor(String source, String role) {
        AccessQuery q = privilege.askedFor(source, role);
        return new AccessQuery(q.subject(), new Action(command.name()), q.resource());
    }

    PostgresqlRequest connect() {
        return new PostgresqlRequest(Target.DATABASE, PostgresqlFacts.CLUSTER, privilege.database(), privilege.database(), 0, "CONNECT");
    }

    /** @param schema its native id */
    PostgresqlRequest usage(String schema) {
        return new PostgresqlRequest(Target.SCHEMA, schemas(), privilege.database(), schema, 0, "USAGE");
    }

    /** The partition that holds the schemas of the relation's database: {@code schema:<database>.<schema>} names both. */
    String schemas() {
        return "database:" + privilege.partition().substring("schema:".length(), privilege.partition().indexOf('.'));
    }

    String schemaName() {
        return privilege.partition().substring(privilege.partition().indexOf('.') + 1);
    }

    /** For a schema that was not found: there is no OID to name it by. */
    AccessQuery usageOfUnknownSchema(String source, String role) {
        return new AccessQuery(new Subject(new EntityRef(source, PostgresqlFacts.ROLE, role)), new Action("USAGE"),
                new Resource(new EntityRef(source, PostgresqlFacts.SCHEMA, schemas() + "/" + schemaName())));
    }
}
