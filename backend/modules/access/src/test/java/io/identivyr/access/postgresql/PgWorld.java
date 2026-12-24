package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.UnaryOperator;

/**
 * The metadata of a cluster as the projection would give it after a complete discovery by the connector of M1.3, with the
 * same types, native ids and fact names. A test then takes knowledge away: an item's state, a fact, an entry. The
 * differential harness fills one with what the real connector emitted.
 */
final class PgWorld {

    static final String SOURCE = "pg";
    static final UUID RUN = new UUID(6, 6);
    static final EvaluationContext CONTEXT = new EvaluationContext(Instant.parse("2026-12-23T00:00:00Z"), "cfg", Map.of(SOURCE, "e1"));
    static final Map<String, String> PREDEFINED_16 = Map.ofEntries(Map.entry("3373", "pg_monitor"), Map.entry("3374", "pg_read_all_settings"),
            Map.entry("3375", "pg_read_all_stats"), Map.entry("3377", "pg_stat_scan_tables"), Map.entry("4200", "pg_signal_backend"),
            Map.entry("4544", "pg_checkpoint"), Map.entry("4550", "pg_use_reserved_connections"), Map.entry("4569", "pg_read_server_files"),
            Map.entry("4570", "pg_write_server_files"), Map.entry("4571", "pg_execute_server_program"), Map.entry("6171", "pg_database_owner"),
            Map.entry("6181", "pg_read_all_data"), Map.entry("6182", "pg_write_all_data"), Map.entry("6304", "pg_create_subscription"));
    static final String CLUSTER = "cluster";
    /** The database, schema and partitions of the synthetic worlds. */
    static final String DB = "5";
    static final String IN_DB = "database:app";
    static final String IN_SCHEMA = "schema:app.s";

    final Map<String, ObjectState> objects = new LinkedHashMap<>();
    final Map<String, RelationshipState> relationships = new LinkedHashMap<>();
    final Map<EntryKey, CoverageEntryState> coverage = new LinkedHashMap<>();
    private int memberships = 900;

    /** Nothing observed and nothing covered. */
    static PgWorld empty() {
        return new PgWorld();
    }

    /** An 18 cluster with a superuser {@code 10} that owns the database {@code app}, and the schema {@code s} covered. */
    static PgWorld cluster() {
        PgWorld w = new PgWorld();
        w.cover(CLUSTER, List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"),
                List.of("pg.member", "pg.granted-role", "pg.granted-by", "pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor"));
        w.cover(IN_DB, List.of("pg.schema", "pg.default-acl", "pg.acl-entry"), List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor"));
        w.cover(IN_SCHEMA, List.of("pg.relation", "pg.policy", "pg.acl-entry"), List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor", "pg.policy-on", "pg.policy-role"));
        PREDEFINED_16.forEach(w::role);
        w.role("6337", "pg_maintain").role("6392", "pg_signal_autovacuum_worker").role("10", "postgres");
        w.fact("pg.role 10", "superuser", "true");
        return w.object("pg.database", DB, CLUSTER, "10", "name", "app", "acl_state", "default", "allow_connections", "true", "connection_limit", "-1");
    }

    /** What a connector delivered in one run, as the projection gives it right after. */
    static PgWorld of(Collection<ObjectObservation> objects, Collection<RelationshipObservation> relationships, Collection<Coverage> coverage) {
        PgWorld w = new PgWorld();
        objects.forEach(o -> w.put(o.object().type().value(), o.object().nativeId().value(), o.partition().value(), o.facts().values()));
        relationships.forEach(r -> w.link(r.type().value(), r.from().type().value(), r.from().nativeId().value(), r.to().type().value(), r.to().nativeId().value(),
                r.partition().value()));
        // A run that did not read everything it was asked for proves no absence, not even in the entries it completed.
        String complete = coverage.stream().allMatch(c -> c.status() == CoverageStatus.COMPLETE) ? "COMPLETE_ELIGIBLE" : "COMPLETE_NOT_ELIGIBLE";
        coverage.forEach(c -> w.cover(new EntryKey(c.partition().value(), c.type() instanceof ObjectType ? Kind.OBJECT : Kind.RELATIONSHIP,
                c.type().value()), EntryResult.valueOf(c.status() == CoverageStatus.COMPLETE ? complete : c.status().name())));
        return w;
    }

    PgWorld cover(String partition, List<String> types, List<String> links) {
        types.forEach(t -> cover(new EntryKey(partition, Kind.OBJECT, t), EntryResult.COMPLETE_ELIGIBLE));
        links.forEach(t -> cover(new EntryKey(partition, Kind.RELATIONSHIP, t), EntryResult.COMPLETE_ELIGIBLE));
        return this;
    }

    void cover(EntryKey entry, EntryResult result) {
        coverage.put(entry, new CoverageEntryState(entry, true, true, result, null, null, null, null, null,
                new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN,
                        entry.partition().equals(CLUSTER) ? CLUSTER : "database")));
    }

    // --- Synthetic items ------------------------------------------------------------------------------------------

    PgWorld role(String oid) {
        return role(oid, "r" + oid);
    }

    PgWorld role(String oid, String name) {
        return put("pg.role", oid, CLUSTER, facts("name", name, "superuser", "false", "inherit", "true", "can_login", "true", "bypass_rls", "false", "connection_limit", "-1"));
    }

    /** @param options any of {@code i}, {@code s} and {@code a}: INHERIT, SET, ADMIN */
    String member(String member, String role, String options) {
        String oid = String.valueOf(++memberships);
        put("pg.membership", oid, CLUSTER, facts("inherit_option", "" + options.contains("i"), "set_option", "" + options.contains("s"),
                "admin_option", "" + options.contains("a")));
        link("pg.member", "pg.membership", oid, "pg.role", member, CLUSTER);
        link("pg.granted-role", "pg.membership", oid, "pg.role", role, CLUSTER);
        return oid;
    }

    PgWorld object(String type, String id, String partition, String owner, String... facts) {
        put(type, id, partition, facts(facts));
        return owner == null ? this : link("pg.owned-by", type, id, "pg.role", owner, partition);
    }

    /** A relation {@code <DB>.<oid>} of the schema {@code s}. */
    PgWorld relation(String oid, String kind, String owner, String aclState) {
        return object("pg.relation", DB + "." + oid, IN_SCHEMA, owner, "kind", kind, "acl_state", aclState, "row_security", "false", "force_row_security", "false");
    }

    /** @param grantee a role, or {@code public} */
    String grant(String type, String object, String partition, int column, String grantee, String privileges) {
        String kind = column > 0 ? "column" : type.substring(3);
        String id = kind + ":" + object + (column > 0 ? "." + column : "") + "/" + grantee + "/10";
        boolean toPublic = grantee.equals("public");
        put("pg.acl-entry", id, partition, facts("object_kind", kind, "privileges", privileges, "grantee_public", "" + toPublic,
                "column_number", column > 0 ? "" + column : null));
        link("pg.acl-on", "pg.acl-entry", id, type, object, partition);
        if (!toPublic) {
            link("pg.acl-grantee", "pg.acl-entry", id, "pg.role", grantee, partition);
        }
        return id;
    }

    String grant(String relation, int column, String grantee, String privileges) {
        return grant("pg.relation", DB + "." + relation, IN_SCHEMA, column, grantee, privileges);
    }

    /** A policy with an expression wherever its command can have one. @param roles {@code public}, or roles separated by commas */
    String policy(String oid, String relation, String command, boolean permissive, String roles) {
        String id = DB + "." + oid;
        List<String> names = roles.equals("public") ? List.of() : List.of(roles.split(","));
        put("pg.policy", id, IN_SCHEMA, facts("command", command, "permissive", "" + permissive, "applies_to_public", "" + roles.equals("public"),
                "role_count", "" + names.size(), "has_using", "" + !command.equals("insert"), "has_with_check", "" + !List.of("select", "delete").contains(command)));
        link("pg.policy-on", "pg.policy", id, "pg.relation", DB + "." + relation, IN_SCHEMA);
        names.forEach(x -> link("pg.policy-role", "pg.policy", id, "pg.role", x, IN_SCHEMA));
        return id;
    }

    static Map<String, String> facts(String... pairs) {
        Map<String, String> out = new TreeMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            if (pairs[i + 1] != null) {
                out.put(pairs[i], pairs[i + 1]);
            }
        }
        return out;
    }

    PgWorld put(String type, String id, String partition, Map<String, String> facts) {
        objects.put(type + " " + id, new ObjectState(SOURCE, type, id, partition, Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new FactVersion(1, RUN, observation(type + id), Instant.EPOCH, facts), seen(type + id), RUN, Instant.EPOCH, null, null,
                IdentityConfidence.CONFIRMED));
        return this;
    }

    PgWorld link(String type, String fromType, String from, String toType, String to, String partition) {
        String key = type + " " + from + ">" + to;
        // Like the projection: the roles are read in one snapshot, and what refers to them in a database in another.
        boolean across = toType.equals("pg.role") && !partition.equals(CLUSTER);
        relationships.put(key, new RelationshipState(SOURCE, type, new EndpointState(fromType, from, true, null, partition, RUN),
                new EndpointState(toType, to, true, null, null, RUN), partition, across ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY,
                across ? List.of(Finding.of(Reason.CROSS_CONSISTENCY_SCOPE)) : List.of(), "PRESENT", seen(key), RUN,
                Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED));
        return this;
    }

    private static UUID observation(String key) {
        return UUID.nameUUIDFromBytes(key.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static LatestObservation seen(String key) {
        return new LatestObservation(RUN, observation(key), Instant.EPOCH, Instant.EPOCH, List.of());
    }

    // --- Less knowledge --------------------------------------------------------------------------------------------

    /** Gives an object ({@code type id}) or a relationship ({@code type from>to}) another state. */
    PgWorld state(String key, Applicability a) {
        if (!objects.containsKey(key) && !relationships.containsKey(key)) {
            throw new IllegalArgumentException(key);
        }
        List<Finding> why = a == Applicability.CONTEMPORARY ? List.of() : List.of(Finding.of(Reason.EVIDENCE_STALE));
        objects.computeIfPresent(key, (k, o) -> new ObjectState(o.source(), o.type(), o.nativeId(), o.partition(), a, why, o.presence(),
                o.applicableVersion(), o.latestObservation(), o.firstRunId(), o.firstObservedAtClaim(), null, null, o.identityConfidence()));
        relationships.computeIfPresent(key, (k, r) -> new RelationshipState(r.source(), r.type(), r.from(), r.to(), r.partition(), a, why,
                r.presence(), r.latestObservation(), r.firstRunId(), r.firstObservedAtClaim(), null, null, null, r.identityConfidence()));
        return this;
    }

    /** @param value {@code null} takes the fact away */
    PgWorld fact(String key, String name, String value) {
        return change(key, f -> {
            f.remove(name);
            if (value != null) {
                f.put(name, value);
            }
            return f;
        });
    }

    private PgWorld change(String key, UnaryOperator<Map<String, String>> facts) {
        ObjectState o = objects.get(key);
        return put(o.type(), o.nativeId(), o.partition(), facts.apply(new TreeMap<>(o.applicableVersion().facts())));
    }

    PgWorld copy() {
        PgWorld c = new PgWorld();
        c.objects.putAll(objects);
        c.relationships.putAll(relationships);
        c.coverage.putAll(coverage);
        c.memberships = memberships;
        return c;
    }

    /** The same, arrived in another order. */
    PgWorld shuffled(Random r) {
        PgWorld c = new PgWorld();
        shuffle(objects, c.objects, r);
        shuffle(relationships, c.relationships, r);
        shuffle(coverage, c.coverage, r);
        return c;
    }

    private static <K, V> void shuffle(Map<K, V> from, Map<K, V> to, Random r) {
        List<K> keys = new ArrayList<>(from.keySet());
        Collections.shuffle(keys, r);
        keys.forEach(k -> to.put(k, from.get(k)));
    }

    // --- Questions --------------------------------------------------------------------------------------------------

    static SourceState source(IdentityConfidence identity) {
        return new SourceState(SOURCE, true, null, "postgresql", List.of(), null, null, null, null, null, null, null, List.of(), 0, false, null,
                List.of(), identity, List.of(), null, null, List.of(), "e1");
    }

    PostgresqlFacts facts() {
        return new PostgresqlFacts(source(IdentityConfidence.CONFIRMED), objects.values(), relationships.values(), coverage.values());
    }

    AccessResult ask(String role, PostgresqlRequest q) {
        return ask(facts(), role, q);
    }

    static AccessResult ask(PostgresqlFacts facts, String role, PostgresqlRequest q) {
        return ask(facts, q.askedFor(SOURCE, role));
    }

    static AccessResult ask(PostgresqlFacts facts, AccessQuery q) {
        return ask(new PostgresqlEvaluator(), facts, q);
    }

    static AccessResult ask(PostgresqlEvaluator evaluator, PostgresqlFacts facts, AccessQuery q) {
        return evaluator.evaluate(q, facts, PostgresqlEvaluator.provenance(CONTEXT, SOURCE));
    }

    static PostgresqlRequest toRole(String role, String privilege) {
        return new PostgresqlRequest(Target.ROLE, CLUSTER, null, role, 0, privilege);
    }

    static PostgresqlRequest database(String privilege) {
        return new PostgresqlRequest(Target.DATABASE, CLUSTER, DB, DB, 0, privilege);
    }

    static PostgresqlRequest schema(String oid, String privilege) {
        return new PostgresqlRequest(Target.SCHEMA, IN_DB, DB, DB + "." + oid, 0, privilege);
    }

    static PostgresqlRequest relation(String oid, String privilege) {
        return new PostgresqlRequest(Target.RELATION, IN_SCHEMA, DB, DB + "." + oid, 0, privilege);
    }

    static PostgresqlRequest column(String oid, int column, String privilege) {
        return new PostgresqlRequest(Target.COLUMN, IN_SCHEMA, DB, DB + "." + oid, column, privilege);
    }
}
