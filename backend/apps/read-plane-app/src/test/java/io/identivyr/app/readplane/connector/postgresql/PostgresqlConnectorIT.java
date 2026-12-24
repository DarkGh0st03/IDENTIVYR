package io.identivyr.app.readplane.connector.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.Uncertainty;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * The PostgreSQL connector against a real PostgreSQL 18 (M1.3, ADR-040 §3): catalog semantics,
 * identity, boundaries, consistency, and what the target itself refuses to the discovery identity.
 * The tests run in order: later ones change the fixture.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class PostgresqlConnectorIT {

    /** Canary values: the connector must never carry them (rows, function bodies, policy expressions). */
    static final List<String> CANARIES = List.of("idv-it-canary-row", "idv-it-canary-function", "idv-it-canary-policy");

    static final String FIXTURE = """
            CREATE ROLE idv_discovery LOGIN NOINHERIT;
            CREATE ROLE idv_overprivileged LOGIN;
            GRANT pg_read_all_data TO idv_overprivileged;
            CREATE ROLE it_owner NOLOGIN;
            CREATE ROLE it_readers NOLOGIN;
            CREATE ROLE it_writers NOLOGIN;
            CREATE ROLE it_alice LOGIN VALID UNTIL '2030-01-01 00:00:00+00';
            CREATE ROLE it_bob LOGIN;
            CREATE ROLE it_admin SUPERUSER NOLOGIN;
            CREATE ROLE it_rls BYPASSRLS LOGIN;
            GRANT it_readers TO it_writers WITH ADMIN OPTION;
            GRANT it_writers TO it_alice WITH INHERIT FALSE, SET FALSE;
            GRANT it_readers TO it_owner WITH ADMIN OPTION;
            GRANT it_readers TO it_bob GRANTED BY it_owner;
            CREATE DATABASE it_app OWNER it_owner;
            CREATE DATABASE it_other;
            CREATE DATABASE it_outside;
            REVOKE CONNECT, TEMPORARY ON DATABASE it_app FROM PUBLIC;
            REVOKE CONNECT, TEMPORARY ON DATABASE it_other FROM PUBLIC;
            REVOKE CONNECT, TEMPORARY ON DATABASE it_outside FROM PUBLIC;
            GRANT CONNECT ON DATABASE it_app TO idv_discovery, it_readers, idv_overprivileged;
            GRANT CONNECT ON DATABASE it_other TO idv_discovery;
            \\connect it_app
            CREATE SCHEMA ledger AUTHORIZATION it_owner;
            CREATE SCHEMA hidden AUTHORIZATION it_owner;
            SET ROLE it_owner;
            CREATE TABLE ledger.entries (id int PRIMARY KEY, amount numeric, note text);
            CREATE TABLE ledger.vault (id int);
            CREATE TABLE ledger.untouched (id int);
            CREATE VIEW ledger.v_entries AS SELECT id FROM ledger.entries;
            CREATE SEQUENCE ledger.seq1;
            CREATE TABLE hidden.secrets (value text);
            INSERT INTO hidden.secrets VALUES ('idv-it-canary-row');
            INSERT INTO ledger.entries VALUES (1, 10, 'idv-it-canary-row');
            GRANT USAGE ON SCHEMA ledger TO it_readers;
            GRANT SELECT ON ledger.entries TO it_readers WITH GRANT OPTION;
            GRANT SELECT (id), UPDATE (note) ON ledger.entries TO it_bob;
            GRANT SELECT ON ledger.v_entries TO PUBLIC;
            REVOKE ALL ON ledger.vault FROM it_owner;
            ALTER TABLE ledger.entries ENABLE ROW LEVEL SECURITY;
            ALTER TABLE ledger.entries FORCE ROW LEVEL SECURITY;
            CREATE POLICY p_read ON ledger.entries FOR SELECT TO it_readers USING (note <> 'idv-it-canary-policy');
            CREATE POLICY p_all ON ledger.entries AS RESTRICTIVE USING (true) WITH CHECK (amount > 0);
            CREATE POLICY p_twice ON ledger.entries FOR DELETE TO it_readers, it_bob, it_readers USING (false);
            GRANT SELECT ON ledger.entries TO it_readers WITH GRANT OPTION;
            ALTER DEFAULT PRIVILEGES IN SCHEMA ledger GRANT SELECT ON TABLES TO it_readers;
            ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
            CREATE FUNCTION ledger.f() RETURNS text LANGUAGE sql AS $$ SELECT 'idv-it-canary-function' $$;
            RESET ROLE;
            SET ROLE it_readers;
            GRANT SELECT ON ledger.entries TO it_alice;
            RESET ROLE;
            """;

    PostgresTarget target;

    @BeforeAll
    void start() {
        target = new PostgresTarget();
        target.superuser(FIXTURE);
    }

    @AfterAll
    void stop() {
        if (target != null) {
            target.close();
        }
    }

    // --- Helpers --------------------------------------------------------------------------------

    record Run(DiscoveryResult result, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {

        Optional<ObjectObservation> object(String type, String field, String value) {
            return objects.stream().filter(o -> o.object().type().value().equals(type)
                    && value.equals(o.facts().values().get(field))).findFirst();
        }

        ObjectObservation role(String name) {
            return object("pg.role", "name", name).orElseThrow(() -> new AssertionError("role " + name));
        }

        ObjectObservation relation(String name) {
            return object("pg.relation", "name", name).orElseThrow(() -> new AssertionError("relation " + name));
        }

        String id(ObjectObservation o) {
            return o.object().nativeId().value();
        }

        /** The targets of relationships of {@code type} from {@code from}. */
        List<String> targets(String type, String from) {
            return relationships.stream().filter(r -> r.type().value().equals(type) && r.from().nativeId().value().equals(from))
                    .map(r -> r.to().nativeId().value()).toList();
        }

        /** The sources of relationships of {@code type} to {@code to}. */
        List<String> sources(String type, String to) {
            return relationships.stream().filter(r -> r.type().value().equals(type) && r.to().nativeId().value().equals(to))
                    .map(r -> r.from().nativeId().value()).toList();
        }

        /** ACL entries on an object (by its native id) as "grantee/grantor -> privileges [grantable]" with role names. */
        Set<String> acl(String objectId) {
            Set<String> out = new TreeSet<>();
            for (String entry : sources("pg.acl-on", objectId)) {
                ObjectObservation e = objects.stream().filter(o -> o.object().nativeId().value().equals(entry)).findFirst().orElseThrow();
                List<String> grantee = targets("pg.acl-grantee", entry);
                String granteeName = grantee.isEmpty() ? "PUBLIC" : name(grantee.get(0));
                String column = Optional.ofNullable(e.facts().values().get("column")).map(c -> "(" + c + ")").orElse("");
                out.add(granteeName + column + "/" + name(targets("pg.acl-grantor", entry).get(0)) + " -> "
                        + e.facts().values().get("privileges")
                        + Optional.ofNullable(e.facts().values().get("grantable")).map(g -> " [" + g + "]").orElse(""));
            }
            return out;
        }

        String name(String roleOid) {
            return objects.stream().filter(o -> o.object().type().value().equals("pg.role") && id(o).equals(roleOid))
                    .map(o -> o.facts().values().get("name")).findFirst().orElse("?" + roleOid);
        }

        Coverage coverage(Partition p, ObservedType t) {
            return result.coverage().stream().filter(c -> c.partition().equals(p) && c.type().equals(t)).findFirst().orElseThrow();
        }

        Set<String> keys() {
            Set<String> out = new TreeSet<>();
            objects.forEach(o -> out.add(o.object().type() + " " + id(o) + " " + o.facts().values()));
            relationships.forEach(r -> out.add(r.key()));
            return out;
        }
    }

    Run run(PostgresqlConnector connector) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(120)),
                new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                        relationships.add(r);
                    }
                });
        // One batch refuses the whole discovery if anything is in it twice, however the source came to say it twice.
        assertThat(objects).extracting(ObjectObservation::object).doesNotHaveDuplicates();
        assertThat(relationships).extracting(RelationshipObservation::key).doesNotHaveDuplicates();
        return new Run(result, objects, relationships);
    }

    PostgresqlConnector connector(String databases, String schemas, Map<String, String> extra, String role) throws ConnectorException {
        ConnectorConfiguration configuration = target.configuration(databases, schemas, extra);
        return new PostgresqlConnector(configuration, Clock.systemUTC(), target.connections(configuration, role));
    }

    PostgresqlConnector standard() throws ConnectorException {
        return connector("it_app,it_other", "it_app.ledger", Map.of(), PostgresTarget.DISCOVERY);
    }

    static String sqlState(Connection c, String sql) {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
            return "accepted";
        } catch (SQLException e) {
            return e.getSQLState();
        }
    }

    // --- Tests ----------------------------------------------------------------------------------

    @Test
    @Order(1)
    @DisplayName("SPI conformance against the real target, and a complete, point-in-time first run with the pinned identity")
    void conformanceAndFirstRun() throws ConnectorException {
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        assertThat(ConnectorConformance.check(standard(), configuration)).isEmpty();
        Run run = run(standard());
        assertThat(run.result().coverage()).allSatisfy(c -> {
            assertThat(c.status()).as(c.partition() + " " + c.type()).isEqualTo(CoverageStatus.COMPLETE);
            assertThat(c.consistency()).isEqualTo(ConsistencyClass.POINT_IN_TIME);
        });
        assertThat(run.result().problems()).isEmpty();
        assertThat(standard().boundary().partitionNames()).extracting(Partition::value)
                .containsExactly("cluster", "database:it_app", "database:it_other", "schema:it_app.ledger");
        String app = run.object("pg.database", "name", "it_app").map(run::id).orElseThrow();
        String other = run.object("pg.database", "name", "it_other").map(run::id).orElseThrow();
        assertThat(run.result().sourceIdentity()).hasValueSatisfying(id -> assertThat(id).matches("[0-9]{1,20}:" + app + "\\." + other));
        assertThat(run.result().sourceVersion()).hasValueSatisfying(v -> assertThat(v).startsWith("server=18").contains("it_app=xmin:"));
        // Never another database's local objects: it_outside is a name in the shared catalog, nothing more.
        assertThat(run.objects()).noneMatch(o -> "it_outside".equals(o.facts().values().get("database")));
    }

    @Test
    @Order(2)
    @DisplayName("Roles, attributes and memberships with ADMIN, INHERIT and SET options and their grantor")
    void rolesAndMemberships() throws ConnectorException {
        Run run = run(standard());
        assertThat(run.role("it_admin").facts().values()).containsEntry("superuser", "true").containsEntry("can_login", "false");
        assertThat(run.role("it_rls").facts().values()).containsEntry("bypass_rls", "true").containsEntry("superuser", "false");
        assertThat(run.role("it_alice").facts().values()).containsEntry("valid_until", "2030-01-01T00:00:00Z");
        assertThat(run.role("pg_read_all_data").facts().values()).containsEntry("predefined", "true");
        assertThat(run.role("it_bob").facts().values()).containsEntry("predefined", "false").doesNotContainKey("valid_until");

        record Edge(String member, String role, String grantor, Map<String, String> options) {
        }
        List<Edge> edges = new ArrayList<>();
        for (ObjectObservation m : run.objects().stream().filter(o -> o.object().type().value().equals("pg.membership")).toList()) {
            String id = run.id(m);
            edges.add(new Edge(run.name(run.targets("pg.member", id).get(0)), run.name(run.targets("pg.granted-role", id).get(0)),
                    run.name(run.targets("pg.granted-by", id).get(0)), m.facts().values()));
        }
        assertThat(edges).contains(
                new Edge("it_writers", "it_readers", "postgres", Map.of("admin_option", "true", "inherit_option", "true", "set_option", "true")),
                new Edge("it_alice", "it_writers", "postgres", Map.of("admin_option", "false", "inherit_option", "false", "set_option", "false")),
                new Edge("it_bob", "it_readers", "it_owner", Map.of("admin_option", "false", "inherit_option", "true", "set_option", "true")),
                new Edge("idv_overprivileged", "pg_read_all_data", "postgres",
                        Map.of("admin_option", "false", "inherit_option", "true", "set_option", "true")));
        // Membership is reported as granted: it_alice is never shown as a member of it_readers.
        assertThat(edges).noneMatch(e -> e.member().equals("it_alice") && e.role().equals("it_readers"));
        assertThat(run.relationships()).filteredOn(r -> r.type().value().startsWith("pg.")).allMatch(r -> r.uncertainties().isEmpty());
    }

    @Test
    @Order(3)
    @DisplayName("Ownership, explicit ACLs, column privileges, PUBLIC, grant options, NULL vs empty ACLs, default privileges")
    void privileges() throws ConnectorException {
        Run run = run(standard());
        String app = run.object("pg.database", "name", "it_app").map(run::id).orElseThrow();
        assertThat(run.targets("pg.owned-by", app)).containsExactly(run.id(run.role("it_owner")));
        assertThat(run.object("pg.database", "name", "it_app").orElseThrow().facts().values()).containsEntry("acl_state", "explicit");
        assertThat(run.acl(app)).contains("idv_discovery/it_owner -> CONNECT", "it_readers/it_owner -> CONNECT")
                .noneMatch(e -> e.startsWith("PUBLIC"));

        ObjectObservation entries = run.relation("entries");
        assertThat(entries.facts().values()).containsEntry("kind", "table").containsEntry("row_security", "true")
                .containsEntry("force_row_security", "true").containsEntry("acl_state", "explicit").containsEntry("schema", "ledger");
        assertThat(run.targets("pg.owned-by", run.id(entries))).containsExactly(run.id(run.role("it_owner")));
        assertThat(run.acl(run.id(entries))).contains(
                "it_readers/it_owner -> SELECT [SELECT]",
                "it_alice/it_readers -> SELECT",
                "it_owner/it_owner -> DELETE,INSERT,MAINTAIN,REFERENCES,SELECT,TRIGGER,TRUNCATE,UPDATE");
        // Column privileges are entries of their own, linked to the relation.
        assertThat(run.acl(run.id(entries))).contains("it_bob(id)/it_owner -> SELECT", "it_bob(note)/it_owner -> UPDATE");
        assertThat(run.acl(run.id(run.relation("v_entries")))).contains("PUBLIC/it_owner -> SELECT");
        assertThat(run.relation("v_entries").facts().values()).containsEntry("kind", "view");
        assertThat(run.relation("seq1").facts().values()).containsEntry("kind", "sequence").containsEntry("acl_state", "default");
        // NULL ACL (built-in defaults, nothing materialized) versus an empty one (no privilege, not even the owner's).
        assertThat(run.relation("untouched").facts().values()).containsEntry("acl_state", "default");
        assertThat(run.acl(run.id(run.relation("untouched")))).isEmpty();
        assertThat(run.relation("vault").facts().values()).containsEntry("acl_state", "empty");
        assertThat(run.acl(run.id(run.relation("vault")))).isEmpty();
        // Schemas of the database partition, including those not covered by a schema partition.
        assertThat(run.objects()).filteredOn(o -> o.object().type().value().equals("pg.schema"))
                .extracting(o -> o.facts().values().get("database") + "." + o.facts().values().get("name"))
                .contains("it_app.ledger", "it_app.hidden", "it_app.public", "it_other.public");
        String ledger = run.objects().stream().filter(o -> o.object().type().value().equals("pg.schema")
                && "ledger".equals(o.facts().values().get("name"))).map(run::id).findFirst().orElseThrow();
        assertThat(run.acl(ledger)).contains("it_readers/it_owner -> USAGE");
        // Nothing of the uncovered schema "hidden" beyond its name.
        assertThat(run.objects()).noneMatch(o -> "hidden".equals(o.facts().values().get("schema")));
        // Default privileges: kept as such, never confused with existing grants.
        List<ObjectObservation> defaults = run.objects().stream().filter(o -> o.object().type().value().equals("pg.default-acl")).toList();
        assertThat(defaults).extracting(o -> o.facts().values().get("object_type") + "@" + o.facts().values().getOrDefault("schema", "*"))
                .containsExactlyInAnyOrder("tables@ledger", "functions@*");
        for (ObjectObservation d : defaults) {
            assertThat(run.targets("pg.default-for-role", run.id(d))).containsExactly(run.id(run.role("it_owner")));
        }
        ObjectObservation tables = defaults.stream().filter(d -> d.facts().values().get("object_type").equals("tables")).findFirst().orElseThrow();
        assertThat(run.acl(run.id(tables))).containsExactly("it_readers/it_owner -> SELECT");
    }

    @Test
    @Order(4)
    @DisplayName("Row-level security policies are metadata only: command, permissive, roles, never the expressions")
    void policiesAndCanaries() throws ConnectorException {
        Run run = run(standard());
        ObjectObservation read = run.object("pg.policy", "name", "p_read").orElseThrow();
        assertThat(read.facts().values()).containsEntry("command", "select").containsEntry("permissive", "true")
                .containsEntry("applies_to_public", "false").containsEntry("role_count", "1").containsEntry("has_using", "true")
                .containsEntry("has_with_check", "false").containsEntry("relation", "entries");
        assertThat(run.targets("pg.policy-role", run.id(read))).containsExactly(run.id(run.role("it_readers")));
        assertThat(run.targets("pg.policy-on", run.id(read))).containsExactly(run.id(run.relation("entries")));
        ObjectObservation all = run.object("pg.policy", "name", "p_all").orElseThrow();
        assertThat(all.facts().values()).containsEntry("command", "all").containsEntry("permissive", "false")
                .containsEntry("applies_to_public", "true").containsEntry("role_count", "0").containsEntry("has_with_check", "true");
        assertThat(run.targets("pg.policy-role", run.id(all))).isEmpty();
        ObjectObservation twice = run.object("pg.policy", "name", "p_twice").orElseThrow();
        assertThat(twice.facts().values()).as("a role that is named twice is one role").containsEntry("role_count", "2").containsEntry("applies_to_public", "false");
        assertThat(run.targets("pg.policy-role", run.id(twice))).containsExactlyInAnyOrder(run.id(run.role("it_readers")), run.id(run.role("it_bob")));
        // No row, function body or policy expression is carried anywhere.
        String everything = run.objects().stream().map(o -> o.facts().values() + " " + o.locator()).collect(Collectors.joining("\n"))
                + run.relationships().stream().map(r -> r.locator().value()).collect(Collectors.joining("\n"));
        for (String canary : CANARIES) {
            assertThat(everything).doesNotContain(canary);
        }
        assertThat(everything).doesNotContain("note <>").doesNotContain("amount > 0");
    }

    @Test
    @Order(5)
    @DisplayName("Repeated runs without change observe the same objects, facts and relationships")
    void repeatedRunsAreStable() throws ConnectorException {
        assertThat(run(standard()).keys()).isEqualTo(run(standard()).keys());
    }

    @Test
    @Order(6)
    @DisplayName("Catalog reads share the transaction's snapshot: a role created meanwhile is not seen")
    void catalogReadsShareOneSnapshot() throws Exception {
        PostgresqlConnector.Connections connections = target.connections(target.configuration("it_app", null, Map.of()),
                PostgresTarget.DISCOVERY);
        try (Connection c = connections.open("it_app")) {
            c.setAutoCommit(false);
            try (Statement s = c.createStatement()) {
                s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                long before = count(s, "SELECT count(*) FROM pg_catalog.pg_roles");
                long members = count(s, "SELECT count(*) FROM pg_catalog.pg_auth_members");
                target.superuser("CREATE ROLE it_late; GRANT it_readers TO it_late;");
                assertThat(count(s, "SELECT count(*) FROM pg_catalog.pg_roles")).isEqualTo(before);
                assertThat(count(s, "SELECT count(*) FROM pg_catalog.pg_auth_members")).isEqualTo(members);
            }
            c.rollback();
            try (Statement s = c.createStatement()) {
                assertThat(count(s, "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'it_late'")).isEqualTo(1);
            }
            c.rollback();
        } finally {
            target.superuser("DROP ROLE it_late;");
        }
    }

    private static long count(Statement s, String sql) throws SQLException {
        try (ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getLong(1);
        }
    }

    @Test
    @Order(7)
    @DisplayName("Membership and privilege changes; a dropped and recreated table is a new object (new OID)")
    void changesAndRecreation() throws ConnectorException {
        Run before = run(standard());
        String oldVault = before.id(before.relation("vault"));
        String bobReaders = before.objects().stream().filter(o -> o.object().type().value().equals("pg.membership"))
                .map(before::id).filter(id -> before.name(before.targets("pg.member", id).get(0)).equals("it_bob")).findFirst().orElseThrow();
        // Since PostgreSQL 16 a REVOKE removes only the grants of the revoking role: the membership
        // it_owner granted survives the superuser's plain REVOKE, and discovery keeps reporting it.
        target.superuser("REVOKE it_readers FROM it_bob;");
        Run halfway = run(standard());
        assertThat(halfway.objects()).anyMatch(o -> halfway.id(o).equals(bobReaders));
        target.superuser("""
                REVOKE it_readers FROM it_bob GRANTED BY it_owner;
                \\connect it_app
                SET ROLE it_owner;
                DROP TABLE ledger.vault;
                CREATE TABLE ledger.vault (id int);
                GRANT INSERT ON ledger.untouched TO it_bob;
                RESET ROLE;
                """);
        Run after = run(standard());
        String newVault = after.id(after.relation("vault"));
        assertThat(newVault).isNotEqualTo(oldVault);
        assertThat(after.objects()).noneMatch(o -> after.id(o).equals(oldVault));
        // The schema's default privileges were applied when the new table was created: an explicit ACL.
        assertThat(after.relation("vault").facts().values()).containsEntry("acl_state", "explicit");
        assertThat(after.acl(newVault)).contains("it_readers/it_owner -> SELECT");
        assertThat(after.objects()).noneMatch(o -> after.id(o).equals(bobReaders));
        assertThat(after.acl(after.id(after.relation("untouched"))))
                .contains("it_bob/it_owner -> INSERT", "it_owner/it_owner -> DELETE,INSERT,MAINTAIN,REFERENCES,SELECT,TRIGGER,TRUNCATE,UPDATE");
        assertThat(after.relation("untouched").facts().values()).containsEntry("acl_state", "explicit");
        // The OID of the database is part of the native id of everything local to it.
        String app = after.object("pg.database", "name", "it_app").map(after::id).orElseThrow();
        assertThat(newVault).startsWith(app + ".");
    }

    @Test
    @Order(8)
    @DisplayName("Boundaries: a schema partition fewer is another boundary; a missing schema fails its partition only")
    void boundaries() throws ConnectorException {
        PostgresqlConnector narrow = connector("it_app,it_other", "", Map.of(), PostgresTarget.DISCOVERY);
        assertThat(narrow.boundary()).isNotEqualTo(standard().boundary());
        assertThat(narrow.boundary().partitionNames()).extracting(Partition::value)
                .containsExactly("cluster", "database:it_app", "database:it_other");
        assertThat(run(narrow).objects()).noneMatch(o -> o.object().type().value().equals("pg.relation"));

        Run missing = run(connector("it_app,it_other", "it_app.ledger,it_app.nope", Map.of(), PostgresTarget.DISCOVERY));
        Partition nope = Partition.schema("it_app", "nope");
        assertThat(missing.result().coverage()).filteredOn(c -> c.partition().equals(nope))
                .allMatch(c -> c.status() == CoverageStatus.FAILED);
        assertThat(missing.result().coverage()).filteredOn(c -> !c.partition().equals(nope))
                .allMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(missing.result().problems()).anyMatch(p -> p.code().equals("postgresql.schema-not-found")
                && p.errorClass() == ErrorClass.CONFIGURATION);

        assertThatThrownBy(() -> connector("it_app,It_Other", null, Map.of(), PostgresTarget.DISCOVERY))
                .isInstanceOf(ConnectorException.class).hasMessageContaining("setting.invalid-databases");
        assertThatThrownBy(() -> connector("it_app", "it_other.public", Map.of(), PostgresTarget.DISCOVERY))
                .isInstanceOf(ConnectorException.class).hasMessageContaining("setting.invalid-schemas");
        assertThatThrownBy(() -> run(connector("it_app,it_missing", null, Map.of(), PostgresTarget.DISCOVERY)))
                .isInstanceOf(ConnectorException.class);
    }

    @Test
    @Order(9)
    @DisplayName("Limits: more rows than max-objects make the entry partial, never silently complete")
    void limits() throws ConnectorException {
        Run run = run(connector("it_app", null, Map.of("max-objects", "3"), PostgresTarget.DISCOVERY));
        assertThat(run.coverage(Partition.CLUSTER, PostgresqlConnector.ROLE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(run.coverage(Partition.CLUSTER, PostgresqlConnector.ROLE).observed()).isEqualTo(3);
        assertThat(run.result().problems()).anyMatch(p -> p.code().equals("postgresql.limit-reached"));
    }

    @Test
    @Order(10)
    @DisplayName("The target refuses the discovery identity every write, every data read and every credential or file read")
    void targetSideDenials() throws SQLException {
        try (Connection c = target.writableConnection(PostgresTarget.DISCOVERY, "it_app")) {
            c.setAutoCommit(true);
            assertThat(sqlState(c, "SHOW transaction_read_only")).isEqualTo("accepted");
            Map<String, String> denied = new java.util.LinkedHashMap<>();
            denied.put("SELECT * FROM ledger.entries", "42501");
            denied.put("SELECT * FROM hidden.secrets", "42501");
            denied.put("SELECT * FROM ledger.v_entries", "42501");
            denied.put("INSERT INTO ledger.entries VALUES (2, 1, 'x')", "42501");
            denied.put("CREATE TABLE ledger.x (id int)", "42501");
            denied.put("CREATE TABLE public.x (id int)", "42501");
            denied.put("CREATE TEMP TABLE x (id int)", "42501");
            denied.put("CREATE SCHEMA x", "42501");
            denied.put("SELECT ledger.f()", "42501");
            denied.put("SELECT rolpassword FROM pg_authid", "42501");
            denied.put("SELECT pg_read_file('postgresql.conf')", "42501");
            denied.put("SELECT current_setting('data_directory')", "42501");
            denied.put("COPY (SELECT 1) TO PROGRAM 'true'", "42501");
            denied.put("ALTER ROLE idv_discovery CREATEDB", "42501");
            denied.put("ALTER ROLE it_bob PASSWORD 'idv-it-not-a-secret'", "42501");
            denied.put("GRANT it_readers TO idv_discovery", "42501");
            denied.put("SET ROLE it_readers", "42501");
            denied.put("ALTER TABLE ledger.entries DISABLE ROW LEVEL SECURITY", "42501");
            denied.put("DROP POLICY p_read ON ledger.entries", "42501");
            denied.put("GRANT SELECT ON ledger.entries TO idv_discovery", "42501");
            denied.forEach((sql, state) -> assertThat(sqlState(c, sql)).as(sql).isEqualTo(state));
            // Other sessions' statements are hidden from it.
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                    "SELECT count(*) FILTER (WHERE query <> '<insufficient privilege>') FROM pg_stat_activity WHERE usename <> current_user")) {
                r.next();
                assertThat(r.getLong(1)).isZero();
            }
        }
        // A database it has no CONNECT privilege on, and one where pg_hba admits nothing.
        assertThatThrownBy(() -> target.writableConnection(PostgresTarget.DISCOVERY, "it_outside").close())
                .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
        // Without the client certificate, a password does not log the role in (pg_hba: cert only).
        assertThatThrownBy(() -> target.passwordConnection(PostgresTarget.DISCOVERY, "anything", "it_app").close())
                .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).startsWith("28"));
    }

    @Test
    @Order(11)
    @DisplayName("Residual: the identity may change its own password, which pg_hba never accepts as a login")
    void ownPasswordChangeIsHarmless() throws SQLException {
        try (Connection c = target.writableConnection(PostgresTarget.DISCOVERY, "it_app")) {
            assertThat(sqlState(c, "ALTER ROLE idv_discovery PASSWORD 'idv-it-own-password'")).isEqualTo("accepted");
        }
        assertThatThrownBy(() -> target.passwordConnection(PostgresTarget.DISCOVERY, "idv-it-own-password", "it_app").close())
                .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).startsWith("28"));
        target.superuser("ALTER ROLE idv_discovery PASSWORD NULL;");
    }

    @Test
    @Order(12)
    @DisplayName("An over-privileged identity is refused before anything is read")
    void overPrivilegedIdentityIsRefused() {
        assertThatThrownBy(() -> run(connector("it_app", null, Map.of(), PostgresTarget.OVERPRIVILEGED)))
                .isInstanceOfSatisfying(ConnectorException.class, e -> {
                    assertThat(e.code()).isEqualTo("postgresql.over-privileged-identity");
                    assertThat(e.errorClass()).isEqualTo(ErrorClass.CONFIGURATION);
                });
    }

    @Test
    @Order(13)
    @DisplayName("A pinned system identifier that differs stops the run; an untrusted server certificate fails TLS")
    void wrongClusterAndTls() throws Exception {
        assertThatThrownBy(() -> run(connector("it_app", null, Map.of("system-identifier", "1"), PostgresTarget.DISCOVERY)))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo("postgresql.cluster-mismatch"));
        // A trust anchor that did not issue the server's certificate: the handshake fails, nothing is read.
        String notTheCa = target.clients.get(PostgresTarget.DISCOVERY)[0].toAbsolutePath().toString();
        assertThatThrownBy(() -> run(connector("it_app", null, Map.of("ca-file", notTheCa), PostgresTarget.DISCOVERY)))
                .isInstanceOfSatisfying(ConnectorException.class, e -> {
                    assertThat(e.code()).isEqualTo("postgresql.tls-failed");
                    assertThat(e.errorClass()).isEqualTo(ErrorClass.AUTHENTICATION);
                });
    }

    @Test
    @Order(14)
    @DisplayName("A database the identity may no longer connect to fails its partitions only; the run is partial, the identity intact")
    void databaseAccessFailure() throws ConnectorException {
        String identity = run(standard()).result().sourceIdentity().orElseThrow();
        target.superuser("REVOKE CONNECT ON DATABASE it_other FROM idv_discovery;");
        try {
            Run run = run(standard());
            assertThat(run.result().sourceIdentity()).contains(identity);
            assertThat(run.result().coverage()).filteredOn(c -> c.partition().equals(Partition.database("it_other")))
                    .allMatch(c -> c.status() == CoverageStatus.FAILED);
            assertThat(run.result().coverage()).filteredOn(c -> !c.partition().equals(Partition.database("it_other")))
                    .allMatch(c -> c.status() == CoverageStatus.COMPLETE);
            assertThat(run.result().problems()).anyMatch(p -> p.errorClass() == ErrorClass.AUTHORIZATION
                    && p.code().equals("postgresql.permission-denied"));
            assertThat(run.objects()).noneMatch(o -> "it_other".equals(o.facts().values().get("database")));
            assertThat(run.relationships()).allMatch(r -> !r.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        } finally {
            target.superuser("GRANT CONNECT ON DATABASE it_other TO idv_discovery;");
        }
    }

    @Test
    @Order(15)
    @DisplayName("Every connection must reach the same cluster: a later database served by another cluster fails the run")
    void everyConnectionReachesTheSameCluster() throws ConnectorException {
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        PostgresqlConnector.Connections real = target.connections(configuration, PostgresTarget.DISCOVERY);
        // Simulates another cluster behind the same name for the second database only (a failover, a DNS
        // change or a proxy between two connections): its system identifier differs, nothing else does.
        PostgresqlConnector.Connections switched = db -> db.equals("it_other")
                ? rewriting(real.open(db), "FROM pg_catalog.pg_control_system()",
                        "FROM (VALUES (1234567890123456789::bigint)) AS other(system_identifier)")
                : real.open(db);
        assertThatThrownBy(() -> run(new PostgresqlConnector(configuration, Clock.systemUTC(), switched)))
                .isInstanceOfSatisfying(ConnectorException.class, e -> {
                    assertThat(e.code()).isEqualTo("postgresql.cluster-changed");
                    assertThat(e.errorClass()).isEqualTo(ErrorClass.INVALID_SOURCE_DATA);
                });
        // The same connections without the switch: the run completes.
        assertThat(run(new PostgresqlConnector(configuration, Clock.systemUTC(), real)).result().sourceIdentity()).isPresent();
    }

    /** A connection whose queries have {@code from} replaced by {@code to} (every other query is unchanged). */
    private static Connection rewriting(Connection connection, String from, String to) {
        return (Connection) java.lang.reflect.Proxy.newProxyInstance(Connection.class.getClassLoader(), new Class<?>[] {Connection.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("prepareStatement") && args != null && args[0] instanceof String sql) {
                        args = args.clone();
                        args[0] = sql.replace(from, to);
                    }
                    Object result = invoke(connection, method, args);
                    if (method.getName().equals("createStatement") && result instanceof Statement statement) {
                        return java.lang.reflect.Proxy.newProxyInstance(Statement.class.getClassLoader(), new Class<?>[] {Statement.class},
                                (p, m, a) -> {
                                    if (m.getName().equals("executeQuery") && a != null && a[0] instanceof String sql) {
                                        a = new Object[] {sql.replace(from, to)};
                                    }
                                    return invoke(statement, m, a);
                                });
                    }
                    return result;
                });
    }

    private static Object invoke(Object target, java.lang.reflect.Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    @Test
    @Order(16)
    @DisplayName("A role reference resolves only against the run's cluster snapshot AND its own database's snapshot")
    void roleReferencesAcrossSnapshots() throws ConnectorException {
        // Evidence of the classification; it also holds without the same-snapshot check, because PostgreSQL
        // does not let a role referenced by a database disappear (the check is defensive).
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        PostgresqlConnector.Connections real = target.connections(configuration, PostgresTarget.DISCOVERY);
        // After the first database's snapshot (where the cluster partition is read) and before the
        // second's: a new role, granted a privilege in the second database.
        PostgresqlConnector.Connections interleaved = db -> {
            if (db.equals("it_other")) {
                target.superuser("CREATE ROLE it_between;\n\\connect it_other\nGRANT USAGE ON SCHEMA public TO it_between;\n");
            }
            return real.open(db);
        };
        try {
            Run run = run(new PostgresqlConnector(configuration, Clock.systemUTC(), interleaved));
            String between = target.superuser("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'it_between';");
            // The role is not in the cluster partition's snapshot: not observed in this run.
            assertThat(run.objects()).noneMatch(o -> o.object().type().value().equals("pg.role") && run.id(o).equals(between));
            // The grant is recorded as the second database's catalog holds it (native OID), unresolved.
            List<RelationshipObservation> toBetween = run.relationships().stream()
                    .filter(r -> r.to().nativeId().value().equals(between)).toList();
            assertThat(toBetween).isNotEmpty().allMatch(r -> r.type().value().equals("pg.acl-grantee")
                    && r.partition().equals(Partition.database("it_other"))
                    && r.uncertainties().contains(Uncertainty.UNRESOLVED_REFERENCE));
            // Every other role reference of the second database resolves: those roles exist in both snapshots.
            assertThat(run.relationships()).filteredOn(r -> r.partition().equals(Partition.database("it_other"))
                    && !r.to().nativeId().value().equals(between) && r.to().type().value().equals("pg.role"))
                    .isNotEmpty().allMatch(r -> r.uncertainties().isEmpty());
            // Entries are still per-snapshot POINT_IN_TIME; nothing is marked as concurrently changed.
            assertThat(run.result().coverage()).allMatch(c -> c.consistency() == ConsistencyClass.POINT_IN_TIME);
        } finally {
            target.superuser("\\connect it_other\nREVOKE USAGE ON SCHEMA public FROM it_between;\nDROP ROLE it_between;\n");
        }
    }

    @Test
    @Order(17)
    @DisplayName("If the cluster partition fails, no role is observed: every role reference of the databases is unresolved")
    void roleReferencesWithoutTheClusterPartition() throws ConnectorException {
        ConnectorConfiguration configuration = target.configuration("it_app,it_other", "it_app.ledger", Map.of());
        PostgresqlConnector.Connections real = target.connections(configuration, PostgresTarget.DISCOVERY);
        // The membership query of the cluster partition fails (a missing catalog): that partition fails alone.
        PostgresqlConnector.Connections broken = db -> rewriting(real.open(db), "FROM pg_catalog.pg_auth_members m ORDER BY m.oid",
                "FROM pg_catalog.pg_auth_members_missing m ORDER BY m.oid");
        Run run = run(new PostgresqlConnector(configuration, Clock.systemUTC(), broken));
        assertThat(run.result().coverage()).filteredOn(c -> c.partition().equals(Partition.CLUSTER))
                .isNotEmpty().allMatch(c -> c.status() == CoverageStatus.FAILED);
        assertThat(run.result().coverage()).filteredOn(c -> !c.partition().equals(Partition.CLUSTER))
                .isNotEmpty().allMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(run.objects()).noneMatch(o -> o.object().type().value().equals("pg.role"));
        assertThat(run.relationships()).filteredOn(r -> r.to().type().value().equals("pg.role"))
                .isNotEmpty().allMatch(r -> r.uncertainties().contains(Uncertainty.UNRESOLVED_REFERENCE));
    }

    /** Names that a careless reader, or a trimming, folding or normalizing one, would take for another. As in {@code U&"..."}. */
    private static final List<String> LOOKALIKES = List.of("it_twin", "It_Twin", "it_twin ", " it_twin", "it_twin  ", "it  twin", "it twin",
            "it_twin\\200B", "it_t\\0456in", "it_tw\\00EDn", "it_twi\\0301n", "it_twin\\00A0", "\\202Eit_twin",
            "it\"\"twin", "it'twin", "it_twin; DROP ROLE it_bob", "it.twin", "it_twin\\\\", "it_twin=r/it_owner,public=r", " ");
    /** Names that the observation model refuses: said, and never shown as another name. */
    private static final List<String> REFUSED = List.of("it_twin\\0009", "it_twin\\000A", "it_twin\\007F");

    @Test
    @Order(19)
    @DisplayName("Hostile names of roles and tables: two different names stay two objects, exactly as written, each with its own grant")
    void hostileNames() throws ConnectorException {
        List<String> before = names(run(standard()));
        StringBuilder sql = new StringBuilder("\\connect it_app\n");
        for (String n : java.util.stream.Stream.concat(LOOKALIKES.stream(), REFUSED.stream()).toList()) {
            String name = "U&\"" + n + "\"";
            sql.append("CREATE ROLE ").append(name).append(";\nCREATE TABLE ledger.").append(name).append(" (id int);\nGRANT SELECT ON ledger.")
                    .append(name).append(" TO ").append(name).append(";\n");
        }
        target.superuser(sql.toString());
        Run run = run(standard());
        assertThat(run.result().problems()).extracting(p -> p.code()).containsOnly("postgresql.invalid-item");
        assertThat(run.coverage(new Partition("cluster"), PostgresqlConnector.ROLE).status()).as("absence proves nothing").isEqualTo(CoverageStatus.PARTIAL);
        assertThat(run.coverage(new Partition("schema:it_app.ledger"), PostgresqlConnector.RELATION).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(LOOKALIKES.stream().map(PostgresqlConnectorIT::asStored)).doesNotHaveDuplicates();
        List<String> added = new ArrayList<>(names(run));
        added.removeAll(before);
        assertThat(added).as("the readable ones, and nothing made of the others")
                .containsExactlyInAnyOrderElementsOf(LOOKALIKES.stream().map(PostgresqlConnectorIT::asStored).toList());
        Set<String> roles = new TreeSet<>();
        Set<String> tables = new TreeSet<>();
        for (String n : LOOKALIKES) {
            String name = asStored(n);
            ObjectObservation role = run.role(name);
            ObjectObservation table = run.relation(name);
            roles.add(run.id(role));
            tables.add(run.id(table));
            assertThat(run.acl(run.id(table))).as(n).contains(name + "/postgres -> SELECT");
            assertThat(run.acl(run.id(table)).stream().filter(e -> !e.startsWith("postgres/"))).as("nobody else: " + n).hasSize(1);
        }
        assertThat(roles).hasSameSizeAs(LOOKALIKES);
        assertThat(tables).hasSameSizeAs(LOOKALIKES);
        assertThat(run.role("it_bob")).as("a name is never a statement").isNotNull();
    }

    private static List<String> names(Run run) {
        return run.objects().stream().filter(o -> o.object().type().equals(PostgresqlConnector.ROLE)).map(o -> o.facts().values().get("name")).toList();
    }

    /** What {@code U&"name"} is in the catalog. */
    private static String asStored(String name) {
        return java.util.regex.Pattern.compile("\\\\([0-9A-F]{4})").matcher(name)
                .replaceAll(m -> java.util.regex.Matcher.quoteReplacement(Character.toString(Integer.parseInt(m.group(1), 16))))
                .replace("\\\\", "\\").replace("\"\"", "\"");
    }

    @Test
    @Order(18)
    @DisplayName("Role references resolve only against roles observed in the run and present in the same snapshot")
    void resolvableRoles() {
        assertThat(PostgresqlConnector.resolvable(null, Set.of(10L, 20L))).isEmpty();
        assertThat(PostgresqlConnector.resolvable(Set.of(10L, 20L), Set.of(20L, 30L))).containsExactly(20L);
    }
}
