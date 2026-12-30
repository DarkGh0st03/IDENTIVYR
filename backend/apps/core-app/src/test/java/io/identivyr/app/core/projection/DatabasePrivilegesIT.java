package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.BOUNDS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.guid;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Privileged;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.app.core.remediation.GovernanceFindings;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** G08, and the approved members of G04 (ADR-051 points 19 and 20), through the real store, projection and history. */
class DatabasePrivilegesIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String CLUSTER = "cluster";
    private static final String SHOP = "database:shop";
    private static final String SALES = "schema:shop.sales";
    private static final List<String> PRIVILEGED = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor");

    /** The enterprise of the other rules, with one PostgreSQL server listed in full. */
    static final class Server {

        final Enterprise x;
        final String pg = ProjectionLab.key("pg");
        final Map<String, Map<String, String>> roles = new LinkedHashMap<>();
        /** Partition, type and identifier to facts, and from the same key the relationships as {@code type target-type target}. */
        final Map<List<String>, Map<String, String>> items = new LinkedHashMap<>();
        final Map<List<String>, List<String>> links = new LinkedHashMap<>();
        final List<Object> memberships = new ArrayList<>();
        final List<Object> grants = new ArrayList<>();

        Server(Enterprise x) {
            this.x = x;
            x.lab.configure(pg, "pg-1", "postgresql", "sys-1",
                    ProjectionLab.grant(CLUSTER, List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"),
                            List.of("pg.granted-role", "pg.member", "pg.granted-by", "pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.acl-grantor")),
                    ProjectionLab.grant(SHOP, List.of("pg.schema", "pg.default-acl", "pg.acl-entry"), PRIVILEGED),
                    ProjectionLab.grant(SALES, List.of("pg.relation", "pg.acl-entry"), PRIVILEGED));
            role("10", "postgres").role("16384", "owner").role("16385", "ann").role("16386", "readers").role("16387", "bob");
            object(CLUSTER, "pg.database", "16400", "16384", "name", "shop", "acl_state", "explicit");
            object(SHOP, "pg.schema", "16400.2200", "16384", "database", "shop", "name", "sales", "acl_state", "explicit");
            object(SALES, "pg.relation", "16400.16500", "16384", "database", "shop", "schema", "sales", "name", "orders", "acl_state", "explicit");
        }

        /** What is granted, and approved to the letter. */
        Server asApproved() {
            membership("900", "readers", "ann", false, true, true);
            grant("database", "16386", "CONNECT", "");
            grant("schema", "16386", "USAGE", "");
            grant("relation", "16386", "SELECT,UPDATE", "SELECT");
            approveMembership("readers", "ann", false, true, true);
            approveGrant(Map.of("kind", "database", "name", "shop"), "readers", List.of("CONNECT"), List.of());
            approveGrant(Map.of("kind", "schema", "database", "shop", "name", "sales"), "readers", List.of("USAGE"), List.of());
            approveGrant(ORDERS, "readers", List.of("SELECT", "UPDATE"), List.of("SELECT"));
            return this;
        }

        static final Map<String, Object> ORDERS = Map.of("kind", "relation", "database", "shop", "schema", "sales", "name", "orders");

        Server role(String oid, String name) {
            roles.put(oid, Map.of("name", name, "can_login", "false", "predefined", "false"));
            return this;
        }

        private String oid(String role) {
            return roles.entrySet().stream().filter(r -> r.getValue().get("name").equals(role)).findFirst().orElseThrow().getKey();
        }

        Server object(String partition, String type, String id, String owner, String... facts) {
            List<String> key = List.of(partition, type, id);
            items.put(key, Enterprise.with(Map.of(), facts));
            links.put(key, new ArrayList<>(List.of("pg.owned-by pg.role " + owner)));
            return this;
        }

        List<String> membership(String id, String role, String member, boolean admin, boolean inherit, boolean set) {
            List<String> key = List.of(CLUSTER, "pg.membership", id);
            items.put(key, Map.of("admin_option", "" + admin, "inherit_option", "" + inherit, "set_option", "" + set));
            links.put(key, new ArrayList<>(List.of("pg.granted-role pg.role " + oid(role), "pg.member pg.role " + oid(member), "pg.granted-by pg.role 10")));
            return key;
        }

        /** @param grantee an oid, or {@code public} */
        List<String> grant(String kind, String grantee, String privileges, String grantable, String... facts) {
            String partition = kind.equals("database") ? CLUSTER : kind.equals("schema") || kind.equals("default") ? SHOP : SALES;
            String type = kind.equals("column") ? "pg.relation" : "pg." + (kind.equals("default") ? "default-acl" : kind);
            String on = kind.equals("database") ? "16400" : kind.equals("schema") ? "16400.2200" : kind.equals("default") ? "16400.1" : "16400.16500";
            List<String> key = List.of(partition, "pg.acl-entry", kind + ":" + on + "/" + grantee + "/16384");
            items.put(key, Enterprise.with(Enterprise.with(Map.of("object_kind", kind, "privileges", privileges, "grantee_public",
                    "" + grantee.equals("public")), "grantable", grantable.isEmpty() ? "-" : grantable), facts));
            List<String> to = new ArrayList<>(List.of("pg.acl-on " + type + " " + on, "pg.acl-grantor pg.role 16384"));
            if (!grantee.equals("public")) {
                to.add("pg.acl-grantee pg.role " + grantee);
            }
            links.put(key, to);
            return key;
        }

        /** Another owner of the table, as the server writes its list: each row now by the new owner, and one for all the old one had. */
        void newOwner(String oid) {
            links.get(List.of(SALES, "pg.relation", "16400.16500")).set(0, "pg.owned-by pg.role " + oid);
            for (List<String> key : List.copyOf(items.keySet())) {
                if (key.get(2).startsWith("relation:16400.16500/")) {
                    Map<String, String> facts = items.get(key);
                    List<String> to = new ArrayList<>(links.get(key));
                    remove(key);
                    String[] row = key.get(2).split("/");
                    if (!row[1].equals(oid) && !row[1].equals(row[2])) {
                        List<String> again = List.of(SALES, "pg.acl-entry", row[0] + "/" + row[1] + "/" + oid);
                        to.set(1, "pg.acl-grantor pg.role " + oid);
                        items.put(again, facts);
                        links.put(again, to);
                    }
                }
            }
            List<String> own = List.of(SALES, "pg.acl-entry", "relation:16400.16500/" + oid + "/" + oid);
            items.put(own, Map.of("object_kind", "relation", "privileges", "DELETE,INSERT,SELECT,UPDATE", "grantee_public", "false"));
            links.put(own, List.of("pg.acl-on pg.relation 16400.16500", "pg.acl-grantor pg.role " + oid, "pg.acl-grantee pg.role " + oid));
        }

        void remove(List<String> key) {
            items.remove(key);
            links.remove(key);
        }

        Server approveMembership(String role, String member, boolean admin, boolean inherit, boolean set) {
            memberships.add(Map.of("role", role, "member", member, "admin", admin, "inherit", inherit, "set", set));
            return this;
        }

        Server approveGrant(Map<String, Object> on, String grantee, List<String> privileges, List<String> grantable) {
            grants.add(Map.of("on", on, "grantee", grantee.isEmpty() ? Map.of("public", true) : Map.of("role", grantee), "privileges", privileges,
                    "grantable", grantable));
            return this;
        }

        Run run() {
            Run run = x.lab.run(pg);
            roles.forEach((oid, f) -> run.observed(CLUSTER, "pg.role", oid, f));
            items.forEach((k, f) -> run.observed(k.get(0), k.get(1), k.get(2), f));
            links.forEach((k, to) -> to.forEach(l -> {
                String[] p = l.split(" ");
                run.relationship(k.get(0), p[0], k.get(1), k.get(2), p[1], p[2]);
            }));
            return run;
        }

        Server read() {
            run().publish();
            x.lab.advance(Duration.ofMinutes(5));
            return this;
        }

        Server declare() {
            x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of()));
            x.desiredDatabaseServers = List.of(Map.of("source", pg, "memberships", List.copyOf(memberships), "grants", List.copyOf(grants)));
            return this;
        }

        Evaluation evaluate() {
            return declare().x.evaluate();
        }

        /** Every answer of G08 that is not that all is well, as {@code outcome object reason-codes}. */
        List<String> answers() {
            return evaluate().assessments().stream().filter(a -> a.rule() == Rule.G08 && a.outcome() != Outcome.COMPLIANT)
                    .map(a -> a.outcome() + " " + a.object().nativeId() + " " + a.reasons().stream().map(r -> r.code()).distinct().sorted()
                            .collect(Collectors.joining(","))).sorted().toList();
        }
    }

    private Server s;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void aServer() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation");
        s = new Server(new Enterprise(DB).discover()).asApproved();
    }

    private void evaluate() throws SQLException {
        s.declare();
        new GovernanceHistory(s.x.lab.dataSource).record(() -> s.x.evaluated(s.x.declarations(), BOUNDS));
        s.x.lab.advance(Duration.ofMinutes(1));
    }

    private void readAndEvaluate() throws SQLException {
        s.read();
        evaluate();
    }

    /** The last event of every finding, as {@code object change severity}. */
    private static List<String> findings() {
        return JSON.readTree(DB.superuser("SELECT coalesce(json_agg(object_id || ' ' || change || ' ' || severity ORDER BY object_id COLLATE \"C\"), '[]') "
                + "FROM identivyr.governance_finding")).valueStream().map(JsonNode::asString).toList();
    }

    private static JsonNode detail(String object) {
        return JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_finding WHERE object_id = '" + object + "'")).get("detail");
    }

    private static JsonNode evaluation() {
        return JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1"));
    }

    private static final String ROW = "relation:16400.16500/16387/16384";
    private static final String APPROVAL = "relation \"shop\".\"sales\".\"orders\" to \"readers\"";

    @Test
    @DisplayName("What is approved to the letter is no finding, and the control answers")
    void asApproved() {
        s.read();
        Evaluation e = s.evaluate();
        assertThat(e.findings()).isEmpty();
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G08).map(Assessment::outcome)).as("four rows and four approvals")
                .hasSize(8).containsOnly(Outcome.COMPLIANT);
        assertThat(s.x.assessment(e, Rule.G05, s.pg, "governance.control", "G08").outcome()).isEqualTo(Outcome.COMPLIANT);
        // The numbers of the rows are those of the projection.
        Assessment row = s.x.assessment(e, Rule.G08, s.pg, "pg.acl-entry", "relation:16400.16500/16386/16384");
        var stored = s.x.lab.object(s.pg, "pg.acl-entry", "relation:16400.16500/16386/16384").latestObservation();
        assertThat(row.evidence()).singleElement().satisfies(p -> {
            assertThat(p.observed().observationId()).isEqualTo(stored.observationId());
            assertThat(p.values()).containsEntry("privileges", "SELECT,UPDATE").containsEntry("grantable", "SELECT").containsEntry("grantor", "16384");
        });
    }

    @Test
    @DisplayName("A privilege nobody approved is a finding with its name, until it is approved or gone")
    void aPrivilegeTooMuch() throws SQLException {
        readAndEvaluate();
        assertThat(findings()).isEmpty();
        List<String> row = s.grant("relation", "16387", "INSERT,SELECT", "INSERT");
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " OPENED HIGH");
        assertThat(detail(ROW).toString()).isEqualTo("{\"kind\":\"database-grant-divergence\",\"problem\":\"NOT_APPROVED\","
                + "\"name\":\"relation \\\"shop\\\".\\\"sales\\\".\\\"orders\\\" to \\\"bob\\\"\","
                + "\"on\":{\"kind\":\"relation\",\"database\":\"shop\",\"schema\":\"sales\",\"name\":\"orders\"},"
                + "\"grantee\":{\"public\":false,\"role\":\"bob\"},\"observed\":{\"privileges\":[\"INSERT\",\"SELECT\"],\"grantable\":[\"INSERT\"]},\"approved\":null}");
        GovernanceReader reader = new GovernanceReader(s.x.lab.dataSource, Clock.systemUTC());
        assertThat(reader.findings(new Filter(Optional.of("G08"), Optional.empty(), State.OPEN, Optional.empty()), Optional.empty(), 200).findings())
                .singleElement().satisfies(f -> {
                    assertThat(f.get("name").toString()).contains("orders").contains("bob");
                    assertThat(f.get("namespace")).isNull();
                    assertThat(f.get("related")).isNull();
                });

        s.approveGrant(Server.ORDERS, "bob", List.of("SELECT"), List.of());
        evaluate();
        assertThat(findings()).containsExactly(ROW + " CHANGED HIGH");
        assertThat(detail(ROW).get("problem").asString() + detail(ROW).get("approved")).isEqualTo("MORE_THAN_APPROVED{\"privileges\":[\"SELECT\"],\"grantable\":[]}");
        s.grant("relation", "16387", "SELECT", "");
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " CLOSED_COMPLIANT HIGH");
        s.grants.removeLast();
        evaluate();
        assertThat(findings()).containsExactly(ROW + " OPENED HIGH");
        s.remove(row);
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " CLOSED_ABSENT HIGH");
    }

    @Test
    @DisplayName("A privilege nobody approved stays open when its grantee becomes the owner, and closes when somebody else does")
    void theGranteeBecomesTheOwner() throws SQLException {
        s.grant("relation", "16387", "SELECT", "");
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " OPENED HIGH");
        s.newOwner("16387");
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " NOT_VERIFIABLE HIGH");
        readAndEvaluate();
        assertThat(findings()).as("also at the next reading").containsExactly(ROW + " NOT_VERIFIABLE HIGH");
        s.newOwner("16384");
        readAndEvaluate();
        assertThat(findings()).containsExactly(ROW + " CLOSED_ABSENT HIGH");
    }

    @Test
    @DisplayName("A membership nobody approved, or that lets the member do more, is a finding")
    void aMembershipTooMuch() throws SQLException {
        List<String> row = s.membership("901", "owner", "bob", false, true, false);
        readAndEvaluate();
        assertThat(findings()).containsExactly("901 OPENED HIGH");
        assertThat(detail("901").toString()).isEqualTo("{\"kind\":\"database-membership-divergence\",\"problem\":\"NOT_APPROVED\","
                + "\"name\":\"\\\"owner\\\" to \\\"bob\\\"\",\"role\":\"owner\",\"member\":\"bob\","
                + "\"observed\":{\"admin\":false,\"inherit\":true,\"set\":false},\"approved\":null}");
        s.approveMembership("owner", "bob", false, true, false);
        evaluate();
        assertThat(findings()).containsExactly("901 CLOSED_COMPLIANT HIGH");
        s.items.put(row, Map.of("admin_option", "true", "inherit_option", "true", "set_option", "false"));
        readAndEvaluate();
        assertThat(findings()).containsExactly("901 OPENED HIGH");
        assertThat(detail("901").get("problem").asString() + detail("901").at("/observed/admin") + detail("901").at("/approved/admin"))
                .isEqualTo("MORE_THAN_APPROVEDtruefalse");
    }

    @Test
    @DisplayName("What was approved and is missing, or only in part there, is one finding over every reading, until it is there or withdrawn")
    void anApprovalNotHonoured() throws SQLException {
        readAndEvaluate();
        List<String> grant = List.of(SALES, "pg.acl-entry", "relation:16400.16500/16386/16384");
        List<String> membership = List.of(CLUSTER, "pg.membership", "900");
        s.remove(grant);
        s.remove(membership);
        readAndEvaluate();
        assertThat(findings()).containsExactly("\"readers\" to \"ann\" OPENED LOW", APPROVAL + " OPENED LOW");
        assertThat(detail(APPROVAL).toString()).isEqualTo("{\"kind\":\"approved-database-grant-missing\",\"problem\":\"MISSING\","
                + "\"name\":\"relation \\\"shop\\\".\\\"sales\\\".\\\"orders\\\" to \\\"readers\\\"\","
                + "\"on\":{\"kind\":\"relation\",\"database\":\"shop\",\"schema\":\"sales\",\"name\":\"orders\"},\"grantee\":{\"public\":false,\"role\":\"readers\"},"
                + "\"observed\":{\"privileges\":[],\"grantable\":[]},\"approved\":{\"privileges\":[\"SELECT\",\"UPDATE\"],\"grantable\":[\"SELECT\"]}}");
        assertThat(detail("\"readers\" to \"ann\"").toString()).isEqualTo("{\"kind\":\"approved-database-membership-missing\",\"problem\":\"MISSING\","
                + "\"name\":\"\\\"readers\\\" to \\\"ann\\\"\",\"role\":\"readers\",\"member\":\"ann\","
                + "\"observed\":{\"admin\":false,\"inherit\":false,\"set\":false},\"approved\":{\"admin\":false,\"inherit\":true,\"set\":true}}");
        readAndEvaluate();
        assertThat(findings()).containsExactly("\"readers\" to \"ann\" UNCHANGED LOW", APPROVAL + " UNCHANGED LOW");

        s.grant("relation", "16386", "SELECT", "SELECT");
        s.membership("950", "readers", "ann", false, true, true);
        readAndEvaluate();
        assertThat(findings()).as("the membership is back as another row").containsExactly("\"readers\" to \"ann\" CLOSED_COMPLIANT LOW", APPROVAL + " CHANGED LOW");
        assertThat(detail(APPROVAL).get("problem").asString() + detail(APPROVAL).get("observed")).isEqualTo("PARTIAL{\"privileges\":[\"SELECT\"],\"grantable\":[\"SELECT\"]}");

        s.grants.removeLast();
        s.remove(grant);
        readAndEvaluate();
        assertThat(findings()).containsExactly("\"readers\" to \"ann\" CLOSED_COMPLIANT LOW", APPROVAL + " CLOSED_ABSENT LOW");
        assertThat(DB.superuser("SELECT document FROM identivyr.governance_finding WHERE object_id LIKE 'relation %'"))
                .isEqualTo("{\"reasons\":[{\"code\":\"approval-withdrawn\",\"detail\":\"\"}],\"evidence\":[],\"coverage\":[]}");
    }

    @Test
    @DisplayName("What the server gives everybody on a database whose privileges nobody ever changed is there, and no longer once the list was written")
    void theDefaultOfTheServer() {
        s.remove(List.of(CLUSTER, "pg.acl-entry", "database:16400/16386/16384"));
        s.grants.removeFirst();
        s.approveGrant(Map.of("kind", "database", "name", "shop"), "", List.of("CONNECT", "TEMPORARY"), List.of());
        s.object(CLUSTER, "pg.database", "16400", "16384", "name", "shop", "acl_state", "default");
        s.read();
        assertThat(s.answers()).isEmpty();
        s.object(CLUSTER, "pg.database", "16400", "16384", "name", "shop", "acl_state", "empty");
        s.read();
        assertThat(s.answers()).containsExactly("VIOLATION database \"shop\" to public ");
    }

    @Test
    @DisplayName("Another owner, privileges for everybody and rows about columns or future objects are not taken for something else")
    void rowsOfOtherKinds() {
        s.grant("column", "16387", "SELECT", "", "column", "price", "column_number", "2");
        s.object(SHOP, "pg.default-acl", "16400.1", "16384", "database", "shop", "acl_state", "explicit");
        s.grant("default", "16387", "SELECT", "");
        s.grant("database", "public", "CONNECT,TEMPORARY", "");
        s.grant("relation", "16384", "DELETE,INSERT,SELECT", "");
        s.read();
        assertThat(s.answers()).containsExactly("NOT_APPLICABLE relation:16400.16500/16384/16384 owner-privilege");
        // The new owner is judged as the owner, and the old one no longer.
        s.links.get(List.of(SALES, "pg.relation", "16400.16500")).set(0, "pg.owned-by pg.role 16387");
        s.grant("schema", "public", "USAGE", "");
        s.read();
        assertThat(s.answers()).containsExactly("VIOLATION relation:16400.16500/16384/16384 ", "VIOLATION schema:16400.2200/public/16384 ");
    }

    @Test
    @DisplayName("A fact or a relationship that is missing, doubled or not what the connector writes decides nothing")
    void oddRows() {
        Map<String, Consumer<Server>> odd = new LinkedHashMap<>();
        List<String> grant = List.of(SALES, "pg.acl-entry", ROW);
        List<String> table = List.of(SALES, "pg.relation", "16400.16500");
        List<String> membership = List.of(CLUSTER, "pg.membership", "901");
        for (String fact : List.of("object_kind", "privileges", "grantee_public")) {
            odd.put(ROW + " no " + fact, x -> x.items.compute(grant, (k, f) -> Enterprise.with(f, fact, "-")));
        }
        odd.put(ROW + " grantable without privilege", x -> x.items.compute(grant, (k, f) -> Enterprise.with(f, "grantable", "DELETE")));
        odd.put(ROW + " no privilege in the list", x -> x.items.compute(grant, (k, f) -> Enterprise.with(f, "privileges", ",")));
        odd.put(ROW + " everybody and one role", x -> x.items.compute(grant, (k, f) -> Enterprise.with(f, "grantee_public", "true")));
        odd.put(ROW + " no grantee", x -> x.links.get(grant).removeIf(l -> l.startsWith("pg.acl-grantee")));
        odd.put(ROW + " two grantees", x -> x.links.get(grant).add("pg.acl-grantee pg.role 16385"));
        odd.put(ROW + " no object", x -> x.links.get(grant).removeIf(l -> l.startsWith("pg.acl-on")));
        odd.put(ROW + " unknown object", x -> x.links.get(grant).replaceAll(l -> l.replace("16400.16500", "16400.9")));
        for (String fact : List.of("name", "schema", "database", "acl_state")) {
            odd.put(ROW + " object without " + fact, x -> x.items.compute(table, (k, f) -> Enterprise.with(f, fact, "-")));
        }
        odd.put(ROW + " strange acl_state", x -> x.items.compute(table, (k, f) -> Enterprise.with(f, "acl_state", "maybe")));
        odd.put(ROW + " two owners", x -> x.links.get(table).add("pg.owned-by pg.role 10"));
        odd.put(ROW + " role without a name", x -> x.roles.put("16387", Map.of("can_login", "false")));
        for (String fact : List.of("admin_option", "inherit_option", "set_option")) {
            odd.put("901 no " + fact, x -> x.items.compute(membership, (k, f) -> Enterprise.with(f, fact, "-")));
        }
        odd.put("901 no member", x -> x.links.get(membership).removeIf(l -> l.startsWith("pg.member")));
        odd.put("901 two roles", x -> x.links.get(membership).add("pg.granted-role pg.role 16385"));
        odd.put("901 unknown role", x -> x.links.get(membership).replaceAll(l -> l.startsWith("pg.granted-role") ? "pg.granted-role pg.role 77" : l));
        odd.forEach((what, change) -> {
            Server o = new Server(s.x).asApproved();
            o.grant("relation", "16387", "INSERT", "");
            o.membership("901", "owner", "bob", false, true, true);
            change.accept(o);
            o.read();
            String id = what.substring(0, what.indexOf(' '));
            Assessment a = o.evaluate().assessments().stream().filter(y -> y.rule() == Rule.G08 && y.object().nativeId().equals(id)).findFirst().orElseThrow();
            assertThat(a.outcome()).as(what).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(a.reasons()).as(what).isNotEmpty();
        });
    }

    @Test
    @DisplayName("A failed, partial, old, narrowed or missing reading opens nothing and closes nothing, and the control says so")
    void weakReadings() throws SQLException {
        for (String how : List.of("partial", "failed", "old", "narrowed")) {
            aServer();
            s.grant("relation", "16387", "INSERT", "");
            List<String> approved = List.of(SALES, "pg.acl-entry", "relation:16400.16500/16386/16384");
            Map<String, String> facts = s.items.get(approved);
            List<String> to = s.links.get(approved);
            s.remove(approved);
            readAndEvaluate();
            assertThat(findings()).as(how).containsExactly(APPROVAL + " OPENED LOW", ROW + " OPENED HIGH");
            // Both are answered by now, and another membership is gone, but not by a reading that can say so.
            s.items.put(approved, facts);
            s.links.put(approved, to);
            s.remove(List.of(SALES, "pg.acl-entry", ROW));
            s.remove(List.of(CLUSTER, "pg.membership", "900"));
            switch (how) {
                case "partial" -> s.run().status(SALES, "pg.acl-entry", CoverageStatus.PARTIAL).status(CLUSTER, "pg.membership", CoverageStatus.PARTIAL)
                        .status(SALES, "pg.acl-on", CoverageStatus.PARTIAL).publish();
                case "failed" -> s.run().fail();
                case "old" -> s.x.lab.advance(Duration.ofDays(30));
                default -> s.x.lab.configure(s.pg, "pg-1", "postgresql", "sys-1", ProjectionLab.grant(CLUSTER, List.of("pg.role"), List.of()));
            }
            s.x.lab.advance(Duration.ofMinutes(5));
            evaluate();
            assertThat(findings()).as(how).contains(ROW + " NOT_VERIFIABLE HIGH").anyMatch(f -> f.startsWith("G08 OPENED"))
                    .noneMatch(f -> f.contains("\"readers\" to \"ann\"")).noneMatch(f -> f.startsWith(ROW + " CLOSED"));
        }
        aServer();
        assertThat(s.evaluate().findings()).as("never read").allMatch(f -> f.rule() == Rule.G05).anyMatch(f -> f.object().nativeId().equals("G08"));
    }

    @Test
    @DisplayName("Rows that cannot be judged are one entry for each reason, with their number, and the counts are of all of them")
    void notEvaluableIsGrouped() throws SQLException {
        for (int i = 0; i < 40; i++) {
            s.role("" + (17000 + i), "r" + i);
            s.grant("relation", "" + (17000 + i), "INSERT", "");
            s.membership("" + (1000 + i), "readers", "r" + i, false, true, true);
        }
        s.items.compute(List.of(SALES, "pg.acl-entry", "relation:16400.16500/17007/16384"), (k, f) -> Enterprise.with(f, "privileges", "-"));
        s.run().status(SALES, "pg.acl-entry", CoverageStatus.PARTIAL).publish();
        s.x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        JsonNode document = evaluation();
        List<JsonNode> entries = document.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G08")).toList();
        int count = document.get("assessments").valueStream().filter(a -> a.get("rule").asString().equals("G08") && a.get("outcome").asString().equals("NOT_EVALUABLE"))
                .mapToInt(a -> a.get("count").asInt()).sum();
        assertThat(count).isGreaterThanOrEqualTo(41);
        assertThat(entries).hasSizeLessThanOrEqualTo(4);
        assertThat(entries.stream().mapToInt(n -> n.has("count") ? n.get("count").asInt() : 1).sum()).isEqualTo(count);
        assertThat(entries.stream().filter(n -> n.has("count")).map(n -> n.get("count").asInt())).allMatch(n -> n > 1).contains(40);
        assertThat(entries).allMatch(n -> n.get("related").isNull() && !n.get("reasons").isEmpty());
        Map<String, Object> body = new GovernanceReader(s.x.lab.dataSource, Clock.systemUTC()).latestEvaluation().body().orElseThrow();
        assertThat(body.get("notEvaluableComplete")).isEqualTo(false);
    }

    /** Employees, the five roles, three objects, one membership and three grants, and three links of the objects, three of the membership and nine of the grants. */
    @Test
    @DisplayName("The servers listed in full have their own bound: exactly at it they are read, one above they are left out and the others are judged")
    void bounds() {
        s.read().declare();
        int items = 5 + 3 + 1 + 3 + 3 + 3 + 9;
        for (int page : new int[] {1, 7, 500}) {
            assertThat(with(5, items, page).evaluation().findings()).as("page " + page).isEmpty();
        }
        Evaluated without = with(5, items - 1, 500);
        assertThat(without.overBound()).isEqualTo(Map.of(s.pg, Set.of("database-servers-too-many-items")));
        assertThat(without.evaluation().findings()).isNotEmpty().allSatisfy(f -> {
            assertThat(f.rule()).isEqualTo(Rule.G05);
            assertThat(f.object().source()).isEqualTo(s.pg);
            assertThat(((Finding.ControlNotEvaluable) f.detail()).coverageProblems()).contains(new Reason("source-over-bound", "database-servers-too-many-items"));
        });
        assertThat(with(4, items, 500).overBound()).isEqualTo(Map.of(s.x.hr, Set.of("too-many-items"), s.x.ad, Set.of("people-left-out")));
        // Without the part the same server is read as before: its roles only, in the bound of the other sources.
        s.x.desiredDatabaseServers = null;
        assertThat(with(10, 1, 500).evaluation().findings()).isEmpty();
        assertThat(with(9, 100_000, 500).overBound()).isEqualTo(Map.of(s.pg, Set.of("too-many-items")));
    }

    private Evaluated with(int items, int databaseItems, int page) {
        return new GovernanceEvaluator(s.x.lab.projection(), s.x.identity(), new Bounds(10, items, 1000, page, Duration.ofMinutes(1)),
                new Bounds(10, databaseItems, 1000, page, Duration.ofMinutes(1)), BOUNDS, DirectoryMembershipEvaluator.DEFAULT_MAX_STEPS)
                .evaluate(s.x.declarations());
    }

    @Test
    @DisplayName("Everything is read in one session, and the other rules and the owners report answer as without the part")
    void theOthersDoNotChange() {
        s.role("16390", "service");
        s.roles.put("16390", Map.of("name", "service", "can_login", "true", "predefined", "false"));
        s.grant("relation", "16387", "INSERT", "");
        s.read().declare();
        List<Object> part = s.x.desiredDatabaseServers;
        s.x.desiredDatabaseServers = null;
        Evaluation without = s.x.evaluate();
        s.x.desiredDatabaseServers = part;
        AtomicInteger sessions = new AtomicInteger();
        CurrentStateProjection real = s.x.lab.projection();
        CurrentStateProjection counted = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                sessions.incrementAndGet();
                return real.read(reader);
            }
        };
        GovernanceEvaluator evaluator = new GovernanceEvaluator(counted, s.x.identity(), BOUNDS);
        Evaluation with = evaluator.evaluate(s.x.declarations()).evaluation();
        assertThat(sessions).hasValue(1);
        assertThat(without.findings()).hasSize(1);
        assertThat(with.findings().stream().filter(f -> f.rule() != Rule.G08).toList()).isEqualTo(without.findings());
        assertThat(with.assessments().stream().filter(a -> a.rule() != Rule.G08 && !a.object().nativeId().equals("G08")).toList())
                .isEqualTo(without.assessments());
        assertThat(with.epochs()).isEqualTo(without.epochs());
        // The report of the owners needs the roles only, and reads no more than that.
        GovernanceEvaluator small = new GovernanceEvaluator(real, s.x.identity(), new Bounds(10, 11, 1000, 500, Duration.ofMinutes(1)),
                new Bounds(10, 1, 1000, 500, Duration.ofMinutes(1)), BOUNDS, DirectoryMembershipEvaluator.DEFAULT_MAX_STEPS);
        assertThat(OwnersReport.report(small, s.x.declarations(), Optional.empty()).whole().entries()).hasSize(6);
    }

    @Test
    @DisplayName("No finding of these kinds can be corrected through the product")
    void noCorrection() throws SQLException {
        s.grant("relation", "16387", "INSERT", "");
        s.membership("901", "owner", "bob", false, true, true);
        s.approveMembership("owner", "ann", false, true, true).approveGrant(Server.ORDERS, "ann", List.of("SELECT"), List.of());
        s.read();
        evaluate();
        assertThat(findings()).hasSize(4);
        GovernanceFindings remediable = new GovernanceFindings(s.x.lab.dataSource);
        for (String key : DB.superuser("SELECT string_agg(finding_key, ',') FROM identivyr.governance_finding").split(",")) {
            assertThat(key).startsWith("G08:");
            assertThat(remediable.open(key)).isEmpty();
        }
    }

    @Test
    @DisplayName("G04: an approved member that is not in the group is a finding only if the group is declared complete and was read whole")
    void anApprovedMemberMissing() throws SQLException {
        Privileged p = new Privileged(new Enterprise(DB));
        p.run("0.2.0").publish();
        p.x.lab.advance(Duration.ofMinutes(5));
        Map<String, Object> group = new HashMap<>(Map.of("source", p.x.ad, "name", "admins", "members", List.of(
                Map.of("type", "ad.user", "name", "ann", "id", guid("ann")), Map.of("type", "ad.user", "name", "eve", "id", guid("eve")),
                Map.of("type", "ad.user", "name", "bob", "id", guid("bob")))));
        p.x.privileged.add(group);
        record(p);
        assertThat(findings()).as("an old document says nothing more; no account here has a number, so G01 is blind").containsExactly("G01 OPENED MEDIUM");
        group.put("complete", true);
        record(p);
        String object = "admins/ad.user/" + guid("bob");
        assertThat(findings()).containsExactlyInAnyOrder(object + " OPENED LOW", "G01 UNCHANGED MEDIUM");
        JsonNode d = detail(object);
        assertThat(d.get("kind").asString() + " " + d.get("problem").asString() + " " + d.at("/group/nativeId").asString() + " " + d.at("/member/nativeId").asString())
                .isEqualTo("approved-member-missing MISSING " + guid("admins") + " " + guid("bob"));
        assertThat(d.get("answerDigest").asString()).matches("[0-9a-f]{64}");
        assertThat(d.toString()).as("no login name").doesNotContain("bob\"");
        assertThat(new GovernanceFindings(p.x.lab.dataSource).open(DB.superuser("SELECT finding_key FROM identivyr.governance_finding WHERE rule = 'G04'"))).isEmpty();
        Run partial = p.run("0.2.0").status(GovernanceEvaluatorIT.OU, "ad.member-of", CoverageStatus.PARTIAL);
        partial.publish();
        p.x.lab.advance(Duration.ofMinutes(5));
        record(p);
        assertThat(findings()).contains(object + " NOT_VERIFIABLE LOW");
        Run back = p.run("0.2.0").relationship(GovernanceEvaluatorIT.OU, "ad.member-of", "ad.user", guid("bob"), "ad.group", guid("admins"));
        back.publish();
        p.x.lab.advance(Duration.ofMinutes(5));
        record(p);
        assertThat(findings()).contains(object + " CLOSED_COMPLIANT LOW");
    }

    private static void record(Privileged p) throws SQLException {
        new GovernanceHistory(p.x.lab.dataSource).record(() -> p.x.evaluated(p.x.declarations(), BOUNDS));
        p.x.lab.advance(Duration.ofMinutes(1));
    }
}
