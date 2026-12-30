package io.identivyr.app.core.idp;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.idp.IdpEvent.Kind;
import io.identivyr.app.core.idp.IdpEventCollection.Gap;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.KeycloakBrowserLogin;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.CommandStreams;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import tools.jackson.databind.JsonNode;

/** {@code idp-events-collect} with the deployed Keycloak, realm and database (ADR-062, SR-006). The tests go on from one another. */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class IdpEventsCollectIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final AdminKeycloak KEYCLOAK = new AdminKeycloak();
    /** Values that must be nowhere in the ledger. */
    private static final String MARK = "zqmark";
    private static final Duration MONTH = Duration.ofDays(30);

    private record Result(int status, String out, CommandOutput err) {
    }

    @AfterAll
    static void stop() {
        KEYCLOAK.close();
        DB.close();
    }

    private static Result collect(String... more) {
        List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.password=" + DB.appPassword(),
                "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file(),
                "--identivyr.security.admin-oidc.issuer-uri=" + KEYCLOAK.issuer(), "--identivyr.idp-events.client-secret=" + KEYCLOAK.readerSecret));
        for (String argument : more) {
            args.removeIf(a -> a.startsWith(argument.substring(0, argument.indexOf('=') + 1)));
            args.add(argument);
        }
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        int status = CommandStreams.run(o, e, () -> IdpEventsCollect.run(args.toArray(String[]::new)));
        return new Result(status, o.toString(StandardCharsets.UTF_8), CommandOutput.of(status, e.toString(StandardCharsets.UTF_8)));
    }

    /** The same, at another time. */
    private static IdpEventCollection.Result collectIn(Duration later, Duration lifetime) throws Exception {
        IdpEventsProperties properties = new IdpEventsProperties(null, KEYCLOAK.readerSecret, lifetime, null);
        return new IdpEventCollection(new DriverManagerDataSource(DB.jdbcUrl(), "identivyr_app", DB.appPassword()),
                new IdpEventReader(KEYCLOAK.issuer(), properties, new IdentityProviderChannel(null, "loopback")), properties.adminEventsLifetime(), Clock.offset(Clock.systemUTC(), later)).collect();
    }

    private static String sql(String query) {
        return DB.superuser(query);
    }

    private static String createUser(String name) throws Exception {
        KEYCLOAK.admin("POST", "/users", "{\"username\":\"" + name + "\",\"firstName\":\"" + MARK + "first\",\"lastName\":\"" + MARK
                + "last\",\"email\":\"" + name + "@" + MARK + ".example\",\"enabled\":true}");
        return KEYCLOAK.admin("GET", "/users?exact=true&username=" + name, null).get(0).get("id").asString();
    }

    private static String client(String clientId) throws Exception {
        return KEYCLOAK.admin("GET", "/clients?clientId=" + clientId, null).get(0).get("id").asString();
    }

    private static String about(String person, String select) {
        return sql("SELECT string_agg(" + select + ", ' ' ORDER BY sequence) FROM identivyr.ledger_event WHERE event_type = 'idp.admin_event' "
                + "AND target_type = 'idp_user' AND target_id = '" + person + "'");
    }

    @Test
    @Order(1)
    @DisplayName("SR-006: what an administrator does to a person is in the ledger, with who, whom and when, and without names, addresses or secrets")
    void changesOfPeople() throws Exception {
        assertThat(collect()).satisfies(r -> {
            assertThat(r.status()).as(r.err().text()).isZero();
            assertThat(r.out()).isEqualTo("idp-events-collect: collection 1, 0 new event(s), nothing missing\n");
        });
        String person = createUser(MARK + "ann");
        KEYCLOAK.admin("PUT", "/users/" + person + "/reset-password", "{\"type\":\"password\",\"value\":\"" + MARK + "-Pass-Word-1234\",\"temporary\":false}");
        String core = client("identivyr-core-api");
        String role = "[" + KEYCLOAK.admin("GET", "/clients/" + core + "/roles/platform-auditor", null) + "]";
        KEYCLOAK.admin("POST", "/users/" + person + "/role-mappings/clients/" + core, role);
        KEYCLOAK.admin("DELETE", "/users/" + person + "/role-mappings/clients/" + core, role);
        KEYCLOAK.admin("PUT", "/users/" + person, "{\"enabled\":false}");
        String web = client("identivyr-approval-authority");
        String secret = KEYCLOAK.admin("POST", "/clients/" + web + "/client-secret", "{}").get("value").asString();

        Result r = collect();

        assertThat(r.status()).as(r.err().text()).isZero();
        assertThat(r.out()).contains("collection 2, 6 new event(s), nothing missing");
        assertThat(about(person, "(payload::jsonb ->> 'change') || ':' || (payload::jsonb ->> 'resource') || ':' || coalesce(payload::jsonb ->> 'roles', "
                + "payload::jsonb ->> 'enabled', '-')")).isEqualTo("CREATE:USER:- ACTION:USER:- CREATE:CLIENT_ROLE_MAPPING:[\"platform-auditor\"] "
                + "DELETE:CLIENT_ROLE_MAPPING:[\"platform-auditor\"] UPDATE:USER:false");
        assertThat(sql("SELECT string_agg(DISTINCT payload::jsonb ->> 'client', ',') FROM identivyr.ledger_event WHERE payload LIKE '%ROLE_MAPPING%'"))
                .isEqualTo(core);
        assertThat(sql("SELECT string_agg(DISTINCT actor_type || ' ' || (payload::jsonb ->> 'actorRealm'), ',') FROM identivyr.ledger_event "
                + "WHERE event_type = 'idp.admin_event'")).isEqualTo("HUMAN other");
        JsonNode first = KEYCLOAK.admin("GET", "/admin-events?direction=asc&max=1", null).get(0);
        assertThat(sql("SELECT actor_id || ' ' || round(extract(epoch FROM occurred_at) * 1000) FROM identivyr.ledger_event WHERE event_id = '"
                + IdpEvent.ledgerId(Kind.ADMIN, first.get("id").asString()) + "'"))
                .isEqualTo(first.get("authDetails").get("userId").asString() + " " + first.get("time").asLong());

        String kept = sql("SELECT string_agg(e::text, ' ') FROM identivyr.ledger_event e");
        String known = KEYCLOAK.admin("GET", "/admin-events", null).toString();
        assertThat(known).as("Keycloak itself has them").contains(MARK + "first");
        assertThat(kept).doesNotContain(MARK, secret, KEYCLOAK.readerSecret, first.get("authDetails").get("ipAddress").asString() + "\"");
        assertThat(known).doesNotContain(secret, MARK + "-Pass-Word-1234", KEYCLOAK.readerSecret);
    }

    @Test
    @Order(2)
    @DisplayName("SR-006: what a person changes of their own password and second factor is in the ledger")
    void changesByPeople() throws Exception {
        new KeycloakBrowserLogin(KEYCLOAK.issuer()).firstLogin("identivyr-admin-web", "idv-auditor", KEYCLOAK.auditorPassword,
                new ArrayDeque<>(List.of(KeycloakBrowserLogin.randomToken(24))));
        assertThat(collect().status()).isZero();
        String person = KEYCLOAK.admin("GET", "/users?exact=true&username=idv-auditor", null).get(0).get("id").asString();
        assertThat(sql("SELECT string_agg(DISTINCT payload::jsonb ->> 'change', ',') FROM identivyr.ledger_event WHERE event_type = 'idp.user_event' "
                + "AND actor_type = 'HUMAN' AND actor_id = '" + person + "' AND target_id = '" + person + "'"))
                .contains("UPDATE_CREDENTIAL");
        assertThat(sql("SELECT string_agg(DISTINCT payload::jsonb ->> 'factor', ',' ) FROM identivyr.ledger_event WHERE event_type = 'idp.user_event'"))
                .isEqualTo("otp,password");
    }

    @Test
    @Order(3)
    @DisplayName("SR-006: many events are read page by page, every one once, and again nothing when nothing changed")
    void everyEventOnce() throws Exception {
        for (int i = 0; i < 130; i++) {
            KEYCLOAK.admin("POST", "/roles", "{\"name\":\"" + MARK + i + "\"}");
        }
        Result r = collect();
        assertThat(r.out()).as(r.err().text()).contains(", 130 new event(s), nothing missing");
        List<UUID> expected = new ArrayList<>();
        KEYCLOAK.admin("GET", "/admin-events?max=1000", null).forEach(e -> expected.add(IdpEvent.ledgerId(Kind.ADMIN, e.get("id").asString())));
        assertThat(sql("SELECT string_agg(event_id::text, ',' ORDER BY event_id::text) FROM identivyr.ledger_event WHERE event_type = 'idp.admin_event'")
                .split(",")).containsExactlyInAnyOrder(expected.stream().map(UUID::toString).toArray(String[]::new));
        assertThat(collect().out()).contains(", 0 new event(s), nothing missing");
    }

    @Test
    @Order(4)
    @DisplayName("SR-005: the client that reads events can do nothing else at the identity provider")
    void theReaderOnlyReads() throws Exception {
        String token = KEYCLOAK.readerToken();
        assertThat(KEYCLOAK.send("GET", "/admin-events", null, token).statusCode()).isEqualTo(200);
        String config = KEYCLOAK.send("GET", "/events/config", null, token).body();
        for (String path : List.of("/users", "/clients", "/roles", "/keys", "/client-scopes", "/identity-provider/instances")) {
            assertThat(KEYCLOAK.send("GET", path, null, token).statusCode()).as(path).isEqualTo(403);
        }
        assertThat(KEYCLOAK.send("DELETE", "/admin-events", null, token).statusCode()).isEqualTo(403);
        assertThat(KEYCLOAK.send("DELETE", "/events", null, token).statusCode()).isEqualTo(403);
        assertThat(KEYCLOAK.send("PUT", "/events/config", config, token).statusCode()).isEqualTo(403);
        assertThat(KEYCLOAK.send("POST", "/users", "{\"username\":\"x\"}", token).statusCode()).isEqualTo(403);
    }

    @Test
    @Order(5)
    @DisplayName("SR-006: a recording that was stopped is a gap, while it is off and also if it was on again before the collection")
    void recordingStopped() throws Exception {
        String on = KEYCLOAK.admin("GET", "/events/config", null).toString();
        KEYCLOAK.admin("PUT", "/events/config", on.replace("\"adminEventsEnabled\":true", "\"adminEventsEnabled\":false"));
        createUser("unseen");
        Result off = collect();
        assertThat(off.status()).isEqualTo(3);
        assertThat(off.out()).contains("something may be missing: admin-events-not-recorded, recording-changed");
        assertThat(sql("SELECT outcome || (payload::jsonb ->> 'gaps') FROM identivyr.ledger_event WHERE event_type = 'idp.events_collected' "
                + "ORDER BY sequence DESC LIMIT 1")).isEqualTo("FAILURE[\"admin-events-not-recorded\", \"recording-changed\"]");
        KEYCLOAK.admin("PUT", "/events/config", on);
        assertThat(collect().status()).as("on again, and the gap was said").isZero();

        KEYCLOAK.admin("PUT", "/events/config", on.replace("\"eventsEnabled\":true", "\"eventsEnabled\":false"));
        KEYCLOAK.admin("PUT", "/events/config", on);
        assertThat(collect().out()).contains("something may be missing: recording-changed");
        assertThat(collect().status()).isZero();

        KEYCLOAK.admin("PUT", "/events/config", on.replace("\"UPDATE_TOTP\",", "").replace(",\"UPDATE_TOTP\"", ""));
        assertThat(collect().out()).contains("something may be missing: user-events-not-recorded, recording-changed");
        KEYCLOAK.admin("PUT", "/events/config", on);
        assertThat(collect().status()).isZero();
    }

    @Test
    @Order(5)
    @DisplayName("SR-006: turning the recording and its details off and on, together or one after the other, through the realm, is a gap")
    void recordingStoppedThroughTheRealm() throws Exception {
        String admin = "\"adminEventsEnabled\":", details = "\"adminEventsDetailsEnabled\":";
        KEYCLOAK.admin("PUT", "", "{" + admin + "false," + details + "false}");
        String person = createUser(MARK + "meanwhile");
        KEYCLOAK.admin("PUT", "", "{" + admin + "true," + details + "true}");
        assertThat(collect().out()).contains("something may be missing: recording-changed");
        assertThat(about(person, "payload")).as("what was done meanwhile").isEmpty();
        assertThat(collect().status()).as("said once").isZero();

        KEYCLOAK.admin("PUT", "", "{" + details + "false}");
        assertThat(collect().out()).contains("something may be missing: admin-event-details-not-recorded, recording-changed");
        KEYCLOAK.admin("PUT", "", "{" + admin + "false}");
        KEYCLOAK.admin("PUT", "", "{" + admin + "true}");
        assertThat(collect().out()).contains("something may be missing: admin-event-details-not-recorded, recording-changed");
        KEYCLOAK.admin("PUT", "", "{" + details + "true}");
        assertThat(collect().status()).as("on again, which this event says").isZero();

        KEYCLOAK.admin("PUT", "", "{\"displayName\":\"" + MARK + "\"}");
        KEYCLOAK.admin("POST", "/logout-all", null);
        assertThat(collect().out()).contains("2 new event(s), nothing missing");
    }

    @Test
    @Order(5)
    @DisplayName("SR-006: a role that reaches a person through a group, or inside another role, can be followed in the ledger")
    void rolesNotGivenDirectly() throws Exception {
        String core = client("identivyr-core-api");
        String role = "[" + KEYCLOAK.admin("GET", "/clients/" + core + "/roles/platform-admin", null) + "]";
        String person = createUser(MARK + "member");
        KEYCLOAK.admin("POST", "/groups", "{\"name\":\"" + MARK + "team\"}");
        String group = KEYCLOAK.admin("GET", "/groups?search=" + MARK + "team", null).get(0).get("id").asString();
        KEYCLOAK.admin("POST", "/groups/" + group + "/role-mappings/clients/" + core, role);
        KEYCLOAK.admin("PUT", "/users/" + person + "/groups/" + group, "{}");
        String viewer = KEYCLOAK.admin("GET", "/clients/" + core + "/roles/platform-viewer", null).get("id").asString();
        KEYCLOAK.admin("POST", "/roles-by-id/" + viewer + "/composites", role);
        KEYCLOAK.admin("DELETE", "/clients/" + core + "/roles/platform-viewer/composites", role);
        assertThat(collect().status()).isZero();
        assertThat(sql("SELECT string_agg((payload::jsonb ->> 'resource') || ' ' || (payload::jsonb ->> 'roles'), ',') FROM identivyr.ledger_event "
                + "WHERE target_type = 'idp_group' AND target_id = '" + group + "' AND payload LIKE '%roles%'"))
                .isEqualTo("CLIENT_ROLE_MAPPING [\"platform-admin\"]");
        assertThat(about(person, "payload::jsonb ->> 'group'")).isEqualTo(group);
        assertThat(sql("SELECT string_agg((payload::jsonb ->> 'change') || ' ' || (payload::jsonb ->> 'roles') || ' ' || (payload::jsonb ->> 'into'), ',' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE payload LIKE '%into%'"))
                .isEqualTo("CREATE [\"platform-admin\"] " + viewer + ",DELETE [\"platform-admin\"] platform-viewer");
        assertThat(sql("SELECT count(*) FROM identivyr.ledger_event WHERE payload LIKE '%" + MARK + "%'")).isEqualTo("0");
    }

    @Test
    @Order(6)
    @DisplayName("SR-006: deleted events are a gap once; expired ones are not, and a collection that comes too late is")
    void deletedAndExpired() throws Exception {
        assertThat(sql("SELECT admin_event_id IS NOT NULL AND user_event_id IS NOT NULL FROM identivyr.idp_collection ORDER BY collection_sequence DESC LIMIT 1"))
                .isEqualTo("t");
        KEYCLOAK.admin("DELETE", "/admin-events", null);
        KEYCLOAK.admin("DELETE", "/events", null);
        createUser("after");
        assertThat(collect().out()).contains("1 new event(s), something may be missing: admin-events-missing, user-events-missing");
        assertThat(collect().status()).isZero();

        assertThat(collectIn(Duration.ofDays(20), MONTH).gaps()).isEmpty();
        KEYCLOAK.admin("DELETE", "/admin-events", null);
        assertThat(collectIn(Duration.ofDays(31), MONTH).gaps()).as("the last event may have expired, and eleven days are less than its life").isEmpty();
        createUser("later");
        assertThat(collectIn(Duration.ofDays(40), MONTH).gaps()).isEmpty();
        assertThat(collectIn(Duration.ofDays(71), MONTH).gaps()).containsExactly(Gap.ADMIN_EVENTS_EXPIRED, Gap.USER_EVENTS_EXPIRED);
        assertThat(collectIn(Duration.ofDays(102), Duration.ZERO).gaps()).as("kept for ever").containsExactly(Gap.USER_EVENTS_EXPIRED);
        KEYCLOAK.admin("DELETE", "/admin-events", null);
        assertThat(collectIn(Duration.ofDays(120), Duration.ZERO).gaps()).containsExactly(Gap.ADMIN_EVENTS_MISSING);
    }

    @Test
    @Order(7)
    @DisplayName("O2: Keycloak deletes an administrative event after the life that the realm file gives it, and the command says a shorter one")
    void lifetimeOfAdminEvents() throws Exception {
        JsonNode realm = KEYCLOAK.admin("GET", "", null);
        assertThat(realm.get("attributes").get("adminEventsExpiration").asString()).isEqualTo("2592000");
        createUser("short");
        assertThat(collectIn(Duration.ofDays(121), MONTH).recorded()).isPositive();
        KEYCLOAK.admin("PUT", "", "{\"attributes\":{\"adminEventsExpiration\":\"1\"}}");
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (!KEYCLOAK.admin("GET", "/admin-events", null).isEmpty() && System.nanoTime() < end) {
            Thread.sleep(500);
        }
        assertThat(KEYCLOAK.admin("GET", "/admin-events", null)).isEmpty();
        // The clock of the last collection is ahead; the last event is of now.
        assertThat(collectIn(Duration.ZERO, MONTH).gaps()).containsExactly(Gap.ADMIN_EVENTS_MISSING);
    }

    @Test
    @Order(8)
    @DisplayName("SR-006: a collection that cannot be made ends with 1 or 2, leaves its reason in the ledger, and says nothing of the credential")
    void failures() throws Exception {
        String collections = sql("SELECT count(*) FROM identivyr.idp_collection");
        Result wrong = collect("--identivyr.idp-events.client-secret=" + MARK);
        assertThat(wrong.status()).isEqualTo(1);
        assertThat(wrong.err().text()).isEqualTo("idp-events-collect: idp-sign-in-refused\n");
        assertThat(sql("SELECT payload FROM identivyr.ledger_event ORDER BY sequence DESC LIMIT 1")).isEqualTo("{\"reason\":\"idp-sign-in-refused\"}");
        assertThat(collect("--identivyr.idp-events.client-secret=").status()).isEqualTo(2);
        assertThat(collect("--identivyr.idp-events.admin-events-lifetime=5m").status()).isEqualTo(2);
        try (Connection other = DB.app(); var lock = other.createStatement()) {
            lock.execute("SELECT pg_advisory_lock(" + IdpEventCollection.COLLECTION_LOCK + ")");
            assertThat(collect().err().text()).isEqualTo("idp-events-collect: collection-under-way\n");
        }
        KEYCLOAK.stop();
        try {
            Result stopped = collect("--identivyr.idp-events.timeout=2s");
            assertThat(stopped.status()).isEqualTo(1);
            assertThat(stopped.err().text()).isEqualTo("idp-events-collect: idp-unavailable\n");
        } finally {
            KEYCLOAK.resume();
        }
        assertThat(sql("SELECT count(*) FROM identivyr.idp_collection")).isEqualTo(collections);
    }

    @Test
    @Order(9)
    @DisplayName("The collections are append-only, and none is without its ledger event")
    void appendOnly() {
        for (String statement : List.of("UPDATE identivyr.idp_collection SET admin_event_id = 'x'", "DELETE FROM identivyr.idp_collection",
                "TRUNCATE identivyr.idp_collection", "INSERT INTO identivyr.idp_collection (collection_sequence, collected_at, ledger_event_id) "
                + "SELECT max(collection_sequence) + 1, now(), gen_random_uuid() FROM identivyr.idp_collection",
                "INSERT INTO identivyr.idp_collection (collection_sequence, collected_at, ledger_event_id) SELECT 999, now(), gen_random_uuid()")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> sql(statement)).as(statement).isInstanceOf(IllegalStateException.class)
                    .hasMessageMatching("(?s).*(append-only|without its ledger event|does not follow).*");
        }
    }
}
