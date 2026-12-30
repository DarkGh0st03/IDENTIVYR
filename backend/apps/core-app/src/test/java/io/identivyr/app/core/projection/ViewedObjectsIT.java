package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import io.identivyr.identity.IdentityId;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.test.context.DynamicPropertyRegistry;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Who looked at which account (ADR-065), with whole cores on a real platform database: what a reading leaves in the ledger, that
 * there is no answer without it, and how it is found again when the keys change.
 */
@ExtendWith(OutputCaptureExtension.class)
class ViewedObjectsIT {

    private static final String KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String NEWER = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
    private static final String HR = "viewed-hr";
    private static final String AD = "viewed-ad";
    private static final String OU = "subtree:ou=a,dc=lab";
    private static final String USER = "ad.user";
    /** An account whose identifier is a name that nothing else contains. */
    private static final String ACCOUNT = "rosalind.quillfeather";
    private static final String EMPLOYEE = "e-quillfeather-77";
    private static final String PERSON = IdentityId.of(HR, "hr.employee", EMPLOYEE);
    private static final String CROWD = IdentityId.of(HR, "hr.employee", "e-crowd");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String REVOKE = "REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app";
    private static final String GRANT = "GRANT INSERT ON identivyr.ledger_event TO identivyr_app";

    @TempDir
    private static Path directory;
    private static Path keys;
    private static Core core;

    /** A running core. */
    private record Core(ConfigurableApplicationContext context, int port) implements AutoCloseable {

        static Core start(Path keys) {
            Map<String, Supplier<Object>> properties = new TreeMap<>();
            DynamicPropertyRegistry registry = properties::put;
            IdentityApiBoundsIT.register(registry, DB, ISSUER, HR, AD, OU, "api.max-listing-entries", "8", "api.max-concurrent-evaluations", "1");
            properties.put("identivyr.viewed-objects.keys-file", keys::toString);
            properties.put("server.port", () -> "0");
            var context = new SpringApplicationBuilder(CoreApplication.class)
                    .run(properties.entrySet().stream().map(e -> "--" + e.getKey() + "=" + e.getValue().get()).toArray(String[]::new));
            return new Core(context, context.getEnvironment().getRequiredProperty("local.server.port", Integer.class));
        }

        HttpResponse<String> get(String path) throws Exception {
            return HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/admin" + path)).timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + ISSUER.adminToken()).build(), HttpResponse.BodyHandlers.ofString());
        }

        JsonNode search(String query) throws Exception {
            var answer = get("/audit-events?" + query);
            assertThat(answer.statusCode()).as(query).isEqualTo(200);
            return JSON.readTree(answer.body());
        }

        @Override
        public void close() {
            context.close();
        }
    }

    @BeforeAll
    static void start() throws IOException {
        ProjectionLab lab = new ProjectionLab(DB)
                .configure(HR, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()))
                .configure(AD, "ad-1", "active-directory", "dom-1", grant(OU, List.of(USER), List.of()));
        lab.now = Instant.now().minusSeconds(60);
        assertThat(lab.run(HR).object("source", "hr.employee", EMPLOYEE).object("source", "hr.employee", "e-crowd").publish()).isEqualTo("PUBLISHED");
        ProjectionLab.Run ad = lab.run(AD).object(OU, USER, ACCOUNT, "employee_id", EMPLOYEE);
        for (int i = 0; i < 10; i++) {
            ad.object(OU, USER, "crowd-" + i, "employee_id", "e-crowd");
        }
        assertThat(ad.publish()).isEqualTo("PUBLISHED");
        keys = Files.writeString(directory.resolve("keys"), KEY + "\n");
        core = Core.start(keys);
    }

    @AfterAll
    static void stop() {
        core.close();
        ISSUER.close();
        DB.close();
    }

    @BeforeEach
    void emptyLedger() {
        DB.resetLedger();
    }

    private static String principal(String source, String type, String nativeId) {
        return "/identity/principal?source=" + source + "&type=" + type + "&nativeId=" + enc(nativeId);
    }

    private static String neighbours(String source, String type, String nativeId) {
        return "/projection/sources/" + source + "/neighbours?type=" + type + "&nativeId=" + enc(nativeId);
    }

    private static String object(String source, String type, String nativeId) {
        return "objectSource=" + source + "&objectType=" + type + "&objectNativeId=" + enc(nativeId);
    }

    private static String enc(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8);
    }

    /** Each reading of one object, its answer, and what the ledger has to say of it. */
    private record Reading(String path, int status, Target target, String recorded) {
    }

    private static List<Reading> readings() {
        ViewedObjects viewed = ViewedObjects.read(keys);
        String nobody = IdentityId.of(HR, "hr.employee", "nobody");
        return List.of(
                new Reading(principal(AD, USER, ACCOUNT), 200, viewed.object(AD, USER, ACCOUNT), "SUCCESS principal viewed-ad -"),
                new Reading(principal(AD, USER, "nobody"), 404, viewed.object(AD, USER, "nobody"), "FAILURE principal viewed-ad unknown-principal"),
                new Reading(principal("no-source", USER, ACCOUNT), 404, viewed.object("no-source", USER, ACCOUNT), "FAILURE principal no-source unknown-principal"),
                new Reading(principal(AD, USER, "crowd-1"), 422, viewed.object(AD, USER, "crowd-1"), "FAILURE principal viewed-ad refused"),
                new Reading(neighbours(AD, USER, ACCOUNT), 200, viewed.object(AD, USER, ACCOUNT), "SUCCESS neighbours viewed-ad -"),
                new Reading(neighbours(AD, USER, "nobody"), 404, viewed.object(AD, USER, "nobody"), "FAILURE neighbours viewed-ad unknown-object"),
                new Reading(neighbours("no-source", USER, ACCOUNT), 404, viewed.object("no-source", USER, ACCOUNT), "FAILURE neighbours no-source unknown-source"),
                new Reading("/identity/identity?id=" + enc(PERSON), 200, viewed.identity(PERSON), "SUCCESS identity - -"),
                new Reading("/identity/identity?id=" + enc(nobody), 404, viewed.identity(nobody), "FAILURE identity - unknown-identity"),
                new Reading("/identity/identity?id=" + enc(CROWD), 422, viewed.identity(CROWD), "FAILURE identity - refused"),
                new Reading("/identity/history?id=" + enc(PERSON), 200, viewed.identity(PERSON), "SUCCESS history - -"),
                new Reading("/identity/history?id=" + enc(nobody), 404, viewed.identity(nobody), "FAILURE history - unknown-identity"));
    }

    @Test
    @DisplayName("Every reading of one object names it with the key, found or not, and never in clear, in the ledger or in the log")
    void everyReadingNamesItsObject(CapturedOutput output) throws Exception {
        for (Reading r : readings()) {
            assertThat(core.get(r.path()).statusCode()).as(r.path()).isEqualTo(r.status());
        }

        String[] rows = DB.superuser("SELECT target_type || ' ' || target_id || ' ' || outcome || ' ' || (payload::jsonb->>'view') || ' ' "
                + "|| coalesce(payload::jsonb->>'source', '-') || ' ' || coalesce(payload::jsonb->>'result', '-') FROM identivyr.ledger_event ORDER BY sequence").split("\n");
        assertThat(rows).containsExactly(readings().stream().map(r -> r.target().type() + " " + r.target().id() + " " + r.recorded()).toArray(String[]::new));

        core.search(object(AD, USER, ACCOUNT));
        core.search("objectIdentity=" + enc(PERSON));
        assertThat(DB.superuser("SELECT string_agg(e::text, ' ') FROM identivyr.ledger_event e")).contains("objectNativeId", "objectIdentity")
                .doesNotContain("quillfeather", PERSON, CROWD, "crowd-1", KEY, "matching");
        assertThat(output.getAll()).doesNotContain("quillfeather", PERSON, KEY);
        assertThat(JSON.readTree(core.get("/ledger/verification").body()).get("status").asString()).isEqualTo("VERIFIED");
    }

    @Test
    @DisplayName("If the reading cannot be recorded there is no answer, not even that the object is not there")
    void noAnswerWithoutTheRecord() throws Exception {
        DB.superuser(REVOKE);
        try {
            for (Reading r : readings()) {
                var answer = core.get(r.path());
                assertThat(answer.statusCode()).as(r.path() + " was " + r.status()).isEqualTo(503);
                assertThat(answer.body()).as(r.path()).isEmpty();
            }
            // Refused before anybody looks: the answer says nothing of the object, and is the one of before.
            var service = core.context().getBean(IdentityService.class);
            for (String path : List.of(principal(AD, USER, ACCOUNT), "/identity/identity?id=" + enc(PERSON), "/identity/history?id=" + enc(PERSON))) {
                assertThat(service.<Integer>withCapacity(() -> {
                    try {
                        return core.get(path).statusCode();
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                })).as(path).isEqualTo(429);
            }
        } finally {
            DB.superuser(GRANT);
        }
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event")).isEqualTo("0");
        assertThat(core.get(principal(AD, USER, ACCOUNT)).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("A request refused for capacity still names the object that was asked for")
    void refusedForCapacity() throws Exception {
        core.context().getBean(IdentityService.class).withCapacity(() -> {
            try {
                return core.get(principal(AD, USER, ACCOUNT)).statusCode();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        JsonNode found = core.search(object(AD, USER, ACCOUNT));
        assertThat(numbers(found)).isEqualTo("1");
        assertThat(found.get("events").get(0).get("payload").asString()).contains("\"result\":\"busy\"", "\"source\":\"" + AD + "\"");
    }

    @Test
    @DisplayName("Whoever knows an account finds who looked at it, and nothing of another one")
    void whoLooked() throws Exception {
        for (Reading r : readings()) {
            core.get(r.path());
        }

        JsonNode found = core.search(object(AD, USER, ACCOUNT));
        assertThat(numbers(found)).isEqualTo("1 5");
        assertThat(found.get("events").get(0).get("actorId").asString()).isEqualTo(JSON.readTree(core.get("/session").body()).get("subject").asString());
        JsonNode search = found.get("search");
        assertThat(search.get("filters").toString()).isEqualTo("[\"objectSource\",\"objectType\",\"objectNativeId\"]");
        assertThat(List.of(search.get("otherKeys").asLong(), search.get("unnamed").asLong(), search.get("complete").asBoolean())).containsExactly(0L, 0L, true);
        assertThat(numbers(core.search(object(AD, USER, "nobody")))).isEqualTo("2 6");
        assertThat(numbers(core.search(object("no-source", USER, ACCOUNT)))).isEqualTo("3 7");
        assertThat(numbers(core.search(object(AD, "ad.group", ACCOUNT)))).isEmpty();
        assertThat(numbers(core.search(object(AD, USER, ACCOUNT.toUpperCase(java.util.Locale.ROOT))))).isEmpty();
        assertThat(numbers(core.search("objectIdentity=" + enc(PERSON)))).isEqualTo("8 11");
        // With the other filters, a page at a time.
        assertThat(numbers(core.search(object(AD, USER, ACCOUNT) + "&eventType=admin.projection.read"))).isEqualTo("5");
        assertThat(numbers(core.search(object(AD, USER, "nobody") + "&outcome=SUCCESS"))).isEmpty();
        assertThat(numbers(core.search(object(AD, USER, ACCOUNT) + "&actorId=somebody-else"))).isEmpty();
        JsonNode first = core.search(object(AD, USER, ACCOUNT) + "&limit=1");
        assertThat(numbers(first)).isEqualTo("1");
        assertThat(numbers(core.search(object(AD, USER, ACCOUNT) + "&limit=1&after=" + first.get("nextAfter").asLong()))).isEqualTo("5");
    }

    @Test
    @DisplayName("A search that is incomplete, mixed, repeated or malformed is refused")
    void malformed() throws Exception {
        String whole = object(AD, USER, ACCOUNT);
        for (String query : List.of("objectSource=" + AD, "objectType=" + USER, "objectNativeId=x", "objectSource=" + AD + "&objectType=" + USER,
                "objectType=" + USER + "&objectNativeId=x", "objectSource=" + AD + "&objectNativeId=x", object("Bad_Source", USER, "x"), object(AD, "Bad", "x"),
                object(AD, USER, ""), object(AD, USER, "x".repeat(513)), "objectIdentity=", "objectIdentity=x", whole + "&objectNativeId=y",
                whole + "&objectIdentity=" + enc(PERSON), "objectNativeId=x&objectIdentity=" + enc(PERSON), whole + "&targetType=observed_object", whole + "&targetId=x",
                "objectIdentity=" + enc(PERSON) + "&targetType=identity", whole + "&objectname=x")) {
            assertThat(core.get("/audit-events?" + query).statusCode()).as(query).isEqualTo(400);
        }
        assertThat(core.get("/audit-events?" + whole).statusCode()).isEqualTo(200);
    }

    /** What the programs before ADR-065 write. */
    private static void old(String type, Target target, String view, String actor) {
        old(type, target, view, actor, null);
    }

    private static void old(String type, Target target, String view, String actor, String source) {
        Payload.Builder payload = Payload.builder().put("view", view).put("returned", 1);
        if (source != null) {
            payload.put("source", source);
        }
        core.context().getBean(JdbcLedger.class).append(LedgerEventDraft.audit(type).occurredAt(Instant.now()).actor(Actor.human(actor))
                .correlationId("c-old").provenance(new Provenance("identivyr-core", "admin-api")).target(target).outcome(Outcome.SUCCESS)
                .payload(payload.build()).build());
    }

    @Test
    @DisplayName("Readings of an older program do not say which object: the search counts them, and finds those of an identity")
    void olderRows() throws Exception {
        old("admin.identity.read", new Target("source_system", AD), "principal", "alice");
        old("admin.projection.read", new Target("source_system", AD), "neighbours", "bob");
        old("admin.projection.read", new Target("source_system", AD), "objects", "alice"); // a list, not one object
        old("admin.identity.read", new Target("identity", PERSON), "identity", "alice");
        old("admin.identity.read", new Target("identity", CROWD), "identity", "alice");
        String before = DB.superuser("SELECT string_agg(e::text, ' ' ORDER BY sequence) FROM identivyr.ledger_event e");
        core.get(principal(AD, USER, ACCOUNT));
        core.get("/identity/identity?id=" + enc(PERSON));

        JsonNode account = core.search(object(AD, USER, ACCOUNT));
        assertThat(numbers(account)).isEqualTo("6");
        assertThat(account.get("search").get("unnamed").asLong()).isEqualTo(2);
        assertThat(account.get("search").get("otherKeys").asLong()).isZero();
        assertThat(core.search(object(AD, USER, ACCOUNT) + "&actorId=bob").get("search").get("unnamed").asLong()).as("with the other filters").isEqualTo(1);
        assertThat(core.search(object(AD, USER, ACCOUNT) + "&after=1").get("search").get("unnamed").asLong()).as("only what was examined").isEqualTo(1);
        assertThat(core.search(object(AD, USER, ACCOUNT) + "&after=2").get("search").get("unnamed").asLong()).isZero();

        JsonNode person = core.search("objectIdentity=" + enc(PERSON));
        assertThat(numbers(person)).isEqualTo("4 7");
        assertThat(person.get("search").get("unnamed").asLong()).isZero();

        assertThat(DB.superuser("SELECT string_agg(e::text, ' ' ORDER BY sequence) FROM identivyr.ledger_event e WHERE sequence <= 5")).as("nothing is rewritten").isEqualTo(before);
        assertThat(JSON.readTree(core.get("/ledger/verification").body()).get("status").asString()).isEqualTo("VERIFIED");
        assertThat(core.search("actorId=alice").get("search").propertyNames()).as("of another search nothing changes")
                .containsExactlyInAnyOrder("filters", "recordClass", "through", "lastSequence", "complete");
    }

    @Test
    @DisplayName("Each part of a search counts what it examined, once")
    void countsOfAPage() throws Exception {
        core.get(principal(AD, USER, ACCOUNT)); // 1
        old("admin.identity.read", new Target("source_system", AD), "principal", "alice"); // 2
        old("admin.identity.read", new Target("observed_object", "v1.0000000000000000." + "0".repeat(64)), "principal", "alice", AD); // 3
        JsonNode first = core.search(object(AD, USER, ACCOUNT) + "&limit=1");
        assertThat(first.get("nextAfter").asLong()).isEqualTo(1);
        assertThat(List.of(first.get("search").get("unnamed").asLong(), first.get("search").get("otherKeys").asLong())).containsExactly(0L, 0L);
        JsonNode rest = core.search(object(AD, USER, ACCOUNT) + "&limit=1&after=1");
        assertThat(List.of(rest.get("search").get("unnamed").asLong(), rest.get("search").get("otherKeys").asLong())).containsExactly(1L, 1L);
    }

    @Test
    @DisplayName("A reading of another source is not one that could be of this account")
    void anotherSource() throws Exception {
        old("admin.identity.read", new Target("source_system", HR), "principal", "alice");
        old("admin.identity.read", new Target("observed_object", "v1.0000000000000000." + "0".repeat(64)), "principal", "alice", HR);
        JsonNode account = core.search(object(AD, USER, ACCOUNT)).get("search");
        assertThat(List.of(account.get("unnamed").asLong(), account.get("otherKeys").asLong())).containsExactly(0L, 0L);
        JsonNode employee = core.search(object(HR, "hr.employee", EMPLOYEE)).get("search");
        assertThat(List.of(employee.get("unnamed").asLong(), employee.get("otherKeys").asLong())).containsExactly(1L, 1L);
    }

    @Test
    @DisplayName("After a rotation both keys are searched; a key that is gone leaves rows that are counted and not found")
    void rotation() throws Exception {
        core.get(principal(AD, USER, ACCOUNT));
        core.get("/identity/identity?id=" + enc(PERSON));
        // The running core keeps the keys it read at the start.
        Path changing = Files.writeString(directory.resolve("changing"), KEY + "\n");
        try (Core before = Core.start(changing)) {
            Files.writeString(changing, NEWER + "\n");
            before.get(principal(AD, USER, ACCOUNT));
            assertThat(numbers(before.search(object(AD, USER, ACCOUNT)))).isEqualTo("1 3");
        }
        Path rotated = Files.writeString(directory.resolve("rotated"), NEWER + "\n" + KEY + "\n");
        try (Core after = Core.start(rotated)) {
            after.get(principal(AD, USER, ACCOUNT)); // number 5
            JsonNode found = after.search(object(AD, USER, ACCOUNT));
            assertThat(numbers(found)).isEqualTo("1 3 5");
            assertThat(found.get("events").get(0).get("targetId")).isNotEqualTo(found.get("events").get(2).get("targetId"));
            assertThat(found.get("search").get("otherKeys").asLong()).isZero();
        }
        try (Core forgotten = Core.start(changing)) { // only the newer key
            JsonNode found = forgotten.search(object(AD, USER, ACCOUNT));
            assertThat(numbers(found)).isEqualTo("5");
            assertThat(found.get("search").get("otherKeys").asLong()).as("one of them can be of this account").isEqualTo(2);
            assertThat(forgotten.search(object(AD, USER, "nobody")).get("search").get("otherKeys").asLong()).isEqualTo(2);
            JsonNode person = forgotten.search("objectIdentity=" + enc(PERSON));
            assertThat(numbers(person)).isEmpty();
            assertThat(person.get("search").get("otherKeys").asLong()).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("The key is in no property of the program, and without a right file the core does not start and says which one")
    void theKeyStaysInItsFile(CapturedOutput output) throws Exception {
        List<String> values = new ArrayList<>();
        core.context().getEnvironment().getPropertySources().forEach(source -> {
            if (source instanceof EnumerablePropertySource<?> e) {
                for (String name : e.getPropertyNames()) {
                    values.add(String.valueOf(e.getProperty(name)));
                }
            }
        });
        assertThat(values).as("the file is named").contains(keys.toString()).noneMatch(v -> v.contains(KEY));

        Path missing = directory.resolve("missing");
        assertThatThrownBy(() -> Core.start(missing).close()).rootCause().hasMessageContaining(missing.toString()).hasMessageContaining("is missing");
        Path wrong = Files.writeString(directory.resolve("wrong"), KEY + "\n" + NEWER.substring(1) + "\n");
        assertThatThrownBy(() -> Core.start(wrong).close()).rootCause().hasMessageContaining(wrong.toString()).hasMessageContaining("line 2");
        assertThat(output.getAll()).contains("APPLICATION FAILED TO START", missing.toString(), wrong.toString(), "admin-plane.sh bootstrap").doesNotContain(KEY, NEWER.substring(1));
    }

    private static String numbers(JsonNode page) {
        List<String> numbers = new ArrayList<>();
        page.get("events").forEach(e -> numbers.add(e.get("sequence").asString()));
        return String.join(" ", numbers);
    }
}
