package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.identity.IdentityHistoryReader;
import io.identivyr.app.core.identity.IdentityHistoryReader.Change;
import io.identivyr.app.core.identity.IdentityHistoryReader.Entry;
import io.identivyr.app.core.identity.IdentityHistoryReader.HistoryUnavailableException;
import io.identivyr.app.core.identity.IdentityHistoryReader.Page;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.IdentityId;
import io.identivyr.testsupport.api.ShowsApi;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeMap;
import java.util.function.UnaryOperator;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * FR-026: the history of the HR data of one identity, over HTTP and on a real database. Runs are published by the real store, and
 * the absences that the history derives are compared with those that the store records.
 */
@ShowsApi(value = "GET /api/v1/admin/identity/history", also = {"GET /api/v1/admin/identity/history 4*",
        "GET /api/v1/admin/identity/history 503"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class IdentityHistoryIT {

    private static final String PATH = "/api/v1/admin/identity/history";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String HR = ProjectionLab.key("history-hr");
    private static final String OTHER_HR = ProjectionLab.key("history-other");
    private static final String EMPLOYEE = "hr.employee";
    private static ProjectionLab lab;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private IdentityService service;

    @Autowired
    private IdentityHistoryReader reader;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String hr = "identivyr.observation-ingest.clients[0].connector-instances[0].";
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        registry.add(hr + "id", () -> "hr-1");
        registry.add(hr + "source", () -> HR);
        registry.add(hr + "connector-type", () -> "hr-csv");
        registry.add(hr + "modes[0]", () -> "FULL");
        registry.add(hr + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(hr + "grants[0].partitions[0]", () -> "source");
        registry.add(hr + "grants[0].object-types[0]", () -> EMPLOYEE);
        registry.add("identivyr.identity.authoritative-source", () -> HR);
        registry.add("identivyr.identity.api.max-concurrent-evaluations", () -> "1");
    }

    @BeforeAll
    static void lab() {
        lab = lab(HR).configure(OTHER_HR, "hr-1", "hr-csv", null, grant("source", List.of(EMPLOYEE), List.of()));
        lab.now = Instant.now().minus(Duration.ofDays(30)).truncatedTo(ChronoUnit.MILLIS);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    private static ProjectionLab lab(String source) {
        return new ProjectionLab(DB).configure(source, "hr-1", "hr-csv", null, grant("source", List.of(EMPLOYEE), List.of()));
    }

    /** The next run of the HR source, an hour after the one before. */
    private static ProjectionLab.Run run() {
        lab.advance(Duration.ofHours(1));
        return lab.run(HR);
    }

    private static Map<String, String> facts(String name, String title, String status, String hired, String left) {
        Map<String, String> facts = new TreeMap<>(Map.of("display_name", name, "employment_status", status, "hire_date", hired));
        if (title != null) {
            facts.put("title", title);
        }
        if (left != null) {
            facts.put("termination_date", left);
        }
        return facts;
    }

    private static String published(ProjectionLab.Run run) {
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        return run.id.value().toString();
    }

    private static String seen(String person, Map<String, String> facts) {
        return published(run().observed("source", EMPLOYEE, person, facts));
    }

    private static String notSeen() {
        return published(run().observed("source", EMPLOYEE, "somebody-else", facts("Somebody", null, "active", "2020-01-01", null)));
    }

    @Test
    @DisplayName("Hired, on leave, back, gone, not observed, observed again: each step once, newest first, with its run and its date")
    void lifecycle() throws Exception {
        String person = "h-lifecycle";
        Map<String, String> active = facts("Ada", "Analyst", "active", "2020-01-01", null);
        Map<String, String> leave = facts("Ada", "Analyst", "on-leave", "2020-01-01", null);
        Map<String, String> gone = facts("Ada", "Analyst", "terminated", "2020-01-01", "2026-06-30");
        List<String> runs = new ArrayList<>();
        runs.add(seen(person, active));
        Instant first = lab.now;
        seen(person, active);
        runs.add(seen(person, leave));
        seen(person, leave);
        runs.add(seen(person, active));
        runs.add(seen(person, gone));
        runs.add(notSeen());
        Instant absent = lab.now;
        notSeen();
        runs.add(seen(person, gone));
        Instant back = lab.now;
        seen(person, gone);

        JsonNode body = history(person, "");

        assertThat(body.get("identityId").asString()).isEqualTo(id(person));
        assertThat(body.get("source").asString()).isEqualTo(HR);
        assertThat(body.get("presence").asString()).isEqualTo("OBSERVED");
        assertThat(body.get("next").isNull()).isTrue();
        assertThat(body.get("limitations").valueStream().map(JsonNode::asString)).contains("not-observed-is-not-deleted",
                "dates-are-of-observation-not-of-the-change", "org-unit-and-manager-not-included", "employee-number-reuse-not-detectable", "no-historical-reconstruction");
        assertThat(summary(body)).containsExactly(
                "OBSERVED_AGAIN 4 [] {employment_status=terminated, hire_date=2020-01-01, termination_date=2026-06-30}",
                "NOT_OBSERVED null [] null",
                "CHANGED 4 [employment_status, termination_date] {employment_status=terminated, hire_date=2020-01-01, termination_date=2026-06-30}",
                "CHANGED 3 [employment_status] {employment_status=active, hire_date=2020-01-01}",
                "CHANGED 2 [employment_status] {employment_status=on-leave, hire_date=2020-01-01}",
                "FIRST_OBSERVED 1 [] {employment_status=active, hire_date=2020-01-01}");
        assertThat(body.get("entries").valueStream().map(e -> e.get("run").get("id").asString()).toList()).isEqualTo(runs.reversed());
        assertThat(at(body, 0, "observedAt")).isEqualTo(back.toString());
        assertThat(body.get("entries").get(1).get("observedAt").isNull()).as("nobody observes an absence").isTrue();
        assertThat(body.get("entries").get(1).get("run").get("finishedAt").asString()).isEqualTo(absent.plusSeconds(1).toString());
        assertThat(at(body, 5, "observedAt")).isEqualTo(first.toString());
    }

    @Test
    @DisplayName("Only a complete run of the same boundary makes an absence; a partial one that sees the person counts as a sighting")
    void whatIsNotAnAbsence() throws Exception {
        String person = "h-absence";
        Map<String, String> facts = facts("Bo", null, "active", "2021-01-01", null);
        seen(person, facts);
        assertThat(run().fail()).isEqualTo("FAILED");
        published(run().status("source", EMPLOYEE, CoverageStatus.PARTIAL)
                .observed("source", EMPLOYEE, "somebody-else", facts("Somebody", null, "active", "2020-01-01", null)));
        published(run().consistency("source", EMPLOYEE, ConsistencyClass.FUZZY));
        published(run().boundary("source hr.employee", "source hr.org-unit"));
        published(run().incremental());
        published(run().instance("hr-2"));
        // Complete, but refused: the source was not the expected one.
        assertThat(run().pinned("expected").reports("another").publish()).isEqualTo("REJECTED");
        assertThat(run().pinned("expected").reports("another").observed("source", EMPLOYEE, person,
                facts("Bo", null, "terminated", "2021-01-01", "2026-01-01")).publish()).isEqualTo("REJECTED");
        run().open(); // never completed: the next run abandons it
        lab.advance(Duration.ofHours(1));
        assertThat(summary(history(person, ""))).hasSize(1);

        // Seen last by a run of the other boundary, partial: a complete run of the first one is no longer comparable with it.
        published(run().boundary("source hr.employee", "source hr.org-unit").status("source", EMPLOYEE, CoverageStatus.PARTIAL)
                .observed("source", EMPLOYEE, person, facts));
        notSeen();
        assertThat(summary(history(person, ""))).hasSize(1);
        assertThat(history(person, "").get("presence").asString()).isEqualTo("OBSERVED");

        published(run().boundary("source hr.employee", "source hr.org-unit"));
        assertThat(summary(history(person, ""))).hasSize(2).first().isEqualTo("NOT_OBSERVED null [] null");
        assertThat(history(person, "").get("presence").asString()).isEqualTo("NOT_OBSERVED_IN_COMPLETE_RUN");

        // Seen again by a partial run, with another status: one step, not two.
        published(run().status("source", EMPLOYEE, CoverageStatus.PARTIAL)
                .observed("source", EMPLOYEE, person, facts("Bo", null, "on-leave", "2021-01-01", null)));
        assertThat(summary(history(person, ""))).hasSize(3).first()
                .isEqualTo("OBSERVED_AGAIN 2 [employment_status] {employment_status=on-leave, hire_date=2021-01-01}");
    }

    @Test
    @DisplayName("A name, a title or another fact that changed is said without any value: not in the answer, the log or the ledger")
    void personalData(CapturedOutput output) throws Exception {
        String person = "h-privacy";
        long before = headSequence();
        seen(person, facts("Name-Zq1", "Title-Zq1", "active", "2022-01-01", null));
        seen(person, facts("Name-Zq2", "Title-Zq1", "active", "2022-01-01", null));
        seen(person, facts("Name-Zq2", "Title-Zq2", "active", "2022-01-01", null));
        Map<String, String> more = facts("Name-Zq2", null, "active", "2022-01-01", null);
        more.put("shoe_zq_size", "Other-Zq3");
        seen(person, more);

        var response = send("GET", PATH + "?id=" + enc(id(person)), ISSUER.adminToken());

        assertThat(summary(JSON.readTree(response.body()))).containsExactly(
                "CHANGED 4 [other, title] {employment_status=active, hire_date=2022-01-01}",
                "CHANGED 3 [title] {employment_status=active, hire_date=2022-01-01}",
                "CHANGED 2 [display_name] {employment_status=active, hire_date=2022-01-01}",
                "FIRST_OBSERVED 1 [] {employment_status=active, hire_date=2022-01-01}");
        String events = DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || target_id || ' ' || payload::text, E'\\n') "
                + "FROM identivyr.ledger_event WHERE sequence > " + before);
        assertThat(events).contains("admin.identity.read SUCCESS " + named(id(person))).contains("\"view\":\"history\"").contains("\"returned\":4");
        // The id of the identity is random letters and digits: it can hold these two by chance.
        assertThat((response.body() + events).replace(id(person), "#").replace(named(id(person)), "#")).doesNotContainIgnoringCase("zq").doesNotContain(person);
        assertThat(events).doesNotContain("2022-01-01", "active");
        assertThat(output.getAll()).doesNotContainIgnoringCase("-zq").doesNotContain(person);
    }

    @Test
    @DisplayName("What the source did not give is absent among the values, not null")
    void valuesThatTheSourceDidNotGive() throws Exception {
        String person = "h-nothing-given";
        seen(person, Map.of("display_name", "Di"));
        assertThat(summary(history(person, ""))).containsExactly("FIRST_OBSERVED 1 [] {}");
    }

    @Test
    @DisplayName("The order is that of the publications, also when the dates of the connector go back")
    void theConnectorsClockGoesBack() throws Exception {
        String person = "h-clock";
        lab.advance(Duration.ofHours(1));
        Instant now = lab.now;
        lab.now = now.minus(Duration.ofDays(400));
        ProjectionLab.Run late = lab.run(HR).observed("source", EMPLOYEE, person, facts("Cy", null, "on-leave", "2020-01-01", null));
        lab.now = now;
        seen(person, facts("Cy", null, "active", "2020-01-01", null));
        lab.advance(Duration.ofHours(1));
        published(late.clockError(Duration.ofDays(-400)));

        JsonNode body = history(person, "");

        assertThat(summary(body)).extracting(s -> s.substring(0, s.indexOf('['))).containsExactly("CHANGED 2 ", "FIRST_OBSERVED 1 ");
        assertThat(Instant.parse(at(body, 0, "observedAt"))).isEqualTo(now.minus(Duration.ofDays(400))).isBefore(Instant.parse(at(body, 1, "observedAt")));
    }

    @Test
    @DisplayName("Pages follow each other without a gap or a repetition, also when a run is published between two of them")
    void pages() throws Exception {
        String person = "h-pages";
        for (int i = 1; i <= 7; i++) {
            seen(person, facts("Di", null, "s" + i, "2020-01-01", null));
        }
        JsonNode first = history(person, "&limit=3");
        seen(person, facts("Di", null, "s8", "2020-01-01", null));
        JsonNode second = history(person, "&limit=3&cursor=" + first.get("next").asString());
        JsonNode third = history(person, "&limit=3&cursor=" + second.get("next").asString());

        assertThat(versions(first)).containsExactly(7, 6, 5);
        assertThat(versions(second)).containsExactly(4, 3, 2);
        assertThat(versions(third)).containsExactly(1);
        assertThat(third.get("next").isNull()).isTrue();
        assertThat(versions(history(person, ""))).containsExactly(8, 7, 6, 5, 4, 3, 2, 1);
        assertThat(history(person, "&limit=8").get("next").isNull()).as("a full last page").isTrue();

        String other = "h-pages-other";
        seen(other, facts("Di", null, "active", "2020-01-01", null));
        assertThat(get(id(other), "&cursor=" + first.get("next").asString())).as("the cursor of another person").isEqualTo(400);
        for (String bad : List.of("&limit=0", "&limit=201", "&limit=x", "&limit=", "&cursor=x.y", "&cursor=")) {
            assertThat(get(id(person), bad)).as(bad).isEqualTo(400);
        }
        assertThat(get(id(person), "&limit=200")).isEqualTo(200);
        onlyJson(PATH + "?id=" + enc(id(person)));
    }

    @Test
    @DisplayName("Only platform administrators; an unknown person and a person of another source are the same 404")
    void access() throws Exception {
        String person = "h-access";
        seen(person, facts("Ed", null, "active", "2020-01-01", null));
        lab.advance(Duration.ofHours(1));
        published(lab.run(OTHER_HR).observed("source", EMPLOYEE, person, facts("Ed", null, "active", "2020-01-01", null)));
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        String path = PATH + "?id=" + enc(id(person));
        long before = headSequence();
        assertThat(send("GET", path, null).statusCode()).isEqualTo(401);
        assertThat(send("GET", path, viewer).statusCode()).isEqualTo(403);
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            assertThat(send(method, path, ISSUER.adminToken()).statusCode()).as(method).isEqualTo(403);
        }
        assertThat(DB.superuser("SELECT string_agg(target_id, ' ') FROM identivyr.ledger_event WHERE sequence > " + before))
                .contains(PATH).doesNotContain("unmapped");

        before = headSequence();
        assertThat(get(id("h-nobody"), "")).isEqualTo(404);
        assertThat(get(IdentityId.of(OTHER_HR, EMPLOYEE, person), "")).isEqualTo(404);
        assertThat(DB.superuser("SELECT string_agg(outcome || payload::text, ' ') FROM identivyr.ledger_event WHERE sequence > " + before))
                .contains("FAILURE").contains("unknown-identity").contains("\"view\":\"history\"");
        assertThat(get("not-an-identity", "")).isEqualTo(400);
        assertThat(send("GET", PATH, ISSUER.adminToken()).statusCode()).isEqualTo(400);

        int busy = service.withCapacity(() -> {
            try {
                return get(id(person), "");
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        assertThat(busy).isEqualTo(429);
        assertThat(get(id(person), "")).isEqualTo(200);
    }

    @Test
    @DisplayName("If the runs do not give the recorded presence there is no answer, and the log does not say of whom; reading writes nothing")
    void disagreement(CapturedOutput output) throws Exception {
        String person = "h-disagreement";
        seen(person, facts("Fay", null, "active", "2020-01-01", null));
        notSeen();
        String state = ProjectionApiIT.observationState();
        assertThat(get(id(person), "")).isEqualTo(200);
        assertThat(ProjectionApiIT.observationState()).isEqualTo(state);

        String row = " WHERE source_system = '" + HR + "' AND native_id = '" + person + "'";
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.source_object SET presence = 'OBSERVED'" + row);
        long before = headSequence();
        assertThat(get(id(person), "")).isEqualTo(503);
        assertThat(DB.superuser("SELECT outcome || ' ' || target_id || ' ' || payload FROM identivyr.ledger_event WHERE sequence > " + before))
                .isEqualTo("FAILURE " + named(id(person)) + " {\"refusal\":\"history-disagrees-with-recorded-state\",\"result\":\"refused\","
                        + "\"view\":\"history\"}");
        // The answer is the same without the ledger, but then what failed is the record.
        DB.superuser("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app");
        try {
            int said = output.getAll().split("the published runs do not give", -1).length;
            assertThat(get(id(person), "")).isEqualTo(503);
            assertThat(output.getAll().split("the published runs do not give", -1)).hasSize(said);
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.ledger_event TO identivyr_app");
        }
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.source_object SET presence = 'NOT_OBSERVED_IN_COMPLETE_RUN'"
                + ", current_version = 2" + row);
        assertThat(get(id(person), "")).isEqualTo(503);
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.source_object SET current_version = 1" + row);
        assertThat(get(id(person), "")).isEqualTo(200);
        assertThat(output.getAll()).contains("the published runs do not give the recorded presence of a person").doesNotContain(person)
                .doesNotContain(id(person));
    }

    @Test
    @DisplayName("On random runs the history says, after each of them, exactly what the store recorded")
    void randomRuns() throws Exception {
        Map<Change, Integer> steps = new EnumMap<>(Change.class);
        for (int seed = 0; seed < 12; seed++) {
            random(seed, steps);
        }
        // Not a comparison of histories in which nothing happens.
        assertThat(steps.keySet()).containsExactlyInAnyOrder(Change.values());
        assertThat(steps.values()).allMatch(n -> n >= 12);
    }

    private void random(int seed, Map<Change, Integer> counted) throws Exception {
        Random random = new Random(seed);
        String source = ProjectionLab.key("history-random");
        ProjectionLab own = lab(source);
        List<String> people = List.of("r1", "r2", "r3", "r4");
        // What the store recorded, step by step: presence and version after each run that changed one of them.
        Map<String, List<String>> recorded = new TreeMap<>();
        for (int i = 0; i < 25; i++) {
            own.advance(Duration.ofMinutes(10));
            ProjectionLab.Run run = own.run(source);
            boolean wide = random.nextInt(3) == 0;
            if (wide) {
                run.boundary("source hr.employee", "source hr.org-unit");
            }
            if (random.nextInt(5) == 0) {
                run.instance("hr-2");
            }
            if (random.nextInt(6) == 0) {
                run.incremental();
            }
            switch (random.nextInt(8)) {
                case 0 -> run.status("source", EMPLOYEE, CoverageStatus.PARTIAL);
                case 1 -> run.consistency("source", EMPLOYEE, ConsistencyClass.FUZZY);
                case 2 -> run.consistency("source", EMPLOYEE, ConsistencyClass.BRACKETED);
                case 3 -> {
                    if (wide) {
                        run.status("source", "hr.org-unit", CoverageStatus.PARTIAL);
                    }
                }
                default -> { }
            }
            if (random.nextInt(9) == 0) {
                run.fail();
            } else {
                for (String person : people) {
                    if (random.nextInt(5) < 3) {
                        run.observed("source", EMPLOYEE, person, facts("N" + random.nextInt(2), null, "s" + random.nextInt(2), "2020-01-01", null));
                    }
                }
                run.publish();
            }
            Map<String, String> stored = new TreeMap<>();
            try (Connection c = own.dataSource.getConnection(); Statement s = c.createStatement();
                    ResultSet r = s.executeQuery("SELECT native_id, presence || ' ' || current_version FROM source_object WHERE source_system = '"
                            + source + "'")) {
                while (r.next()) {
                    stored.put(r.getString(1), r.getString(2));
                }
            }
            for (String person : people) {
                String now = stored.getOrDefault(person, "");
                Optional<Page> page = reader.read(source, IdentityId.of(source, EMPLOYEE, person), Optional.empty(), 200);
                assertThat(page.isPresent()).isEqualTo(!now.isBlank());
                if (now.isBlank()) {
                    continue;
                }
                List<String> steps = recorded.computeIfAbsent(person, k -> new ArrayList<>());
                if (steps.isEmpty() || !steps.getLast().equals(now)) {
                    steps.add(now);
                }
                assertThat(derived(page.get())).as("seed " + seed + ", run " + i + ", " + person).isEqualTo(steps);
            }
        }
        for (String person : recorded.keySet()) {
            reader.read(source, IdentityId.of(source, EMPLOYEE, person), Optional.empty(), 200).orElseThrow().entries()
                    .forEach(e -> counted.merge(e.change(), 1, Integer::sum));
        }
    }

    /** The presence and version after each step of the history, oldest first. */
    private static List<String> derived(Page page) {
        List<String> out = new ArrayList<>();
        int version = 0;
        for (Entry e : page.entries().reversed()) {
            version = e.version().orElse(version);
            out.add((e.change() == Change.NOT_OBSERVED ? "NOT_OBSERVED_IN_COMPLETE_RUN " : "OBSERVED ") + version);
        }
        return out;
    }

    @Test
    @DisplayName("A run that reports another identity of the source is not comparable")
    void anotherIdentityOfTheSource() {
        String source = ProjectionLab.key("history-identity");
        ProjectionLab own = lab(source);
        own.run(source).observed("source", EMPLOYEE, "i1", facts("Hal", null, "active", "2020-01-01", null)).publish();
        String id = IdentityId.of(source, EMPLOYEE, "i1");
        own.advance(Duration.ofHours(1));
        assertThat(own.run(source).reports("id-1").publish()).isEqualTo("PUBLISHED");
        assertThat(reader.read(source, id, Optional.empty(), 10).orElseThrow().entries()).hasSize(1);
    }

    @Test
    @DisplayName("A run recorded without a boundary is comparable with none")
    void runsWithoutABoundary() {
        String source = ProjectionLab.key("history-old");
        ProjectionLab own = lab(source);
        ProjectionLab.Run old = own.run(source).observed("source", EMPLOYEE, "o1", facts("Gil", null, "active", "2020-01-01", null));
        old.publish();
        own.makePreV3(old.id);
        own.advance(Duration.ofHours(1));
        own.run(source).publish();
        String id = IdentityId.of(source, EMPLOYEE, "o1");
        assertThat(reader.read(source, id, Optional.empty(), 10).orElseThrow().entries()).hasSize(1);

        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.source_object_version WHERE run_id = '" + old.id.value() + "'");
        assertThatThrownBy(() -> reader.read(source, id, Optional.empty(), 10)).isInstanceOf(HistoryUnavailableException.class)
                .hasMessageNotContaining("o1");
    }

    @Test
    @DisplayName("A run of another type of connector is not comparable")
    void anotherTypeOfConnector() {
        String source = ProjectionLab.key("history-type");
        ProjectionLab own = lab(source);
        assertThat(own.run(source).observed("source", EMPLOYEE, "t1", facts("Ida", null, "active", "2020-01-01", null)).publish()).isEqualTo("PUBLISHED");
        own.configure(source, "hr-1", "hr-other", null, grant("source", List.of(EMPLOYEE), List.of()));
        own.advance(Duration.ofHours(1));
        assertThat(own.run(source).publish()).isEqualTo("PUBLISHED");
        assertThat(reader.read(source, IdentityId.of(source, EMPLOYEE, "t1"), Optional.empty(), 10).orElseThrow().entries()).hasSize(1);
    }

    @Test
    @DisplayName("A run that is published while the history is read changes nothing in that answer")
    void oneSnapshot() {
        String source = ProjectionLab.key("history-snapshot");
        ProjectionLab own = lab(source);
        own.run(source).observed("source", EMPLOYEE, "s1", facts("Jo", null, "active", "2020-01-01", null)).publish();
        own.advance(Duration.ofHours(1));
        List<String> published = new ArrayList<>();
        // The person is read first, the runs after: in between, a run no longer sees the person.
        DataSource between = proxy(DataSource.class, own.dataSource, "getConnection", c -> proxy(Connection.class, (Connection) c, "prepareStatement", s -> {
            if (published.isEmpty() && s.toString().contains("FROM observation_run")) {
                published.add(own.run(source).publish());
            }
            return s;
        }));
        String id = IdentityId.of(source, EMPLOYEE, "s1");
        Page during = new IdentityHistoryReader(between).read(source, id, Optional.empty(), 10).orElseThrow();
        assertThat(published).containsExactly("PUBLISHED");
        assertThat(during.presence()).isEqualTo("OBSERVED");
        assertThat(during.entries()).hasSize(1);
        assertThat(reader.read(source, id, Optional.empty(), 10).orElseThrow().entries()).hasSize(2);
    }

    /** {@code target}, with {@code then} applied to what {@code method} returns. */
    private static <T> T proxy(Class<T> type, T target, String method, UnaryOperator<Object> then) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, args) -> {
            try {
                Object result = m.invoke(target, args);
                return m.getName().equals(method) ? then.apply(result) : result;
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }));
    }

    // --- Helpers ----------------------------------------------------------------------------------

    private static String id(String person) {
        return IdentityId.of(HR, EMPLOYEE, person);
    }

    /** As the ledger names it (ADR-065). */
    private static String named(String identity) {
        return ViewedObjects.read(PlatformTestDatabase.VIEWED_OBJECT_KEYS).identity(identity).id();
    }

    private static List<String> summary(JsonNode body) {
        return body.get("entries").valueStream().map(e -> {
            Map<String, String> values = new TreeMap<>();
            e.get("values").properties().forEach(p -> values.put(p.getKey(), p.getValue().asString()));
            return e.get("change").asString() + " " + (e.get("version").isNull() ? "null" : e.get("version").asInt()) + " "
                    + e.get("changed").valueStream().map(JsonNode::asString).toList() + " " + (e.get("values").isNull() ? "null" : values);
        }).toList();
    }

    private static List<Integer> versions(JsonNode body) {
        return body.get("entries").valueStream().filter(e -> !e.get("version").isNull()).map(e -> e.get("version").asInt()).toList();
    }

    private static String at(JsonNode body, int entry, String field) {
        return body.get("entries").get(entry).get(field).asString();
    }

    private JsonNode history(String person, String more) throws Exception {
        var response = send("GET", PATH + "?id=" + enc(id(person)) + more, ISSUER.adminToken());
        assertThat(response.statusCode()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private int get(String id, String more) throws Exception {
        return send("GET", PATH + "?id=" + enc(id) + more, ISSUER.adminToken()).statusCode();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private HttpResponse<String> send(String method, String path, String token) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Who accepts no JSON gets no answer, and no refusal either. */
    private void onlyJson(String path) throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + ISSUER.adminToken()).header("Accept", "application/xml").build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).as(path).isEqualTo(406);
        assertThat(r.body()).as(path).isEmpty();
    }
}
