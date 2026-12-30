package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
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
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The time of a page of the neighbours over HTTP (UIR-005), opt-in: {@code -Didentivyr.neighbours.performance=true}, with
 * {@code -DargLine=-Xmx512m} for the memory that the documents ask. A directory of Medium size, with a group of 2,500 members and
 * one that has everybody, among other sources as large. The results go to {@code target/neighbour-performance.md} and are
 * indicative for this host only.
 */
@EnabledIfSystemProperty(named = "identivyr.neighbours.performance", matches = "true")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NeighbourPerformanceIT {

    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    static final int USERS = 25_000;
    static final int MEMBERS = 2_500;

    private final HttpClient http = HttpClient.newHttpClient();
    private final StringBuilder out = new StringBuilder();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void close() {
        ISSUER.close();
        DB.close();
    }

    @Test
    void measure() throws Exception {
        ProjectionLab lab = new ProjectionLab(DB);
        lab.now = Instant.now().minus(Duration.ofHours(1));
        out.append("# Neighbours of one object (UIR-005)\n\nHost: ").append(Runtime.getRuntime().availableProcessors()).append(" logical CPUs, heap ")
                .append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB. ").append(USERS + 100).append(" objects and ").append(2 * USERS)
                .append(" relationships for each source. Times over HTTP, ms.\n\n| When | What | Requests | Median | 95% | Longest |\n| --- | --- | --- | --- | --- | --- |\n");
        for (String source : List.of("first", "second", "third")) {
            directory(lab, source);
        }
        DB.superuser("ANALYZE");
        directory(lab, "measured");
        pages("just published, no statistics of it");
        directory(lab, "measured");
        DB.superuser("ANALYZE");
        pages("second collection, with statistics");
        whoLooked();
        Files.writeString(Path.of("target", "neighbour-performance.md"), out.toString());
        System.out.println(out);
    }

    private void pages(String when) throws Exception {
        ask("team", "", 5); // the first requests warm the process up
        for (String more : List.of("&limit=50", "&limit=200", "&limit=20&direction=in&relationshipType=ad.member-of")) {
            row(when, "first page of 2,500 members, `" + more.substring(1) + "`", times(40, () -> get("team", more)));
        }
        row(when, "first page of everybody (" + USERS + "), 50 entries", times(20, () -> get("everybody", "&direction=in")));
        row(when, "the groups of one user", times(40, () -> get("ad.user", "u7", "")));
        List<Long> all = new ArrayList<>();
        Set<String> members = new HashSet<>();
        String cursor = "";
        do {
            long start = System.nanoTime();
            HttpResponse<String> r = get("team", "&limit=200&direction=in&relationshipType=ad.member-of" + cursor);
            all.add((System.nanoTime() - start) / 1_000_000);
            assertThat(r.statusCode()).isEqualTo(200);
            JsonNode page = JsonMapper.shared().readTree(r.body());
            assertThat(page.get("matching").asInt()).isEqualTo(MEMBERS);
            page.get("neighbours").forEach(n -> assertThat(members.add(n.get("neighbour").get("nativeId").asString())).isTrue());
            cursor = page.get("next").isNull() ? null : "&cursor=" + enc(page.get("next").asString());
        } while (cursor != null);
        assertThat(members).hasSize(MEMBERS);
        row(when, "each page of all 2,500 members, 200 entries", all);
        try (ExecutorService four = Executors.newFixedThreadPool(4)) {
            List<Future<List<Long>>> running = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                running.add(four.submit(() -> times(25, () -> get("team", "&limit=200"))));
            }
            List<Long> together = new ArrayList<>();
            for (Future<List<Long>> f : running) {
                together.addAll(f.get());
            }
            row(when, "four at once without pauses, 200 entries", together);
        }
    }

    /** A search for one object (ADR-065) in 100,000 records: half name an object with a key, half are of before and are compared by their content. */
    private void whoLooked() throws Exception {
        DB.superuser("SET session_replication_role = replica; INSERT INTO identivyr.ledger_event SELECT n, gen_random_uuid(), 'AUDIT', 'admin.projection.read', 1, "
                + "now(), 'HUMAN', 'person-' || n % 100, 'c-' || n, 'identivyr-core', 'admin-api', CASE n % 2 WHEN 0 THEN 'observed_object' ELSE 'source_system' END, "
                + "CASE n % 2 WHEN 0 THEN 'v1.0123456789abcdef.' || repeat(md5(n::text), 2) ELSE 'measured' END, 'SUCCESS', "
                + "'{\"returned\":50,\"text\":\"' || repeat(md5(n::text), 10) || '\",\"view\":\"neighbours\"}', '{}', 1, "
                + "decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex') FROM generate_series((SELECT last_sequence + 1 FROM identivyr.ledger_head), 100000) n; "
                + "UPDATE identivyr.ledger_head SET last_sequence = 100000");
        String all = "/api/v1/admin/audit-events?after=50000&";
        for (String more : List.of("actorId=nobody", "objectSource=measured&objectType=ad.group&objectNativeId=team")) {
            row("ledger of 100,000", "25,000 records searched, `" + more + "`", times(40, () -> send(all + more)));
        }
    }

    private void ask(String group, String more, int times) throws Exception {
        for (int i = 0; i < times; i++) {
            assertThat(get(group, more).statusCode()).isEqualTo(200);
        }
    }

    private static List<Long> times(int n, Callable<HttpResponse<String>> request) throws Exception {
        List<Long> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            long start = System.nanoTime();
            assertThat(request.call().statusCode()).isEqualTo(200);
            out.add((System.nanoTime() - start) / 1_000_000);
        }
        return out;
    }

    private void row(String when, String what, List<Long> times) {
        List<Long> t = new ArrayList<>(times);
        Collections.sort(t);
        out.append("| ").append(when).append(" | ").append(what).append(" | ").append(t.size()).append(" | ").append(t.get(t.size() / 2)).append(" | ")
                .append(t.get((int) Math.ceil(t.size() * 0.95) - 1)).append(" | ").append(t.getLast()).append(" |\n");
    }

    /** Everybody is in one group and in one of 98 others; 2,500 are in the team too, instead of the other. */
    private static void directory(ProjectionLab lab, String source) {
        lab.configure(source, source + "-1", "active-directory", "domain-" + source,
                grant("subtree:dc=lab", List.of("ad.group", "ad.user"), List.of("ad.member-of", "ad.primary-group")));
        ProjectionLab.Run run = lab.run(source).object("subtree:dc=lab", "ad.group", "everybody").object("subtree:dc=lab", "ad.group", "team");
        for (int g = 0; g < 98; g++) {
            run.object("subtree:dc=lab", "ad.group", "g" + g);
        }
        for (int u = 0; u < USERS; u++) {
            run.object("subtree:dc=lab", "ad.user", "u" + u, "sam_account_name", "account" + u, "distinguished_name", "CN=account" + u + ",OU=People,DC=lab");
            run.relationship("subtree:dc=lab", "ad.primary-group", "ad.user", "u" + u, "ad.group", "everybody");
            run.relationship("subtree:dc=lab", "ad.member-of", "ad.user", "u" + u, "ad.group", u % 10 == 0 ? "team" : "g" + u % 98);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(5));
    }

    private HttpResponse<String> get(String group, String more) throws Exception {
        return get("ad.group", group, more);
    }

    private HttpResponse<String> get(String type, String nativeId, String more) throws Exception {
        return send("/api/v1/admin/projection/sources/measured/neighbours?type=" + type + "&nativeId=" + nativeId + more);
    }

    private HttpResponse<String> send(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Authorization", "Bearer " + ISSUER.adminToken()).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
