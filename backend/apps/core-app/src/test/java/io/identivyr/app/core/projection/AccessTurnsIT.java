package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.api.AccessController;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The turns of the questions about access through the full HTTP stack (ADR-056 §10). The place is held by the test. The
 * source of the questions does not exist: such a question needs the place, reads the database, and ends with 422.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DirtiesContext
@Timeout(120)
class AccessTurnsIT {

    private static final int LINE = 3;
    private static final Duration WAIT = Duration.ofSeconds(6);
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final String ANSWERED = "422 unknown-source";
    private static final String REFUSED = "429 evaluation-running";

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    /** Whose questions read their source, in this order. Each reads it once, while it has the place. */
    private static final List<String> READERS = new CopyOnWriteArrayList<>();

    @TestConfiguration(proxyBeanMethods = false)
    static class Watched {

        @Bean
        @Primary
        SourceLoader watchedLoader(JdbcCurrentStateProjection projection) {
            return new SourceLoader(watched(projection), new SourceLoader.Bounds(1, 1000, 1000, 100, Duration.ofSeconds(10)));
        }

        private static CurrentStateProjection watched(CurrentStateProjection projection) {
            return (CurrentStateProjection) Proxy.newProxyInstance(CurrentStateProjection.class.getClassLoader(),
                    new Class<?>[] {CurrentStateProjection.class}, (proxy, method, arguments) -> {
                        Authentication caller = SecurityContextHolder.getContext().getAuthentication();
                        if (caller != null) {
                            READERS.add(caller.getName());
                        }
                        try {
                            return method.invoke(projection, arguments);
                        } catch (InvocationTargetException e) {
                            throw e.getCause();
                        }
                    });
        }
    }

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private AccessEvaluationService service;
    @Autowired
    private DataSource dataSource;
    @Autowired
    private ConfigurableApplicationContext core;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.access.api.max-waiting", () -> String.valueOf(LINE));
        registry.add("identivyr.access.api.max-wait", () -> WAIT.toMillis() + "ms");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    @Order(1)
    @DisplayName("Questions wait without a database connection and are answered in order of arrival; a second one of an account and one too many are refused")
    void inTurn() throws Exception {
        List<CompletableFuture<String>> waiting = new ArrayList<>();
        try (Place place = new Place()) {
            for (String who : List.of("anna", "bruno", "carla")) {
                // The inverse question waits in the same line.
                waiting.add(ask(who, who.equals("bruno") ? AccessController.INVERSE_EVALUATIONS_PATH : AccessController.EVALUATIONS_PATH));
                waitFor(() -> service.waiting() == waiting.size());
            }
            HikariDataSource pool = dataSource.unwrap(HikariDataSource.class);
            waitFor(() -> pool.getHikariPoolMXBean().getActiveConnections() == 0);
            long start = System.nanoTime();
            assertThat(ask("anna", AccessController.EVALUATIONS_PATH).get(5, TimeUnit.SECONDS)).isEqualTo(REFUSED);
            assertThat(ask("dario", AccessController.EVALUATIONS_PATH).get(5, TimeUnit.SECONDS)).isEqualTo(REFUSED);
            HttpResponse<String> page = http.send(request("dario", AccessController.CAPABILITIES_PATH).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertThat(page.statusCode()).as("other pages while the line is full").isEqualTo(200);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(WAIT);
            assertThat(waiting).noneMatch(CompletableFuture::isDone);
        }
        for (CompletableFuture<String> w : waiting) {
            assertThat(w.get(10, TimeUnit.SECONDS)).isEqualTo(ANSWERED);
        }
        // Not the order of the audit events: they are written after the place is handed on.
        assertThat(READERS).containsExactly("anna", "bruno", "carla");
        assertThat(free()).isTrue();
    }

    @Test
    @Order(2)
    @DisplayName("Whoever waits too long is refused as before, with Retry-After, and nothing is left behind")
    void tooLate() throws Exception {
        try (Place place = new Place()) {
            long start = System.nanoTime();
            HttpResponse<String> r = http.send(question("anna", AccessController.EVALUATIONS_PATH), HttpResponse.BodyHandlers.ofString());
            assertThat(outcome(r)).isEqualTo(REFUSED);
            assertThat(r.headers().firstValue("Retry-After")).contains("5");
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(WAIT, WAIT.plusSeconds(5));
            assertThat(service.waiting()).isZero();
        }
        assertThat(free()).isTrue();
    }

    @Test
    @Order(3)
    @DisplayName("A caller that closes its connection leaves the line at once, by an orderly end and by a reset")
    void gone() throws Exception {
        try (Place place = new Place()) {
            for (boolean reset : new boolean[] {false, true}) {
                try (Socket caller = raw("anna")) {
                    waitFor(() -> service.waiting() == 1);
                    Thread.sleep(700); // looked at more than once, and still there
                    assertThat(service.waiting()).isEqualTo(1);
                    if (reset) {
                        caller.setSoLinger(true, 0);
                    }
                }
                long start = System.nanoTime();
                waitFor(() -> service.waiting() == 0);
                assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
            }
        }
        assertThat(ask("anna", AccessController.EVALUATIONS_PATH).get(5, TimeUnit.SECONDS)).isEqualTo(ANSWERED);
    }

    @Test
    @Order(4)
    @DisplayName("A caller that has already sent its next request is not gone, and gets both answers")
    void nextRequestAlreadySent() throws Exception {
        try (Socket caller = new Socket("127.0.0.1", port)) {
            caller.setSoTimeout(10_000);
            try (Place place = new Place()) {
                send(caller, "anna");
                waitFor(() -> service.waiting() == 1);
                send(caller, "anna"); // arrives while the first one waits
                Thread.sleep(700);
                assertThat(service.waiting()).isEqualTo(1);
            }
            String answers = "";
            InputStream in = caller.getInputStream();
            byte[] buffer = new byte[8192];
            while (answers.split("unknown-source", -1).length < 3) {
                int n = in.read(buffer);
                assertThat(n).as(answers).isPositive();
                answers += new String(buffer, 0, n, StandardCharsets.UTF_8);
            }
            assertThat(answers.split("HTTP/1.1 422", -1)).hasSize(3);
        }
    }

    @Test
    @Order(5)
    @DisplayName("When the core stops, whoever waits is refused at once")
    void stop() throws Exception {
        try (Place place = new Place()) {
            CompletableFuture<String> waiting = ask("anna", AccessController.EVALUATIONS_PATH);
            waitFor(() -> service.waiting() == 1);
            long start = System.nanoTime();
            core.publishEvent(new ContextClosedEvent(core)); // what a stop does first, before the web server waits for its requests
            assertThat(waiting.get(10, TimeUnit.SECONDS)).isEqualTo(REFUSED);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(4)); // before its wait is over
        }
    }

    /** Holds the only place until it is closed. */
    private final class Place implements AutoCloseable {

        private final CountDownLatch release = new CountDownLatch(1);
        private final CompletableFuture<Void> holder;

        Place() throws InterruptedException {
            CountDownLatch held = new CountDownLatch(1);
            holder = CompletableFuture.runAsync(() -> service.withPlace(() -> {
                held.countDown();
                try {
                    return release.await(60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }));
            assertThat(held.await(5, TimeUnit.SECONDS)).isTrue();
        }

        @Override
        public void close() {
            release.countDown();
            holder.join();
        }
    }

    private boolean free() {
        return service.withPlace(() -> true);
    }

    private CompletableFuture<String> ask(String who, String path) {
        return http.sendAsync(question(who, path), HttpResponse.BodyHandlers.ofString()).thenApply(AccessTurnsIT::outcome);
    }

    private static String outcome(HttpResponse<String> r) {
        String code = r.body().replaceAll("(?s).*\"code\"\\s*:\\s*\"([^\"]*)\".*", "$1");
        return r.statusCode() + " " + code;
    }

    private HttpRequest question(String who, String path) {
        return request(who, path).header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body(path))).build();
    }

    private HttpRequest.Builder request(String who, String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(60)).header("Authorization", "Bearer " + token(who));
    }

    private static String token(String who) {
        return ISSUER.token(claims -> claims.subject(who));
    }

    private static String body(String path) {
        String request = "\"request\":{\"verb\":\"get\",\"apiGroup\":\"\",\"resource\":\"pods\",\"namespace\":\"a\"}";
        return path.equals(AccessController.INVERSE_EVALUATIONS_PATH)
                ? "{\"format\":\"inverse-access-question/1\",\"domain\":\"kubernetes-rbac\",\"source\":\"no-such-source\"," + request + "}"
                : "{\"format\":\"access-question/1\",\"domain\":\"kubernetes-rbac\",\"source\":\"no-such-source\",\"subject\":{\"kind\":\"user\",\"name\":\"x\"},"
                        + request + "}";
    }

    private Socket raw(String who) throws IOException {
        Socket caller = new Socket("127.0.0.1", port);
        send(caller, who);
        return caller;
    }

    private static void send(Socket caller, String who) throws IOException {
        String body = body(AccessController.EVALUATIONS_PATH);
        caller.getOutputStream().write(("POST " + AccessController.EVALUATIONS_PATH + " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer "
                + token(who) + "\r\nContent-Length: " + body.length() + "\r\n\r\n" + body).getBytes(StandardCharsets.UTF_8));
    }

    private static void waitFor(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            assertThat(System.nanoTime()).as("waited in vain").isLessThan(end);
            Thread.sleep(10);
        }
    }
}
