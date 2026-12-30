package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.platform.security.metrics.MetricsConfiguration;
import io.identivyr.platform.security.requests.Claim.Kind;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.apache.catalina.util.ServerInfo;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** {@link RequestLimits}, {@link GuardedProtocol} and {@link UnreadBody} on a real server, with real connections. */
@Timeout(60)
class RequestLimitsServerTest {

    private static final int THREADS = 20;
    private static final int CONNECTIONS = 100;

    private ConfigurableApplicationContext context;
    private int port;
    private final List<Socket> sockets = new ArrayList<>();
    private final Executor pool = Executors.newVirtualThreadPerTaskExecutor();

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @Import({RequestLimitsConfiguration.class, MetricsConfiguration.class})
    @RestController
    static class Program {

        final AtomicInteger inside = new AtomicInteger();
        volatile CountDownLatch hold = new CountDownLatch(1);

        @Bean
        SecurityFilterChain all(HttpSecurity http) throws Exception {
            return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).csrf(c -> c.disable()).build();
        }

        @RequestMapping("/ok")
        String ok() {
            return "ok";
        }

        @RequestMapping({"/hold", "/stop", "/return", "/slow-probe", "/file"})
        String hold() throws InterruptedException {
            inside.incrementAndGet();
            hold.await(30, TimeUnit.SECONDS);
            return "held";
        }

        @PostMapping("/echo")
        String echo(@RequestBody String body) {
            return "read " + body.length();
        }

        @Bean
        RequestRules rules() {
            return new RequestRules() {
                @Override
                public Claim claim(HttpServletRequest request) {
                    String who = request.getHeader("Person");
                    return switch (request.getRequestURI()) {
                        case "/open" -> Claim.of(Kind.OPEN);
                        case "/probe", "/slow-probe" -> Claim.of(Kind.PROBE);
                        case "/file" -> Claim.of(Kind.FILE);
                        case "/return" -> Claim.of(Kind.RETURN);
                        case "/stop" -> new Claim(Kind.STOP, who);
                        default -> who == null ? Claim.of(Kind.STRANGER) : new Claim(Kind.PERSON, who);
                    };
                }

                @Override
                public boolean refusedWithBody(HttpServletRequest request, HttpServletResponse response) {
                    if (request.getRequestURI().equals("/echo")) {
                        response.setStatus(403);
                        return true;
                    }
                    return false;
                }

                @Override
                public void tooMany(HttpServletRequest request, HttpServletResponse response, Claim claim) throws IOException {
                    response.getOutputStream().write("too many".getBytes(StandardCharsets.US_ASCII));
                }
            };
        }
    }

    @BeforeEach
    void start() {
        start("identivyr.requests.limits.stranger.at-once=20");
    }

    private void start(String... more) {
        stop();
        List<String> settings = new ArrayList<>(List.of("server.port=0", "server.address=127.0.0.1", "server.forward-headers-strategy=none",
                "server.tomcat.threads.max=" + THREADS, "server.tomcat.connection-timeout=20s", "spring.main.banner-mode=off",
                "identivyr.requests.limits.stranger.per-minute=1", "identivyr.requests.limits.stranger.at-once=1000",
                "identivyr.requests.limits.probe.per-minute=1", "identivyr.requests.limits.probe.at-once=3",
                "identivyr.requests.limits.person.per-minute=1", "identivyr.requests.limits.person.at-once=100",
                "identivyr.requests.limits.not-allowed.per-minute=1", "identivyr.requests.limits.not-allowed.at-once=2",
                "identivyr.requests.limits.strangers-at-once=4", "identivyr.requests.limits.person-at-once=5",
                "identivyr.requests.limits.returns-at-once=2", "identivyr.requests.limits.connections=" + CONNECTIONS));
        settings.addAll(List.of(more));
        Map<String, String> last = new LinkedHashMap<>(); // the later of two is the one that counts
        settings.forEach(s -> last.put(s.substring(0, s.indexOf('=')), "--" + s));
        context = SpringApplication.run(Program.class, last.values().toArray(String[]::new));
        port = Integer.parseInt(context.getEnvironment().getProperty("local.server.port"));
    }

    @AfterEach
    void stop() {
        if (context != null) {
            context.getBean(Program.class).hold.countDown();
            context.close();
            context = null;
        }
        sockets.forEach(RequestLimitsServerTest::close);
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            // closed already
        }
    }

    // --- The counts

    @Test
    void whoHasNotSignedInCountsByAddressAndTakesNothingFromPeople() {
        for (int i = 0; i < 20; i++) {
            assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
        }
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 429").contains("Retry-After: 60", "too many");
        assertThat(get("/ok", "anna")).startsWith("HTTP/1.1 200");
        assertThat(get("/open", null)).as("never refused").startsWith("HTTP/1.1 404");
        for (int i = 0; i < 3; i++) {
            assertThat(get("/probe", null)).as("another count").startsWith("HTTP/1.1 404");
        }
        assertThat(get("/probe", null)).startsWith("HTTP/1.1 429");
    }

    @Test
    void theAddressThatAClientWritesChangesNothing() {
        for (int i = 0; i < 20; i++) {
            get("/ok", null);
        }
        assertThat(ask("GET /ok HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 198.51.100.1\r\nForwarded: for=198.51.100.2\r\nConnection: close\r\n\r\n"))
                .startsWith("HTTP/1.1 429");
    }

    @Test
    void behindTheIntermediaryEachAddressHasItsOwnCount() {
        start("identivyr.requests.limits.stranger.at-once=1", "identivyr.requests.trusted-intermediary=127.0.0.1");
        for (String from : List.of("198.51.100.1", "198.51.100.2")) {
            String request = "GET /ok HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: " + from + "\r\nConnection: close\r\n\r\n";
            assertThat(ask(request)).startsWith("HTTP/1.1 200");
            assertThat(ask(request)).startsWith("HTTP/1.1 429");
        }
    }

    @Test
    void onePersonTakesNothingFromAnother() {
        for (int i = 0; i < 100; i++) {
            get("/ok", "anna");
        }
        assertThat(get("/ok", "anna")).startsWith("HTTP/1.1 429");
        assertThat(get("/ok", "bruno")).startsWith("HTTP/1.1 200");
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
        context.getBean(Program.class).hold.countDown();
        assertThat(get("/stop", "anna")).as("stopping is outside every count").startsWith("HTTP/1.1 200");
    }

    @Test
    void whatOnePersonMayNotDoIsRefusedInFullOnlyAFewTimes() throws IOException {
        RequestLimits limits = context.getBean(RequestLimits.class);
        var answer = new MockHttpServletResponse();
        assertThat(limits.mayBeRefused("anna", new MockHttpServletRequest(), answer)).isTrue();
        assertThat(limits.mayBeRefused("anna", new MockHttpServletRequest(), answer)).isTrue();
        assertThat(answer.getStatus()).isEqualTo(200);
        assertThat(limits.mayBeRefused("anna", new MockHttpServletRequest(), answer)).isFalse();
        assertThat(answer.getStatus()).isEqualTo(429);
        assertThat(answer.getHeader("Retry-After")).isEqualTo("60");
        assertThat(limits.mayBeRefused("bruno", new MockHttpServletRequest(), new MockHttpServletResponse())).isTrue();
    }

    @Test
    void thePortsOfTheServicesAreLeftOut() {
        var request = new MockHttpServletRequest();
        assertThat(context.getBean(RequestLimits.class).shouldNotFilter(request)).isFalse();
        request.setSecure(true);
        assertThat(context.getBean(RequestLimits.class).shouldNotFilter(request)).isTrue();
    }

    @Test
    void theMeasureSaysHowManyAndWhy() {
        for (int i = 0; i < 25; i++) {
            get("/ok", null);
        }
        assertThat(context.getBean(Refusals.class)).hasFieldOrPropertyWithValue("total", Map.of(Refusals.Reason.ADDRESS, 5L));
    }

    // --- At the same time

    @Test
    void strangersLeaveThreadsToPeople() throws Exception {
        for (int i = 0; i < 4; i++) {
            open("GET /hold HTTP/1.1\r\nHost: a\r\n\r\n");
        }
        inside(4);
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 429").contains("Retry-After: 1");
        assertThat(get("/ok", "anna")).startsWith("HTTP/1.1 200");
        context.getBean(Program.class).hold.countDown();
        Thread.sleep(200);
        assertThat(get("/ok", null)).as("the places come back").startsWith("HTTP/1.1 200");
    }

    @Test
    void onePersonLeavesThreadsToOthers() throws Exception {
        for (int i = 0; i < 5; i++) {
            open("GET /hold HTTP/1.1\r\nHost: a\r\nPerson: anna\r\n\r\n");
        }
        inside(5);
        assertThat(get("/ok", "anna")).startsWith("HTTP/1.1 429");
        assertThat(get("/ok", "bruno")).startsWith("HTTP/1.1 200");
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
    }

    @Test
    void filesAndProbesLeaveThreadsToo() throws Exception {
        open("GET /slow-probe HTTP/1.1\r\nHost: a\r\n\r\n");
        for (int i = 0; i < 4; i++) {
            open("GET /file HTTP/1.1\r\nHost: a\r\n\r\n");
        }
        inside(5);
        assertThat(get("/slow-probe", null)).startsWith("HTTP/1.1 429");
        assertThat(get("/file", null)).startsWith("HTTP/1.1 429");
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
    }

    /** Two people, each within their own limit, together all that there is. */
    @Test
    void whenAllIsTakenSomebodyCanStillSignInAskAndStop() throws Exception {
        start("server.tomcat.threads.max=40", "identivyr.requests.limits.person-at-once=20");
        for (int i = 0; i < 40; i++) {
            open("GET /hold HTTP/1.1\r\nHost: a\r\nPerson: p" + i % 2 + "\r\n\r\n");
        }
        inside(36); // 40, less 4 that are kept and 2 for the sign-ins, and one of each person besides
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 429").contains("Retry-After: 1");
        assertThat(get("/file", null)).startsWith("HTTP/1.1 429");
        assertThat(get("/ok", "anna")).as("the page").startsWith("HTTP/1.1 200");
        var answers = Stream.of(get(pool, "/return", null), get(pool, "/stop", "anna"), get(pool, "/hold", "anna")).toList();
        inside(39);
        assertThat(get("/ok", "anna")).as("a second one at the same time").startsWith("HTTP/1.1 429");
        context.getBean(Program.class).hold.countDown();
        assertThat(answers.stream().map(CompletableFuture::join)).allMatch(a -> a.startsWith("HTTP/1.1 200"));
        assertThat(get("/ok", "p0")).as("the places come back").startsWith("HTTP/1.1 200");
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
    }

    private CompletableFuture<String> get(Executor with, String path, String person) {
        return CompletableFuture.supplyAsync(() -> get(path, person), with);
    }

    @Test
    void numbersThatLeaveNoThreadStopTheStart() {
        for (String more : List.of("strangers-at-once=6", "returns-at-once=5", "person-at-once=8")) {
            assertThatThrownBy(() -> start("identivyr.requests.limits." + more)).as(more).rootCause()
                    .hasMessageContaining("too many for 20 threads (server.tomcat.threads.max)");
        }
    }

    @Test
    void fewComeBackFromTheIdentityProviderAtOnce() throws Exception {
        open("GET /return HTTP/1.1\r\nHost: a\r\n\r\n");
        open("GET /return HTTP/1.1\r\nHost: a\r\n\r\n");
        inside(2);
        assertThat(get("/return", null)).startsWith("HTTP/1.1 429");
        assertThat(get("/ok", null)).startsWith("HTTP/1.1 200");
    }

    @Test
    void ofOneSessionOneStopRunsOneWaitsAndTheOthersAreRefused() throws Exception {
        List<CompletableFuture<String>> anna = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            anna.add(CompletableFuture.supplyAsync(() -> get("/stop", "anna"), pool));
        }
        inside(1);
        long until = System.nanoTime() + 10_000_000_000L;
        while (anna.stream().filter(CompletableFuture::isDone).count() < 38 && System.nanoTime() < until) {
            Thread.sleep(5);
        }
        assertThat(anna.stream().filter(CompletableFuture::isDone).map(CompletableFuture::join)).hasSize(38).allMatch(a -> a.startsWith("HTTP/1.1 429"));
        CompletableFuture<String> bruno = CompletableFuture.supplyAsync(() -> get("/stop", "bruno"), pool);
        inside(2);
        context.getBean(Program.class).hold.countDown();
        assertThat(bruno.get()).startsWith("HTTP/1.1 200");
        assertThat(anna.stream().map(CompletableFuture::join).filter(a -> a.startsWith("HTTP/1.1 200"))).hasSize(2);
        assertThat(get("/stop", "anna")).startsWith("HTTP/1.1 200");
    }

    // --- Slow bodies

    @Test
    void aBodyThatNeverComesKeepsNoThread() throws Exception {
        for (String length : List.of("Content-Length: 100\r\n\r\nx", "Transfer-Encoding: chunked\r\n\r\n5\r\nab", "Transfer-Encoding: chunked\r\n\r\n",
                "Expect: 100-continue\r\nContent-Length: 100\r\n\r\n")) {
            start(); // the count begins again
            for (int i = 0; i < 4 * THREADS; i++) {
                open("POST /echo HTTP/1.1\r\nHost: a\r\n" + length);
            }
            long begun = System.nanoTime();
            assertThat(get("/ok", "anna")).as(length).startsWith("HTTP/1.1 200");
            assertThat(System.nanoTime() - begun).as(length).isLessThan(2_000_000_000L);
        }
    }

    @Test
    void aBodyThatNeverComesKeepsNoThreadBeyondTheCountToo() throws Exception {
        for (int i = 0; i < 20; i++) {
            get("/ok", null);
        }
        for (String length : List.of("Content-Length: 100\r\n\r\nx", "Transfer-Encoding: chunked\r\n\r\n5\r\nab")) {
            for (int i = 0; i < 2 * THREADS; i++) {
                open("POST /ok HTTP/1.1\r\nHost: a\r\n" + length);
            }
        }
        long begun = System.nanoTime();
        assertThat(get("/ok", "anna")).startsWith("HTTP/1.1 200");
        assertThat(System.nanoTime() - begun).isLessThan(2_000_000_000L);
    }

    @Test
    void aNormalClientWithAWholeBodyGetsTheAnswer() {
        for (int i = 0; i < 20; i++) {
            get("/ok", null);
        }
        for (int length : new int[] {1, 5_000, 65_536}) {
            for (int i = 0; i < 10; i++) {
                String answer = ask("POST /ok HTTP/1.1\r\nHost: a\r\nContent-Length: " + length + "\r\n\r\n" + "x".repeat(length));
                assertThat(answer).as(length + " bytes").startsWith("HTTP/1.1 429").endsWith("\r\n\r\ntoo many"); // whole
            }
        }
    }

    /** Closing at once would break the connection under whoever is still sending. How that shows depends on the system, so this measures the wait. */
    @Test
    void theRestOfABodyIsWaitedForAMoment() throws Exception {
        for (int i = 0; i < 20; i++) {
            get("/ok", null);
        }
        var in = open("POST /ok HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\n").getInputStream();
        assertThat(in.read()).isEqualTo('H');
        long answered = System.nanoTime();
        assertThat(new String(in.readAllBytes(), StandardCharsets.UTF_8)).startsWith("TTP/1.1 429").endsWith("too many");
        assertThat(System.nanoTime() - answered).isBetween(30_000_000L, 2_000_000_000L);
    }

    @Test
    void theRestOfABodyIsNeverTakenForAnotherRequest() {
        for (int i = 0; i < 20; i++) {
            get("/ok", null);
        }
        String inner = "GET /ok HTTP/1.1\r\nHost: a\r\nPerson: anna\r\n\r\n";
        assertThat(ask("POST /ok HTTP/1.1\r\nHost: a\r\nContent-Length: " + inner.length() + "\r\n\r\n" + inner)).containsOnlyOnce("HTTP/1.1");
        assertThat(ask("POST /ok HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + inner)).doesNotContain("HTTP/1.1 200\r\n\r\nread");
    }

    @Test
    void theBodyOfAStrangerIsNotReadHoweverItIsSent() {
        for (String body : List.of("Content-Length: 5\r\n\r\nhello", "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")) {
            assertThat(ask("POST /echo HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\nConnection: close\r\n" + body)).as(body).startsWith("HTTP/1.1 403");
        }
    }

    @Test
    void aPersonsBodyIsRead() {
        assertThat(ask("POST /echo HTTP/1.1\r\nHost: a\r\nPerson: anna\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"))
                .startsWith("HTTP/1.1 200").endsWith("read 5");
    }

    // --- Connections

    @Test
    void connectionsThatDoNothingMakeRoom() throws Exception {
        for (String begin : List.of("", "GET / HT", "GET /ok HTTP/1.1\r\nHost: a\r\nX: ")) {
            for (int i = 0; i < 3 * CONNECTIONS; i++) {
                open(begin);
            }
            for (int i = 0; i < 20; i++) {
                assertThat(get("/ok", "anna" + begin.length())).as(begin).startsWith("HTTP/1.1 200");
            }
        }
        assertThat(context.getBean(Refusals.class)).extracting("total", InstanceOfAssertFactories.map(Refusals.Reason.class, Long.class))
                .as("each connection that was closed is counted").hasEntrySatisfying(Refusals.Reason.CONNECTION, n -> assertThat(n).isGreaterThan(5L * CONNECTIONS));
    }

    @Test
    void aConnectionThatIsBeingAnsweredIsNotClosed() throws Exception {
        CompletableFuture<String> held = CompletableFuture.supplyAsync(() -> get("/hold", "anna"), pool);
        inside(1);
        for (int i = 0; i < 3 * CONNECTIONS; i++) {
            open("");
        }
        assertThat(get("/ok", "bruno")).startsWith("HTTP/1.1 200");
        context.getBean(Program.class).hold.countDown();
        assertThat(held.get()).startsWith("HTTP/1.1 200").endsWith("held");
    }

    @Test
    void theConnectionOfAPersonIsClosedLast() throws Exception {
        Socket anna = open("GET /ok HTTP/1.1\r\nHost: a\r\nPerson: anna\r\n\r\n");
        assertThat(new String(anna.getInputStream().readNBytes(12))).isEqualTo("HTTP/1.1 200");
        for (int i = 0; i < 3 * CONNECTIONS; i++) {
            open("");
        }
        assertThat(get("/ok", "bruno")).startsWith("HTTP/1.1 200");
        anna.getOutputStream().write("GET /ok HTTP/1.1\r\nHost: a\r\nPerson: anna\r\nConnection: close\r\n\r\n".getBytes());
        assertThat(new String(anna.getInputStream().readAllBytes())).contains("HTTP/1.1 200");
    }

    @Test
    void ifAllHaveCarriedPeopleTheOldestStillMakesRoom() throws Exception {
        for (int i = 0; i < CONNECTIONS; i++) {
            Socket s = open("GET /ok HTTP/1.1\r\nHost: a\r\nPerson: p" + i + "\r\n\r\n");
            assertThat(s.getInputStream().read()).isEqualTo('H');
        }
        assertThat(get("/ok", "bruno")).startsWith("HTTP/1.1 200");
    }

    /** {@link GuardedProtocol} relies on what Tomcat does inside. With another version: read it again, then write the new one there. */
    @Test
    void theVersionOfTomcatIsTheOneThatWasRead() {
        assertThat(ServerInfo.getServerNumber()).startsWith(GuardedProtocol.TOMCAT + ".");
    }

    // ---

    private void inside(int number) throws InterruptedException {
        long until = System.nanoTime() + 10_000_000_000L;
        while (context.getBean(Program.class).inside.get() < number && System.nanoTime() < until) {
            Thread.sleep(5);
        }
        assertThat(context.getBean(Program.class).inside).hasValue(number);
    }

    private Socket open(String begin) throws IOException {
        Socket socket = new Socket();
        sockets.add(socket);
        socket.connect(new InetSocketAddress("127.0.0.1", port), 5000);
        socket.setSoTimeout(15_000);
        socket.getOutputStream().write(begin.getBytes(StandardCharsets.US_ASCII));
        return socket;
    }

    private String get(String path, String person) {
        return ask("GET " + path + " HTTP/1.1\r\nHost: a\r\nConnection: close\r\n" + (person == null ? "" : "Person: " + person + "\r\n") + "\r\n");
    }

    /** What comes back until the other side closes. */
    private String ask(String request) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 5000);
            socket.setSoTimeout(15_000);
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            var answer = new java.io.ByteArrayOutputStream();
            try {
                socket.getInputStream().transferTo(answer);
            } catch (IOException e) {
                answer.writeBytes((" [" + e.getMessage() + "]").getBytes(StandardCharsets.US_ASCII));
            }
            return answer.toString(StandardCharsets.US_ASCII);
        } catch (IOException e) {
            return "[" + e.getMessage() + "]";
        }
    }
}
