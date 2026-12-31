package io.identivyr.app.approvalauthority.web;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static io.identivyr.app.approvalauthority.support.AuthorityRuntime.CLOCK;
import static io.identivyr.app.approvalauthority.support.AuthorityRuntime.DATABASE;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;
import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.app.approvalauthority.support.LocalIdentityProvider;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.ProductLimits;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** SR-033, ADR-064: the whole authority with the product's own limits, while somebody asks without end. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
        classes = {ApprovalAuthorityApplication.class, AuthorityRuntime.TestClock.class})
@ShowsApi(also = "* /approval* 429")
class RequestLimitsIT {

    private static final int PORT = TestPorts.reserve();
    private static final String HERE = "http://localhost:" + PORT;
    /** Who approves where a test leaves them without requests: whoever signs in for the next test must have theirs. */
    private static final String USED_UP = "00000000-0000-4000-8000-0000000000a4";
    private static LocalIdentityProvider idp;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Autowired
    private OperationService operations;

    @DynamicPropertySource
    static void limits(DynamicPropertyRegistry registry) throws IOException {
        idp = new LocalIdentityProvider("identivyr-approval-authority", CLOCK);
        AuthorityRuntime.configure(registry, idp, PORT, TestPorts.reserve());
        registry.add("identivyr.authority.people[2]", () -> USED_UP);
        ProductLimits.read().forEach((name, value) -> registry.add(name, () -> value));
    }

    @BeforeEach
    void start() {
        DATABASE.reset();
        CLOCK.reset();
    }

    @Test
    @DisplayName("At the limit of the address, and with slow bodies: a person signs in, halts and revokes")
    void whileSomebodyAsksWithoutEnd() throws Exception {
        List<Socket> slow = new ArrayList<>();
        try {
            for (int i = 0; i < 400; i++) {
                Socket s = new Socket("localhost", PORT);
                slow.add(s);
                String length = i % 2 == 0 ? "Transfer-Encoding: chunked\r\n\r\n5\r\na" : "Content-Length: 100\r\n\r\nx";
                s.getOutputStream().write(("POST /approval/halt HTTP/1.1\r\nHost: localhost:" + PORT + "\r\nCookie: __Host-idv-approval=invented"
                        + "\r\nContent-Type: application/x-www-form-urlencoded\r\n" + length).getBytes());
            }
            emptied();
            RoleBindingDeletion o = Authority.operation(CLOCK);
            operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
            String path = "/approval/operations/" + o.operationId();
            Browser requester = signedIn(REQUESTER, "rita", "remediation-requester");
            requester.press(requester.get(HERE + path), path + "/confirm");
            Browser approver = signedIn(APPROVER, "ada", "remediation-approver");
            HttpResponse<String> page = approver.press(approver.get(HERE + path), path + "/approve");
            emptied();
            assertThat(approver.press(page, path + "/revoke").body()).contains("State: Revoked");
            emptied();
            assertThat(requester.press(requester.get(HERE + "/approval"), "/approval/halt").body()).contains("Halted: no grant is issued.");
        } finally {
            for (Socket s : slow) {
                s.close();
            }
        }
    }

    @Test
    @DisplayName("Slow bodies to the questions about the state keep no thread")
    void slowBodiesOfProbes() throws Exception {
        haltWhile("PUT /actuator/health", List.of("invented"));
    }

    @Test
    @DisplayName("Slow bodies from one account with many sessions, and from many accounts, leave room to sign in, revoke and halt")
    void slowBodiesOfPeople() throws Exception {
        List<String> sessions = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            sessions.add(signedIn("00000000-0000-4000-8000-0000000000a3", "ada", "remediation-approver").cookie(HERE, "__Host-idv-approval"));
        }
        assertThat(haltWhile("POST /approval/resume", sessions)).as("one person, whatever the sessions").isLessThanOrEqualTo(50);
        sessions.clear();
        for (int i = 0; i < 6; i++) {
            sessions.add(signedIn("00000000-0000-4000-8000-00000000000" + i, "p" + i, "remediation-approver").cookie(HERE, "__Host-idv-approval"));
        }
        assertThat(haltWhile("POST /approval/resume", sessions)).as("all people together").isBetween(100, 180);
    }

    /** Sends 300 requests whose body does not arrive; meanwhile two people sign in, and revoke and halt. How many of them were waiting for it. */
    private int haltWhile(String what, List<String> sessions) throws Exception {
        start(); // not halted
        RoleBindingDeletion o = Authority.operation(CLOCK);
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        String path = "/approval/operations/" + o.operationId();
        Browser first = signedIn(REQUESTER, "rita", "remediation-requester");
        first.press(first.get(HERE + path), path + "/confirm");
        Browser other = signedIn(APPROVER, "ada", "remediation-approver");
        assertThat(other.press(other.get(HERE + path), path + "/approve").body()).contains("State: Approved");
        List<Socket> slow = new ArrayList<>();
        try {
            for (int i = 0; i < 300; i++) {
                Socket s = new Socket("localhost", PORT);
                slow.add(s);
                s.getOutputStream().write((what + " HTTP/1.1\r\nHost: localhost:" + PORT + "\r\nCookie: __Host-idv-approval=" + sessions.get(i % sessions.size())
                        + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\nx").getBytes());
            }
            Thread.sleep(1_500);
            long begun = System.nanoTime();
            Browser approver = signedIn(APPROVER, "ada", "remediation-approver");
            assertThat(approver.press(approver.get(HERE + path), path + "/revoke").body()).contains("State: Revoked");
            Browser requester = signedIn(REQUESTER, "rita", "remediation-requester");
            var form = Browser.fields(requester.get(HERE + "/approval").body(), "/approval/halt");
            assertThat(requester.postOnce(HERE + "/approval/halt", form).statusCode()).isEqualTo(303);
            assertThat(Duration.ofNanos(System.nanoTime() - begun)).as("two people sign in, one revokes and one halts").isLessThan(Duration.ofSeconds(8));
            assertThat(operations.halted()).isTrue();
            int waiting = 0;
            for (Socket s : slow) {
                waiting += s.getInputStream().available() == 0 ? 1 : 0;
            }
            return waiting;
        } finally {
            for (Socket s : slow) {
                s.close();
            }
        }
    }

    @Test
    @DisplayName("An invented session is no session; the answer says what to do, with the headers of the other pages")
    void anInventedCookie() throws Exception {
        HttpResponse<String> refused = refused("GET", "/approval", "invented");
        assertThat(refused.statusCode()).isEqualTo(429);
        assertThat(refused.headers().firstValue("Retry-After")).contains("1");
        assertThat(refused.body()).contains("Nothing was changed.", "href=\"/approval/sign-in/authority\"");
        assertThat(refused.headers().firstValue("Content-Security-Policy")).contains(WebSecurityConfiguration.CONTENT_SECURITY_POLICY);
        assertThat(refused.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
        assertThat(refused.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(ask("GET", "/approval/style.css", null, null).statusCode()).isEqualTo(200);
        assertThat(ask("GET", "/actuator/health/liveness", null, null).statusCode()).isEqualTo(200);
        assertThat(ask("GET", "/actuator/health/readiness", null, null).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Stops of one person: one runs, one waits, the others are told that nothing was done; another person's revocation passes")
    void manyStops() throws Exception {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        String path = "/approval/operations/" + o.operationId();
        Browser requester = signedIn(REQUESTER, "rita", "remediation-requester");
        requester.press(requester.get(HERE + path), path + "/confirm");
        Browser approver = signedIn(APPROVER, "ada", "remediation-approver");
        HttpResponse<String> page = approver.press(approver.get(HERE + path), path + "/approve");

        String session = requester.cookie(HERE, "__Host-idv-approval");
        Map<String, String> form = Browser.fields(requester.get(HERE + "/approval").body(), "/approval/halt");
        String body = String.join("&", form.entrySet().stream().map(e -> e.getKey() + "=" + java.net.URLEncoder.encode(e.getValue(), java.nio.charset.StandardCharsets.UTF_8)).toList());
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            List<CompletableFuture<HttpResponse<String>>> all = new ArrayList<>();
            for (int i = 0; i < 200; i++) {
                all.add(CompletableFuture.supplyAsync(() -> ask("POST", "/approval/halt", session, body), pool));
            }
            assertThat(approver.press(page, path + "/revoke").body()).contains("State: Revoked");
            List<HttpResponse<String>> answers = all.stream().map(CompletableFuture::join).toList();
            assertThat(answers).extracting(HttpResponse::statusCode).containsOnly(303, 429).contains(303);
            assertThat(answers.stream().filter(a -> a.statusCode() == 429)).allMatch(a -> a.body().contains("This request was not carried out."));
        }
        assertThat(operations.halted()).isTrue();
    }

    @Test
    @DisplayName("One person is refused after the burst, stopping apart, and another person is not")
    void onePerson() {
        Browser ada = signedIn("00000000-0000-4000-8000-0000000000a2", "ada", "remediation-approver");
        HttpResponse<String> page = ada.get(HERE + "/approval");
        String session = ada.cookie(HERE, "__Host-idv-approval");
        int refused = 0;
        for (int i = 0; i < 300; i++) {
            refused += ask("GET", "/approval", session, null).statusCode() == 429 ? 1 : 0;
        }
        assertThat(refused).isPositive();
        Map<String, String> form = Browser.fields(page.body(), "/approval/halt");
        assertThat(ada.postOnce(HERE + "/approval/halt", form).statusCode()).isEqualTo(303);
        assertThat(operations.halted()).isTrue();
        assertThat(signedIn(REQUESTER, "rita", "remediation-requester").get(HERE + "/approval").statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Whoever has used up their own requests can still revoke and halt, and cannot approve")
    void onlyStoppingIsApart() throws Exception {
        List<String> paths = new ArrayList<>();
        Browser requester = signedIn(REQUESTER, "rita", "remediation-requester");
        for (int i = 0; i < 2; i++) {
            RoleBindingDeletion o = Authority.operation(CLOCK.instant(), Authority.SOURCE, Authority.CLUSTER, Authority.EXECUTOR, "payments",
                    "ci-deploy-" + i, REQUESTER, Duration.ofHours(8));
            operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
            paths.add("/approval/operations/" + o.operationId());
            requester.press(requester.get(HERE + paths.get(i)), paths.get(i) + "/confirm");
        }
        Browser approver = signedIn(USED_UP, "ada", "remediation-approver");
        HttpResponse<String> approved = approver.press(approver.get(HERE + paths.get(0)), paths.get(0) + "/approve");
        var revoke = Browser.fields(approved.body(), paths.get(0) + "/revoke");
        var approve = Browser.fields(approver.get(HERE + paths.get(1)).body(), paths.get(1) + "/approve");
        var halt = Browser.fields(approver.get(HERE + "/approval").body(), "/approval/halt");
        String session = approver.cookie(HERE, "__Host-idv-approval");

        used(session);
        assertThat(approver.postOnce(HERE + paths.get(1) + "/approve", approve).statusCode()).isEqualTo(429);
        used(session);
        assertThat(approver.postOnce(HERE + paths.get(0) + "/revoke", revoke).statusCode()).isEqualTo(303);
        used(session);
        assertThat(approver.postOnce(HERE + "/approval/halt", halt).statusCode()).isEqualTo(303);
        assertThat(operations.halted()).isTrue();
        assertThat(requester.get(HERE + paths.get(0)).body()).contains("State: Revoked");
        assertThat(requester.get(HERE + paths.get(1)).body()).doesNotContain("State: Approved");
    }

    /** Several at once: in a tenth of a second each session gets one more. */
    private void used(String session) {
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int round = 0; round < 50; round++) {
                var all = IntStream.range(0, 20).mapToObj(i -> CompletableFuture.supplyAsync(() -> ask("GET", "/approval", session, null), pool)).toList();
                if (all.stream().filter(a -> a.join().statusCode() == 429).count() >= 15) {
                    return;
                }
            }
        }
        throw new AssertionError("never refused");
    }

    @Test
    @DisplayName("Whoever has not signed in is refused before the body arrives")
    void theBodyOfAStrangerIsNotRead() throws Exception {
        for (String length : List.of("Content-Length: 100", "Transfer-Encoding: chunked")) {
            String answer = "HTTP/1.1 429";
            for (int i = 0; i < 100 && answer.endsWith("429"); i++) { // another test may have used up what the address has
                Thread.sleep(20);
                try (Socket s = new Socket("localhost", PORT)) {
                    s.setSoTimeout(5_000);
                    s.getOutputStream().write(("POST /approval/halt HTTP/1.1\r\nHost: localhost:" + PORT
                            + "\r\nContent-Type: application/x-www-form-urlencoded\r\n" + length + "\r\n\r\n").getBytes());
                    answer = new String(s.getInputStream().readNBytes(12));
                }
            }
            assertThat(answer).as(length).isEqualTo("HTTP/1.1 403");
        }
    }

    @Test
    @DisplayName("Every page can answer that there were too many requests; the form of the sign-in and its colours never do")
    void everyPage() {
        for (String route : List.of("GET /approval", "GET /approval/ledger", "GET /approval/ledger/verification", "GET /approval/operations/1",
                "POST /approval/operations/1/approve", "POST /approval/operations/1/revoke", "POST /approval/halt", "POST /approval/resume",
                "POST /approval/sign-out")) {
            String[] parts = route.split(" ");
            assertThat(refused(parts[0], parts[1], null).statusCode()).as(route).isEqualTo(429);
        }
        for (int i = 0; i < 300; i++) {
            assertThat(ask("GET", "/approval/style.css", null, null).statusCode()).isEqualTo(200);
            assertThat(ask("GET", "/approval/sign-in/authority", null, null).statusCode()).isEqualTo(302);
        }
    }

    @Test
    @DisplayName("Eight sign-ins end at the same time; more are told to try again, and whoever is signed in goes on")
    void returnsAtOnce() throws Exception {
        Browser ada = signedIn(APPROVER, "ada", "remediation-approver");
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            List<HttpRequest> back = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                idp.next(idp.login(REQUESTER, "rita", "remediation-requester"));
                back.add(backFromTheProvider());
            }
            idp.userinfo = LocalIdentityProvider.Userinfo.SILENT;
            var all = back.stream().map(r -> CompletableFuture.supplyAsync(() -> send(r), pool)).toList();
            for (int i = 0; i < 10; i++) {
                assertThat(ada.get(HERE + "/approval").statusCode()).isEqualTo(200);
            }
            List<Integer> answers = all.stream().map(a -> a.join().statusCode()).toList();
            assertThat(answers).containsOnly(401, 429).contains(429);
            assertThat(answers.stream().filter(s -> s == 401)).hasSizeGreaterThanOrEqualTo(8);
        } finally {
            idp.userinfo = LocalIdentityProvider.Userinfo.NORMAL;
        }
    }

    /** The code of the identity provider can be used once, so whoever copied the cookie and the address gets nothing. */
    @Test
    @DisplayName("A sign-in ends once, although nothing remembers it here")
    void aSignInEndsOnce() throws Exception {
        idp.next(idp.login(APPROVER, "ada", "remediation-approver"));
        HttpRequest back = backFromTheProvider();
        assertThat(send(back).body()).contains("Signed in");
        HttpResponse<String> again = send(back);
        assertThat(again.statusCode()).isEqualTo(401);
        assertThat(again.headers().allValues("Set-Cookie")).noneMatch(c -> c.startsWith("__Host-idv-approval"));
    }

    /** A sign-in up to where the browser comes back, which it has not done yet. */
    private HttpRequest backFromTheProvider() {
        HttpResponse<String> begun = ask("GET", "/approval/sign-in/authority?to=/approval", null, null);
        String cookie = begun.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
        HttpResponse<String> provider = send(HttpRequest.newBuilder(URI.create(begun.headers().firstValue("Location").orElseThrow())).build());
        return HttpRequest.newBuilder(URI.create(provider.headers().firstValue("Location").orElseThrow())).header("Cookie", cookie).build();
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Browser signedIn(String subject, String name, String role) {
        Browser browser = new Browser();
        idp.next(idp.login(subject, name, role));
        // The page of the operations counts for the address before the sign-in; the refusal has the link to this one.
        if (browser.get(HERE + "/approval/sign-in/authority?to=/approval").statusCode() == 429) {
            sleep(3_000); // another test has used up what this person had
        }
        assertThat(browser.get(HERE + "/approval").statusCode()).isEqualTo(200);
        return browser;
    }

    /** The first answer after the address has used up its own, or one of the next: a tenth of a second gives one more. */
    private HttpResponse<String> refused(String method, String path, String session) {
        emptied();
        HttpResponse<String> answer = ask(method, path, session, null);
        for (int i = 0; i < 20 && answer.statusCode() != 429; i++) {
            answer = ask(method, path, session, null);
        }
        return answer;
    }

    private void emptied() {
        for (int i = 0; i < 2000; i++) {
            if (ask("GET", "/approval", null, null).statusCode() == 429) {
                return;
            }
        }
        throw new AssertionError("never refused");
    }

    private HttpResponse<String> ask(String method, String path, String session, String form) {
        var request = HttpRequest.newBuilder(URI.create(HERE + path)).timeout(Duration.ofSeconds(30))
                .method(method, form == null ? BodyPublishers.noBody() : BodyPublishers.ofString(form));
        if (session != null) {
            request.header("Cookie", "__Host-idv-approval=" + session);
        }
        if (form != null) {
            request.header("Content-Type", "application/x-www-form-urlencoded");
        }
        return send(request.build());
    }

    private HttpResponse<String> send(HttpRequest request) {
        try {
            return http.send(request, BodyHandlers.ofString());
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }
}
