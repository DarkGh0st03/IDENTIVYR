package io.identivyr.app.readplane.connector.activedirectory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.app.readplane.connector.activedirectory.Directory.DirectoryException;
import io.identivyr.app.readplane.connector.activedirectory.LdapsServer.Request;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** What a refusal of the domain controller becomes, over the JDK's own LDAP provider and TLS. */
@Timeout(60)
class JndiDirectoryRefusalsTest {

    private static final List<Duration> WAITS = List.of(Duration.ofMillis(50), Duration.ofMillis(100), Duration.ofMillis(150));
    private static final int ATTEMPTS = WAITS.size() + 1;
    private static final int BUSY = 51;

    @TempDir
    static Path directory;
    private static TestServicePki pki;
    private static Path password;
    private static final int NOT_THERE = 32;

    @BeforeAll
    static void prepare() throws IOException {
        pki = TestServicePki.create(directory.resolve("pki"));
        password = LdapsServer.password(directory).toAbsolutePath();
    }

    private static Directory.Factory factory(int port) throws ConnectorException {
        return JndiDirectory.factory(new ConnectorConfiguration(new ConnectorInstanceId("ad-test"), new SourceSystemKey("ad"),
                Map.of("host", "localhost", "port", Integer.toString(port), "user", "reader@lab.test",
                        "ca-file", pki.caCertificate().toAbsolutePath().toString())), password);
    }

    private static Attempts attempts() {
        return new Attempts(Clock.systemUTC(), Instant.now().plusSeconds(60), WAITS);
    }

    private static List<String> search(Directory d) throws DirectoryException {
        List<String> found = new ArrayList<>();
        d.search("DC=test", "(objectClass=*)", List.of("cn"), 1, e -> found.add(e.dn()));
        return found;
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({"51, active-directory.busy", "52, active-directory.service-unavailable"})
    @DisplayName("A bind refused for the moment: asked again a few times, spaced, then the cause")
    void theBind(int code, String cause) throws Exception {
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> code)) {
            long start = System.nanoTime();
            DirectoryException e = catchThrowableOfType(DirectoryException.class, () -> factory(server.port()).open(attempts()));
            assertThat(e.code()).isEqualTo(cause);
            assertThat(e.errorClass()).isEqualTo(ErrorClass.UNAVAILABLE);
            assertThat(server.count(LdapsServer.BIND)).isEqualTo(ATTEMPTS);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofMillis(300));
        }
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> request.operation() == LdapsServer.BIND && number < 3 ? code : 0);
                Directory d = factory(server.port()).open(attempts())) {
            assertThat(server.count(LdapsServer.BIND)).isEqualTo(3);
            assertThat(d.read("CN=x,DC=test", List.of("cn"))).isPresent();
        }
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> code)) {
            catchThrowableOfType(DirectoryException.class, () -> factory(server.port()).open(Attempts.one()));
            assertThat(server.count(LdapsServer.BIND)).as("the health check asks once").isEqualTo(1);
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({"49, AUTHENTICATION, active-directory.authentication-failed", "50, AUTHORIZATION, active-directory.permission-denied",
            "53, INVALID_SOURCE_DATA, active-directory.query-failed"})
    @DisplayName("A wrong password, a denied permission and any other refusal are asked for once: a password asked again can lock the account")
    void refusedForGood(int code, ErrorClass errorClass, String cause) throws Exception {
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> code)) {
            DirectoryException e = catchThrowableOfType(DirectoryException.class, () -> factory(server.port()).open(attempts()));
            assertThat(e.code()).isEqualTo(cause);
            assertThat(e.errorClass()).isEqualTo(errorClass);
            assertThat(server.count(LdapsServer.BIND)).isEqualTo(1);
        }
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> request.operation() == LdapsServer.BIND ? 0 : code);
                Directory d = factory(server.port()).open(attempts())) {
            assertThat(catchThrowableOfType(DirectoryException.class, () -> d.read("CN=x,DC=test", List.of("cn"))).errorClass()).isEqualTo(errorClass);
            assertThat(server.count(LdapsServer.SEARCH)).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("A server whose certificate is not trusted is never asked again")
    void anotherServer() throws Exception {
        TestServicePki other = TestServicePki.create(directory.resolve("other"));
        try (LdapsServer server = new LdapsServer(other, 0, (request, number) -> BUSY)) {
            long start = System.nanoTime();
            DirectoryException e = catchThrowableOfType(DirectoryException.class, () -> factory(server.port()).open(
                    new Attempts(Clock.systemUTC(), Instant.MAX, List.of(Duration.ofMinutes(5)))));
            assertThat(e.code()).isEqualTo("active-directory.tls-failed");
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMinutes(1));
            assertThat(server.requests).isEmpty();
        }
    }

    @Test
    @DisplayName("A read and each page refused for the moment are asked again: every entry once, each page with its own cookie")
    void readsAndPages() throws Exception {
        // Searches 1 (the read), 3 (the first page) and 5 (the second page) are refused.
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> request.operation() == LdapsServer.SEARCH && number % 2 == 1 ? BUSY : 0);
                Directory d = factory(server.port()).open(attempts())) {
            assertThat(d.read("CN=x,DC=test", List.of("cn"))).isPresent();
            assertThat(search(d)).containsExactly("CN=first,DC=test", "CN=page-2,DC=test");
            assertThat(server.requests).filteredOn(r -> r.operation() == LdapsServer.SEARCH).extracting(Request::cookie)
                    .containsExactly("", "", "first", "first", "page-2", "page-2");
            assertThat(server.count(LdapsServer.BIND)).isEqualTo(1);
            List<String> found = new ArrayList<>();
            d.searchDomain("DC=test", "(cn=x)", List.of("cn"), e -> found.add(e.dn()));
            assertThat(found).hasSize(1);
        }
    }

    @Test
    @DisplayName("Every answer starts the count again, also one to the last attempt: each request has all its attempts")
    void everyAnswerStartsAgain() throws Exception {
        // The first three of every four requests are refused: the bind, a read of an object that is not there, two reads, two pages.
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> number % ATTEMPTS != 0 ? BUSY
                : request.operation() == LdapsServer.SEARCH && number == ATTEMPTS ? NOT_THERE : 0);
                Directory d = factory(server.port()).open(attempts())) {
            assertThat(server.count(LdapsServer.BIND)).isEqualTo(ATTEMPTS);
            assertThat(d.read("CN=gone,DC=test", List.of("cn"))).isEmpty();
            assertThat(d.read("CN=x,DC=test", List.of("cn"))).isPresent();
            assertThat(search(d)).containsExactly("CN=first,DC=test", "CN=page-2,DC=test");
            assertThat(d.read("CN=x,DC=test", List.of("cn"))).isPresent();
            assertThat(server.count(LdapsServer.SEARCH)).isEqualTo(5 * ATTEMPTS);
        }
    }

    @Test
    @DisplayName("Pages that stay refused fail the search with the cause; then nothing else waits")
    void pagesThatStayRefused() throws Exception {
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> request.cookie().equals("page-2") ? BUSY : 0);
                Directory d = factory(server.port()).open(attempts())) {
            assertThat(catchThrowableOfType(DirectoryException.class, () -> search(d)).code()).isEqualTo("active-directory.busy");
            assertThat(server.count(LdapsServer.SEARCH)).isEqualTo(1 + ATTEMPTS);
            assertThat(catchThrowableOfType(DirectoryException.class, () -> search(d)).code()).isEqualTo("active-directory.busy");
            assertThat(server.count(LdapsServer.SEARCH)).as("one more first page, one more second page").isEqualTo(1 + ATTEMPTS + 2);
        }
    }

    @Test
    @DisplayName("A page refused after one of its entries is not asked again: the entry would be read twice")
    void refusedHalfway() throws Exception {
        try (LdapsServer server = new LdapsServer(pki, 0, (request, number) -> request.operation() == LdapsServer.BIND ? 0 : BUSY);
                Directory d = factory(server.port()).open(attempts())) {
            server.entryBeforeRefusal = true;
            assertThat(catchThrowableOfType(DirectoryException.class, () -> search(d)).code()).isEqualTo("active-directory.busy");
            assertThat(server.count(LdapsServer.SEARCH)).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("No server yet: the connection is tried again and finds the one that has started")
    void noServerYet() throws Exception {
        int port = TestPorts.reserve();
        DirectoryException e = catchThrowableOfType(DirectoryException.class, () -> factory(port).open(attempts()));
        assertThat(e.code()).isEqualTo("active-directory.unavailable");
        AtomicReference<LdapsServer> server = new AtomicReference<>();
        Thread starting = Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(200);
                server.set(new LdapsServer(pki, port, (request, number) -> 0));
            } catch (Exception failure) {
                throw new IllegalStateException(failure);
            }
        });
        try (Directory d = factory(port).open(new Attempts(Clock.systemUTC(), Instant.now().plusSeconds(60),
                java.util.Collections.nCopies(40, Duration.ofMillis(500))))) {
            assertThat(search(d)).hasSize(2);
        } finally {
            starting.join();
            server.get().close();
        }
    }
}
