package io.identivyr.app.core.idp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.app.core.idp.IdpEvent.Kind;
import io.identivyr.app.core.idp.IdpEventReader.ReadException;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import io.identivyr.testsupport.TlsStandIn;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.LongStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/** What the reader makes of answers that the real Keycloak does not give in {@link IdpEventsCollectIT}. */
@ExtendWith(OutputCaptureExtension.class)
class IdpEventReaderTest {

    private HttpServer server;
    private final List<String> asked = new ArrayList<>();
    private Function<String, Object> answer = path -> "[]";
    private int tokenStatus = 200;
    private String token = "{\"access_token\":\"abc\"}";

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().toString();
            exchange.getRequestBody().readAllBytes();
            boolean signIn = path.endsWith("/token");
            if (!signIn) {
                asked.add(exchange.getRequestMethod() + " " + path + " " + exchange.getRequestHeaders().getFirst("Authorization"));
            }
            Object given = signIn ? token : answer.apply(path);
            int status = signIn ? tokenStatus : given instanceof Integer i ? i : 200;
            if (status == 302) {
                exchange.getResponseHeaders().add("Location", "/elsewhere");
            }
            byte[] body = (given instanceof String s ? s : "").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private IdpEventReader reader(int maxAnswer) {
        return new IdpEventReader(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/realms/r"),
                new IdpEventsProperties("c", "s", null, Duration.ofSeconds(5)), new IdentityProviderChannel(null, "loopback"), maxAnswer);
    }

    private static String event(long time, String id) {
        return "{\"id\":\"" + id + "\",\"time\":" + time + "}";
    }

    /** A Keycloak that has one event at each of these times; the identifier is the position. */
    private void holds(long... times) {
        answer = path -> {
            long from = Long.parseLong(path.replaceAll(".*dateFrom=(\\d+).*", "$1"));
            int max = Integer.parseInt(path.replaceAll(".*max=(\\d+).*", "$1"));
            return IntStream.range(0, times.length).filter(i -> times[i] >= from).limit(max).mapToObj(i -> event(times[i], "e" + i))
                    .collect(Collectors.joining(",", "[", "]"));
        };
    }

    private List<String> read(int maxAnswer) throws ReadException {
        List<String> ids = new ArrayList<>();
        reader(maxAnswer).events(Kind.ADMIN, Instant.EPOCH, page -> page.forEach(e -> ids.add(e.get("id").asString())));
        return ids;
    }

    @Test
    @DisplayName("Events of one same instant, across pages, are each given once and none is skipped")
    void sameInstant() throws Exception {
        long[] times = LongStream.concat(LongStream.range(1, 91), LongStream.concat(LongStream.generate(() -> 200).limit(230), LongStream.of(201, 202)))
                .toArray();
        holds(times);
        assertThat(read(1 << 20)).containsExactlyElementsOf(IntStream.range(0, times.length).mapToObj(i -> "e" + i).toList());
        assertThat(asked).allMatch(r -> r.startsWith("GET /admin/realms/r/admin-events?direction=asc&first=0&") && r.endsWith(" Bearer abc"));
        assertThat(asked).hasSizeLessThan(8);
    }

    @Test
    @DisplayName("Pages that are too large are asked again smaller; one event that is too large ends the collection")
    void largePages() throws Exception {
        long[] times = LongStream.range(1, 300).toArray();
        holds(times);
        assertThat(read(600)).hasSize(299).doesNotHaveDuplicates();
        assertThatThrownBy(() -> read(20)).isInstanceOf(ReadException.class).hasMessage("idp-event-too-large");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "[{\"id\":\"a\"}]", "[{\"time\":5}]", "[{\"id\":\"a\",\"time\":5},{\"id\":\"b\",\"time\":4}]", "not json", ""})
    @DisplayName("An answer that is not a list of events in order is no answer, and is not repeated")
    void notEvents(String body) {
        answer = path -> body;
        assertThatThrownBy(() -> read(1 << 20)).isInstanceOf(ReadException.class).hasMessage("idp-answer-not-valid");
    }

    @Test
    @DisplayName("Events of before the asked time would be read for ever: they are no answer")
    void timeNotRespected() {
        answer = path -> event(5, "a").transform(e -> "[" + String.join(",", java.util.Collections.nCopies(1000, e)) + "]");
        assertThatThrownBy(() -> reader(1 << 20).events(Kind.USER, Instant.ofEpochMilli(9), page -> { }))
                .isInstanceOf(ReadException.class).hasMessage("idp-answer-not-valid");
        assertThatThrownBy(() -> read(1 << 20)).isInstanceOf(ReadException.class).hasMessage("idp-answer-not-valid");
    }

    @ParameterizedTest
    @CsvSource({"401, idp-refused", "403, idp-refused", "302, idp-unavailable", "500, idp-unavailable", "204, idp-unavailable"})
    @DisplayName("A refusal, an error and a redirect each have their reason; the token goes nowhere else")
    void statuses(int status, String code) {
        answer = path -> status;
        assertThatThrownBy(() -> read(1 << 20)).isInstanceOf(ReadException.class).hasMessage(code);
        assertThat(asked).noneMatch(r -> r.contains("elsewhere"));
    }

    @Test
    @DisplayName("A sign-in that is refused, or gives no usable token, ends the collection before it asks")
    void signIn() {
        tokenStatus = 401;
        assertThatThrownBy(() -> read(1 << 20)).hasMessage("idp-sign-in-refused");
        tokenStatus = 200;
        for (String t : Arrays.asList("{}", "[]", "{\"access_token\":\"a\\nb\"}", "{\"access_token\":\"" + "a".repeat(70_000) + "\"}")) {
            token = t;
            assertThatThrownBy(() -> read(1 << 20)).hasMessage("idp-answer-not-valid");
        }
        assertThat(asked).isEmpty();
    }

    @Test
    @DisplayName("What the realm records is read whole or not at all")
    void recording() throws Exception {
        answer = path -> "{\"eventsEnabled\":true,\"adminEventsEnabled\":false,\"adminEventsDetailsEnabled\":true,\"eventsExpiration\":60,\"enabledEventTypes\":[\"LOGIN\"]}";
        assertThat(reader(1000).recording()).isEqualTo(new IdpEventReader.Recording(false, true, true, java.util.Set.of("LOGIN"), Duration.ofMinutes(1)));
        for (String body : List.of("{\"eventsEnabled\":true}", "{\"adminEventsEnabled\":true}",
                "{\"eventsEnabled\":true,\"adminEventsEnabled\":true}", "[]", " ".repeat(2000))) {
            answer = path -> body;
            assertThatThrownBy(() -> reader(1000).recording()).as(body).hasMessage("idp-answer-not-valid");
        }
    }

    @Test
    @DisplayName("The administration is asked at the address of the issuer, and only that of a realm is one")
    void address() {
        assertThat(IdpEventsProperties.administration(URI.create("https://idp.example/auth/realms/r")))
                .isEqualTo(URI.create("https://idp.example/auth/admin/realms/r"));
        for (String issuer : List.of("https://idp.example/r", "https://idp.example/realms/r/x")) {
            assertThatThrownBy(() -> IdpEventsProperties.administration(URI.create(issuer))).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(new IdpEventsProperties("c", "zqsecret", null, null).toString()).doesNotContain("zqsecret");
    }

    @Test
    @DisplayName("SR-014: the client's secret goes only to the identity provider with the right certificate, and the log says what is wrong")
    void channel(@TempDir Path folder, CapturedOutput output) throws Exception {
        TestServicePki pki = TestServicePki.create(folder);
        AtomicInteger requests = new AtomicInteger();
        HttpsServer tls = TlsStandIn.create(pki.issueForHost("keycloak.example"));
        TlsStandIn.closeAfterEach(tls.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] body = (exchange.getRequestURI().getPath().endsWith("/token") ? token : "[]").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        }));
        tls.start();
        try {
            var channel = new IdentityProviderChannel(pki.caCertificate().toString(), null);
            var properties = new IdpEventsProperties("c", "s", null, Duration.ofSeconds(5));
            URI issuer = URI.create("https://127.0.0.1:" + tls.getAddress().getPort() + "/realms/r");
            var reader = new IdpEventReader(issuer, properties, channel);
            assertThatThrownBy(() -> reader.events(Kind.ADMIN, Instant.EPOCH, page -> { })).isInstanceOf(ReadException.class).hasMessage("idp-unavailable");
            TlsStandIn.present(tls, pki.issue(null, Usage.SERVER, Validity.VALID, false));
            assertThatThrownBy(() -> reader.events(Kind.ADMIN, Instant.EPOCH, page -> { })).isInstanceOf(ReadException.class).hasMessage("idp-unavailable");
            assertThat(requests).hasValue(0);
            assertThat(output.getAll()).contains("not trusted: its certificate is for another name", "not trusted: its certificate is not from the configured");
            TlsStandIn.present(tls, pki.issue(null, Usage.SERVER));
            reader.events(Kind.ADMIN, Instant.EPOCH, page -> { });
            assertThat(requests).hasValue(2);

            URI plain = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/realms/r");
            assertThatThrownBy(() -> new IdpEventReader(plain, properties, channel).recording()).hasMessage("idp-unavailable");
            assertThat(output.getAll()).contains("not trusted: it does not speak TLS as required");
            assertThatThrownBy(() -> new IdpEventReader(URI.create("http://127.0.0.1:1/realms/r"), properties, channel))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("issuer-uri uses plain http");
        } finally {
            tls.stop(0);
        }
    }
}
