package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.remediation.AuthorityClient.Checkpoint;
import io.identivyr.app.core.remediation.AuthorityClient.RefusedException;
import io.identivyr.app.core.remediation.AuthorityClient.UnavailableException;
import io.identivyr.app.core.remediation.FakeAuthority.Answer;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HttpAuthorityClientTest {

    private static final String AUTHORITY = "spiffe://identivyr.lab/approval-authority";
    private static final String CORE = "spiffe://identivyr.lab/core";
    private static final UUID ID = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final String DIGEST = "a".repeat(64);
    private static final Checkpoint CHECKPOINT = new Checkpoint(7, "b".repeat(64));

    @TempDir
    static Path directory;
    private static TestServicePki pki;
    private static Store client;
    private static FakeAuthority authority;

    @BeforeAll
    static void start() throws Exception {
        pki = TestServicePki.create(directory);
        client = pki.issue(CORE, Usage.CLIENT);
        authority = new FakeAuthority(pki.issue(AUTHORITY, Usage.SERVER), pki.truststore());
    }

    @AfterAll
    static void stop() {
        authority.close();
    }

    private static HttpAuthorityClient client(String expected) throws Exception {
        return new HttpAuthorityClient(authority.endpoint(), ServiceTls.clientContext(client.path(), client.password(),
                pki.truststore().path(), pki.truststore().password(), expected), Duration.ofSeconds(5));
    }

    private static void answers(int status, String body) {
        authority.requests.clear();
        authority.script = r -> new Answer(status, body);
    }

    @Test
    void itSpeaksTheProtocolOfTheAuthority() throws Exception {
        for (int status : new int[] {201, 200}) {
            answers(status, "");
            client(AUTHORITY).submit(ID, "{\"a\":\"b\"}", "line\nline", CHECKPOINT);
            assertThat(authority.requests).singleElement().satisfies(r -> {
                assertThat(r.method() + " " + r.path()).isEqualTo("PUT /service/v1/operations/" + ID);
                assertThat(r.peer()).isEqualTo(CORE);
                assertThat(r.body()).contains("\"document\":\"{\\\"a\\\":\\\"b\\\"}\"", "\"impact\":\"line\\nline\"",
                        "\"sequence\":7", "\"hash\":\"" + "b".repeat(64) + "\"");
            });
        }
        answers(204, "");
        client(AUTHORITY).checkpoint(CHECKPOINT);
        assertThat(authority.requests).singleElement().satisfies(r -> {
            assertThat(r.method() + " " + r.path()).isEqualTo("PUT /service/v1/checkpoints/7");
            assertThat(r.body()).isEqualTo("{\"hash\":\"" + "b".repeat(64) + "\"}");
        });
    }

    @Test
    void statusIsReadCompletely() throws Exception {
        answers(200, status(DIGEST, "EXECUTING", "{\"number\":1,\"grantId\":\"x\",\"outcome\":\"NOT_APPLIED\",\"reportedAt\":\"2026-12-23T10:00:00.123456Z\"},"
                + "{\"number\":2,\"grantId\":\"y\",\"outcome\":null,\"reportedAt\":null}"));
        AuthorityClient.Status status = client(AUTHORITY).status(ID).orElseThrow();
        assertThat(status.digest()).isEqualTo(DIGEST);
        assertThat(status.state()).isEqualTo("EXECUTING");
        assertThat(status.attempts()).containsExactly(
                new AuthorityClient.Attempt(1, "NOT_APPLIED", Instant.parse("2026-12-23T10:00:00.123456Z")),
                new AuthorityClient.Attempt(2, null, null));
        answers(404, "{\"error\":\"not_found\"}");
        assertThat(client(AUTHORITY).status(ID)).isEmpty();
    }

    @Test
    void onlyTheAuthoritysOwnWordIsARefusal() throws Exception {
        for (int status : new int[] {400, 409}) {
            answers(status, "{\"error\":\"not_covered\"}");
            assertThatThrownBy(() -> client(AUTHORITY).submit(ID, "{}", "", CHECKPOINT))
                    .isInstanceOfSatisfying(RefusedException.class, e -> assertThat(e.code()).isEqualTo("not_covered"));
        }
        answers(409, "{\"error\":\"" + "a".repeat(64) + "\"}");
        assertThatThrownBy(() -> client(AUTHORITY).submit(ID, "{}", "", CHECKPOINT)).isInstanceOf(RefusedException.class);
        for (Answer answer : new Answer[] {new Answer(409, "{\"error\":\"" + "a".repeat(65) + "\"}"), new Answer(409, "<html>"), new Answer(400, "{\"error\":\"NOT a code\"}"), new Answer(403, "{\"error\":\"x\"}"),
                new Answer(404, "{\"error\":\"not_found\"}"), new Answer(503, "{\"error\":\"unavailable\"}"), new Answer(302, ""), new Answer(0, "")}) {
            answers(answer.status(), answer.body());
            assertThatThrownBy(() -> client(AUTHORITY).submit(ID, "{}", "", CHECKPOINT)).as(answer.toString())
                    .isInstanceOf(UnavailableException.class);
            assertThatThrownBy(() -> client(AUTHORITY).checkpoint(CHECKPOINT)).isInstanceOf(UnavailableException.class);
            assertThat(authority.requests).noneMatch(r -> r.path().equals("/elsewhere"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "[]", "{}", "not json", "{\"operationId\":\"00000000-0000-4000-8000-000000000001\"} trailing"})
    void anAnswerThatIsNotOneIsNoAnswer(String body) {
        answers(200, body);
        assertThatThrownBy(() -> client(AUTHORITY).status(ID)).isInstanceOf(UnavailableException.class);
    }

    @Test
    void everyFieldOfAStatusIsChecked() {
        String good = "{\"number\":1,\"outcome\":\"APPLIED\",\"reportedAt\":\"2026-12-23T10:00:00Z\"}";
        for (String body : new String[] {status("A".repeat(64), "APPROVED", good), status(DIGEST, "approved", good),
                status(DIGEST, "APPROVED", good).replace("000001", "000002"), status(DIGEST, "APPROVED", good).replace("APPLIED", "applied"),
                status(DIGEST, "APPROVED", good.replace("1,", "\"1\",")), status(DIGEST, "APPROVED", good.replace("\"2026-12-23T10:00:00Z\"", "null")),
                status(DIGEST, "APPROVED", good.replace("\"APPLIED\"", "null")), status(DIGEST, "APPROVED", good.replace("2026-12-23T", "")),
                status(DIGEST, "APPROVED", good).replace("[", "{\"a\":[").replace("]", "]}"),
                status(DIGEST, "APPROVED", good).replace("[", "{\"a\":").replace("]", "}"),
                status(DIGEST, "APPROVED", good).replace("\"state\"", "\"digest\":\"x\",\"state\""), status(DIGEST, "APPROVED", " ".repeat(65_536))}) {
            answers(200, body);
            assertThatThrownBy(() -> client(AUTHORITY).status(ID)).as(body).isInstanceOf(UnavailableException.class);
        }
        for (Answer answer : new Answer[] {new Answer(404, "{\"error\":\"other\"}"), new Answer(201, status(DIGEST, "APPROVED", good)),
                new Answer(500, status(DIGEST, "APPROVED", good))}) {
            answers(answer.status(), answer.body());
            assertThatThrownBy(() -> client(AUTHORITY).status(ID)).as(answer.toString()).isInstanceOf(UnavailableException.class);
        }
    }

    @Test
    void anotherServiceOfTheSameAuthorityOfCertificatesIsRefused() {
        answers(200, status(DIGEST, "APPROVED", ""));
        assertThatThrownBy(() -> client("spiffe://identivyr.lab/other").status(ID)).isInstanceOf(UnavailableException.class);
        assertThat(authority.requests).isEmpty();
    }

    private static String status(String digest, String state, String attempts) {
        return "{\"operationId\":\"" + ID + "\",\"digest\":\"" + digest + "\",\"state\":\"" + state + "\",\"attempts\":[" + attempts + "]}";
    }
}
