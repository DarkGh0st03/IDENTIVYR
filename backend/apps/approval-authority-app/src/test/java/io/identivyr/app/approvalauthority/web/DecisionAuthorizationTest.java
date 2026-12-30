package io.identivyr.app.approvalauthority.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.sun.net.httpserver.HttpServer;
import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.operation.Refusal;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.app.approvalauthority.web.DecisionAuthorization.Role;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.testsupport.TestServicePki;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/** Each condition of a decision alone, without the sign-in that normally excludes most of them. */
@ExtendWith(OutputCaptureExtension.class)
class DecisionAuthorizationTest {

    private static final Instant NOW = Instant.parse("2026-12-23T12:00:00Z");
    private static final String CLIENT = "authority";
    private static final String APPROVER = "{\"sub\":\"ada\",\"resource_access\":{\"authority\":{\"roles\":[7,\"other\",\"remediation-approver\"]}}}";

    private final AtomicReference<String> asked = new AtomicReference<>();
    private volatile int status = 200;
    private volatile String body = APPROVER;
    /** Moves on by itself only while the identity provider answers. */
    private final AtomicReference<Instant> time = new AtomicReference<>(NOW);
    private final Clock clock = new Clock() {
        @Override
        public Instant instant() {
            return time.get();
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    };
    private volatile Duration answerTakes = Duration.ZERO;
    private HttpServer server;
    private DecisionAuthorization authorization;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            asked.set(exchange.getRequestURI().getPath() + " " + exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            time.updateAndGet(t -> t.plus(answerTakes));
            if (exchange.getRequestURI().getPath().equals("/elsewhere")) {
                bytes = APPROVER.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
            } else {
                exchange.getResponseHeaders().set("Location", "/elsewhere");
                exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            }
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        authorization = authorization("http", new IdentityProviderChannel(null, "loopback"));
    }

    private DecisionAuthorization authorization(String scheme, IdentityProviderChannel channel) {
        URI issuer = URI.create(scheme + "://127.0.0.1:" + server.getAddress().getPort());
        return new DecisionAuthorization(new WebProperties(URI.create("http://approval.localhost:1"), issuer, CLIENT, "secret",
                "mfa", null, null, null, Duration.ofSeconds(2)), channel, clock);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void aRecentAuthenticationConfirmedByTheIdentityProviderDecides() {
        Person person = confirm(user(NOW.minusSeconds(60), "mfa"), token(NOW.plusSeconds(200)));
        assertThat(person.id()).isEqualTo("ada");
        assertThat(person.name()).isEqualTo("ada.b");
        assertThat(person.authenticatedAt()).isEqualTo(NOW.minusSeconds(60));
        assertThat(person.decideBefore()).isEqualTo(NOW.plusSeconds(10));
        assertThat(asked.get()).isEqualTo("/protocol/openid-connect/userinfo Bearer the-token");
    }

    @Test
    void theTimeToDecideStartsBeforeTheIdentityProviderAnswers() {
        answerTakes = Duration.ofSeconds(4);
        assertThat(confirm(user(NOW.minusSeconds(60), "mfa"), token(NOW.plusSeconds(200))).decideBefore()).isEqualTo(NOW.plusSeconds(10));
    }

    @Test
    void theDecisionEndsWithWhateverEndsFirst() {
        assertThat(confirm(user(NOW.minusSeconds(60), "mfa"), token(NOW.plusSeconds(3))).decideBefore()).isEqualTo(NOW.plusSeconds(3));
        assertThat(confirm(user(NOW.minusSeconds(296), "mfa"), token(NOW.plusSeconds(200))).decideBefore()).isEqualTo(NOW.plusSeconds(4));
        assertThat(confirm(user(NOW.minusSeconds(296), "mfa"), token(NOW.plusSeconds(3))).decideBefore()).isEqualTo(NOW.plusSeconds(3));
    }

    @Test
    void eachMissingProofAsksForANewAuthentication() {
        Instant recent = NOW.minusSeconds(60);
        OAuth2AccessToken valid = token(NOW.plusSeconds(200));
        refused(Reason.REAUTHENTICATE, user(null, "mfa"), valid);
        refused(Reason.REAUTHENTICATE, user(recent, "pwd"), valid);
        refused(Reason.REAUTHENTICATE, user(recent, null), valid);
        refused(Reason.REAUTHENTICATE, user(NOW.minusSeconds(301), "mfa"), valid);
        refused(Reason.REAUTHENTICATE, user(recent, "mfa"), null);
        refused(Reason.REAUTHENTICATE, user(recent, "mfa"), token(null));
        refused(Reason.REAUTHENTICATE, user(recent, "mfa"), token(NOW));
        refused(Reason.REAUTHENTICATE, user(recent, "mfa"), token(NOW.minusSeconds(1)));
        assertThat(asked.get()).as("the identity provider was not asked").isNull();
    }

    @Test
    void onlyAClearAnswerOfTheIdentityProviderIsAccepted() {
        for (int refusal : new int[] {401, 403}) {
            answers(refusal, "", Reason.REAUTHENTICATE);
        }
        for (int failure : new int[] {201, 204, 302, 500, 503}) {
            answers(failure, failure == 204 ? "" : APPROVER, Reason.UNVERIFIABLE);
        }
        for (String unusable : List.of("", "[]", "not json", "{}", "{\"sub\":7}", APPROVER.replace("\"ada\"", "\"rita\""),
                APPROVER.replace("\"ada\"", "null"), APPROVER + " ".repeat(64 * 1024))) {
            answers(200, unusable, Reason.UNVERIFIABLE);
        }
        for (String without : List.of("{\"sub\":\"ada\"}", APPROVER.replace("remediation-approver", "remediation-requester"),
                APPROVER.replace("\"authority\"", "\"console\""))) {
            answers(200, without, Reason.NOT_PERMITTED);
        }
        server.stop(0);
        refused(Reason.UNVERIFIABLE, user(NOW, "mfa"), token(NOW.plusSeconds(200)));
    }

    @Test
    void theIdentityProviderIsReachedWithTlsOnly(@TempDir Path folder, CapturedOutput output) throws Exception {
        assertThatIllegalArgumentException().isThrownBy(() -> authorization("http", new IdentityProviderChannel(null, null)))
                .withMessageContaining("identivyr.authority.web.issuer uses plain http");

        authorization = authorization("https", new IdentityProviderChannel(TestServicePki.create(folder).caCertificate().toString(), null));
        refused(Reason.UNVERIFIABLE, user(NOW, "mfa"), token(NOW.plusSeconds(200)));
        assertThat(asked.get()).as("the token was not sent").isNull();
        assertThat(output.getAll()).contains("The identity provider is not trusted: it does not speak TLS as required");
    }

    @Test
    void theRoleOfTheSignInIsNeededToo() {
        assertThatExceptionOfType(Refusal.class).isThrownBy(() -> authorization.confirm(user(NOW, "mfa"), token(NOW.plusSeconds(200)), Role.REQUESTER))
                .matches(e -> e.reason() == Reason.NOT_PERMITTED);
        assertThat(asked.get()).isNull();
    }

    @Test
    void thePagesCanBeReadForAWhile() {
        assertThat(authorization.current(user(NOW.minusSeconds(1799), "mfa"))).isTrue();
        assertThat(authorization.current(user(NOW.minusSeconds(1800), "mfa"))).isFalse();
        assertThat(authorization.current(user(null, "mfa"))).isFalse();
    }

    @Test
    void anUnusualNameIsReplacedByTheIdentifier() {
        assertThat(DecisionAuthorization.name(named("ada.b"))).isEqualTo("ada.b");
        assertThat(DecisionAuthorization.name(named("x".repeat(64)))).hasSize(64);
        for (String unusual : new String[] {null, "", "Ada <b>", "x".repeat(65)}) {
            assertThat(DecisionAuthorization.name(named(unusual))).isEqualTo("ada");
        }
    }

    private void answers(int status, String body, Reason expected) {
        this.status = status;
        this.body = body;
        refused(expected, user(NOW, "mfa"), token(NOW.plusSeconds(200)));
    }

    private void refused(Reason expected, OidcUser user, OAuth2AccessToken token) {
        assertThatExceptionOfType(Refusal.class).as(status + " " + body).isThrownBy(() -> confirm(user, token))
                .matches(e -> e.reason() == expected, expected.name());
    }

    private Person confirm(OidcUser user, OAuth2AccessToken token) {
        return authorization.confirm(user, token, Role.APPROVER);
    }

    private static OAuth2AccessToken token(Instant expiresAt) {
        return new OAuth2AccessToken(TokenType.BEARER, "the-token", null, expiresAt);
    }

    private static OidcUser named(String name) {
        var id = OidcIdToken.withTokenValue("id").subject("ada");
        return new DefaultOidcUser(List.of(), (name == null ? id : id.claim("preferred_username", name)).build());
    }

    private static OidcUser user(Instant authenticated, String acr) {
        var id = OidcIdToken.withTokenValue("id").subject("ada").claim("preferred_username", "ada.b");
        if (authenticated != null) {
            id.authTime(authenticated);
        }
        if (acr != null) {
            id.authenticationContextClass(acr);
        }
        return new DefaultOidcUser(List.of(), id.build(),
                new OidcUserInfo(Map.of("sub", "ada", "resource_access", Map.of(CLIENT, Map.of("roles", List.of("remediation-approver"))))));
    }
}
