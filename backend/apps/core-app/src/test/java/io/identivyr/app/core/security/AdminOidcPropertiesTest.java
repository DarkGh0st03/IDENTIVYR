package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.net.URI;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AdminOidcPropertiesTest {

    private static AdminOidcProperties properties(String issuer, String jwks) {
        return new AdminOidcProperties(URI.create(issuer), URI.create(jwks), "identivyr-core-api",
                Set.of("identivyr-admin-web"), "mfa", null, null);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "http://localhost:8180/realms/identivyr-admin",
        "http://127.0.0.1:8180/realms/identivyr-admin",
        "https://idp.example.org/realms/identivyr-admin"})
    void acceptsHttpsAndLoopbackHttp(String issuer) {
        var properties = properties(issuer, issuer + "/protocol/openid-connect/certs");

        assertThat(properties.clockSkew()).isEqualTo(Duration.ofSeconds(30));
        assertThat(properties.jwksTimeout()).isEqualTo(Duration.ofSeconds(5));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "http://idp.example.org/realms/identivyr-admin",
        "http://10.0.0.5:8180/realms/identivyr-admin",
        "ftp://localhost/realms/identivyr-admin",
        "https://operator@idp.example.org/realms/identivyr-admin",
        "https://idp.example.org/realms/identivyr-admin?x=1",
        "/realms/identivyr-admin"})
    void rejectsUnsafeIssuer(String issuer) {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> properties(issuer, "https://idp.example.org/certs"))
                .withMessageContaining("issuer-uri");
    }

    @Test
    void rejectsPlainHttpKeySetOnRemoteHost() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> properties("https://idp.example.org/realms/a", "http://idp.example.org/certs"))
                .withMessageContaining("jwk-set-uri");
    }

    @Test
    void requiresAudienceAcrAndAuthorizedParties() {
        URI issuer = URI.create("https://idp.example.org/realms/a");
        URI jwks = URI.create("https://idp.example.org/certs");

        assertThatIllegalArgumentException().isThrownBy(() ->
                new AdminOidcProperties(issuer, jwks, " ", Set.of("web"), "mfa", null, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                new AdminOidcProperties(issuer, jwks, "api", Set.of(), "mfa", null, null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                new AdminOidcProperties(issuer, jwks, "api", Set.of("web"), null, null, null));
    }

    @Test
    void boundsClockSkew() {
        URI issuer = URI.create("https://idp.example.org/realms/a");
        URI jwks = URI.create("https://idp.example.org/certs");

        assertThatIllegalArgumentException().isThrownBy(() ->
                new AdminOidcProperties(issuer, jwks, "api", Set.of("web"), "mfa", Duration.ofMinutes(5), null));
        assertThatIllegalArgumentException().isThrownBy(() ->
                new AdminOidcProperties(issuer, jwks, "api", Set.of("web"), "mfa", Duration.ofSeconds(-1), null));
    }
}
