package io.identivyr.app.core;

import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.testsupport.RuntimeBaselineContract;
import org.junit.jupiter.api.AfterAll;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import io.identivyr.app.core.persistence.PlatformTestDatabase;

/**
 * Integration test: starts the full identivyr-core runtime on a random port and checks the baseline.
 *
 * <p>The admin API ({@code /api/**}) is the one OAuth 2.0 protected resource (ADR-034), so it answers
 * with RFC 6750 Bearer challenges; every other path keeps the bare M0.1 {@code 401}. The core trusts a
 * local issuer here, so the result does not depend on whether an admin Keycloak happens to be running.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CoreApplicationIT extends RuntimeBaselineContract {

    private static final String CHALLENGE = "Bearer realm=\"identivyr-admin-api\"";
    private static final LocalIssuer ISSUER = new LocalIssuer();

    @DynamicPropertySource
    static void trustLocalIssuer(DynamicPropertyRegistry registry) {
        PlatformTestDatabase.shared().register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Override
    protected String challengeWithoutToken(String path) {
        return isAdminApi(path) ? CHALLENGE : null;
    }

    @Override
    protected String challengeForRejectedToken(String path) {
        return isAdminApi(path) ? CHALLENGE + ", error=\"invalid_token\"" : null;
    }

    private static boolean isAdminApi(String path) {
        return path.equals("/api") || path.startsWith("/api/");
    }
}
