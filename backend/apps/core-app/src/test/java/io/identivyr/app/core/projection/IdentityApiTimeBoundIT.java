package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The API evaluation's time bound (M1.4c corrective review, §3; matrix C-63): an API evaluation that exceeds
 * {@code api.max-evaluation-time} is refused as a whole ({@code 422}) and audited with
 * {@code bound:max-evaluation-time}. The bound here (one nanosecond) is exceeded by any evaluation.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class IdentityApiTimeBoundIT {

    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String HR = ProjectionLab.key("time-hr");
    static final String AD = ProjectionLab.key("time-ad");
    static final String OU = "subtree:ou=a,dc=lab";

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        IdentityApiBoundsIT.register(registry, DB, ISSUER, HR, AD, OU, "api.max-evaluation-time", "1ns");
    }

    @BeforeAll
    static void history() {
        ProjectionLab lab = new ProjectionLab(DB)
                .configure(HR, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()))
                .configure(AD, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run(HR).object("source", "hr.employee", "e9001").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run(AD).object(OU, "ad.user", "u-1", "employee_id", "e9001").publish()).isEqualTo("PUBLISHED");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    @DisplayName("C-63: an API evaluation beyond its time bound is refused and audited with the bound")
    void timeBound() throws Exception {
        long before = IdentityApiBoundsIT.headSequence();
        var response = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
                + "/api/v1/admin/identity/summary")).timeout(Duration.ofSeconds(30)).GET()
                .header("Authorization", "Bearer " + ISSUER.adminToken()).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(422);
        assertThat(IdentityApiBoundsIT.events(before)).contains("admin.identity.read FAILURE")
                .contains("\"refusal\":\"bound:max-evaluation-time\"");
    }
}
