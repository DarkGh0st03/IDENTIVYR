package io.identivyr.app.approvalauthority;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.support.LocalIdentityProvider;
import io.identivyr.app.approvalauthority.support.AuthorityTestDatabase;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.testsupport.RuntimeBaselineContract;
import java.nio.file.Files;
import java.time.Clock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The runtime with its default configuration. The pages answer on the public origin only: under any other name, here the
 * loopback address, the authority is as closed as every other runtime.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApprovalAuthorityApplicationIT extends RuntimeBaselineContract {

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws Exception {
        AuthorityTestDatabase.shared().register(registry);
        String key = Authority.keyFile(Files.createTempDirectory("authority-key")).toString();
        registry.add("identivyr.authority.signing-key-file", () -> key);
        registry.add("identivyr.authority.web.client-secret", () -> new LocalIdentityProvider("x", Clock.systemUTC()).clientSecret);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/approval", "/approval/style.css", "/approval/sign-in/authority", "/approval/callback", "/service/v1/work",
        "/service/v1/operations/6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f506", "/login", "/oauth2/authorization/authority", "/logout"})
    void neitherPagesNorServicesAnswerHere(String path) throws Exception {
        var response = get(path);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }
}
