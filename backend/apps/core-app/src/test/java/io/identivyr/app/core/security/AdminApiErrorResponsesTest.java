package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

/** RFC 6750 §3 responses of the admin API, including the cases the HTTP tests cannot reach. */
class AdminApiErrorResponsesTest {

    private static final String REALM = "Bearer realm=\"identivyr-admin-api\"";

    private final AdminApiErrorResponses responses = new AdminApiErrorResponses();
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @Test
    @DisplayName("No credentials: 401 with a challenge without error code")
    void missingCredentials() {
        responses.commence(request, response, new InsufficientAuthenticationException("anonymous"));

        assertChallenge(401, REALM);
    }

    @Test
    @DisplayName("Rejected token: 401 invalid_token; the description of the failed check is not disclosed")
    void invalidToken() {
        responses.onAuthenticationFailure(request, response,
                new InvalidBearerTokenException("The aud claim is not valid: expected identivyr-core-api"));

        assertChallenge(401, REALM + ", error=\"invalid_token\"");
        assertThat(response.getHeader("WWW-Authenticate")).doesNotContain("aud", "error_description", "error_uri");
    }

    @Test
    @DisplayName("Malformed request: 400 invalid_request")
    void invalidRequest() {
        responses.onAuthenticationFailure(request, response,
                new OAuth2AuthenticationException(BearerTokenErrors.invalidRequest("Found multiple bearer tokens")));

        assertChallenge(400, REALM + ", error=\"invalid_request\"");
    }

    @Test
    @DisplayName("Authenticated but not permitted: 403 insufficient_scope")
    void insufficientScope() {
        responses.handle(request, response, new AccessDeniedException("denied"));

        assertChallenge(403, REALM + ", error=\"insufficient_scope\"");
    }

    @Test
    @DisplayName("Signing keys unavailable: 503 without a challenge (a server condition, not a credential problem)")
    void keysUnavailable() {
        responses.onAuthenticationFailure(request, response,
                new AuthenticationServiceException("Couldn't retrieve remote JWK set"));

        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getHeader("WWW-Authenticate")).isNull();
        assertThat(response.getContentAsByteArray()).isEmpty();
    }

    private void assertChallenge(int status, String challenge) {
        assertThat(response.getStatus()).isEqualTo(status);
        assertThat(response.getHeaders("WWW-Authenticate")).containsExactly(challenge);
        assertThat(response.getContentAsByteArray()).isEmpty();
    }
}
