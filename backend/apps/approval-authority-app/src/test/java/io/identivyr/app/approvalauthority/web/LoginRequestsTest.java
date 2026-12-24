package io.identivyr.app.approvalauthority.web;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.http.Cookie;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

class LoginRequestsTest {

    private Instant now = Instant.parse("2026-12-23T12:00:00Z");
    private final LoginRequests requests = new LoginRequests(new Clock() {
        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    });

    @Test
    void aSignInIsUsedOnceWithItsOwnCookieWithinTenMinutes() {
        String first = save("one");
        String second = save("two");
        assertThat(first).isNotEqualTo(second);
        assertThat(state(first)).isEqualTo("one");
        assertThat(state(second)).isEqualTo("two");
        assertThat(state("unknown")).isNull();
        assertThat(requests.loadAuthorizationRequest(new MockHttpServletRequest())).isNull();

        var response = new MockHttpServletResponse();
        assertThat(requests.removeAuthorizationRequest(with(first), response).getState()).isEqualTo("one");
        assertThat(response.getHeader("Set-Cookie")).startsWith(LoginRequests.COOKIE + "=;").contains("Max-Age=0");
        assertThat(state(first)).isNull();

        now = now.plus(Duration.ofMinutes(10)).minusNanos(1);
        assertThat(state(second)).isEqualTo("two");
        now = now.plusNanos(1);
        assertThat(state(second)).isNull();
        assertThat(requests.removeAuthorizationRequest(with(second), new MockHttpServletResponse())).isNull();
    }

    @Test
    void savingNothingForgetsTheSignIn() {
        String key = save("one");
        requests.saveAuthorizationRequest(null, with(key), new MockHttpServletResponse());
        assertThat(state(key)).isNull();
    }

    @Test
    void theNumberOfSignInsInProgressIsLimitedAndTheOldestGoes() {
        String oldest = save("oldest");
        String next = save("next");
        for (int i = 2; i < 1000; i++) {
            save("s" + i);
        }
        assertThat(state(oldest)).isEqualTo("oldest");
        save("one more");
        assertThat(state(oldest)).isNull();
        assertThat(state(next)).isEqualTo("next");
    }

    @Test
    void whatHasExpiredMakesRoomFirst() {
        for (int i = 0; i < 999; i++) {
            save("old" + i);
        }
        now = now.plus(Duration.ofMinutes(5));
        String recent = save("recent");
        now = now.plus(Duration.ofMinutes(5));
        for (int i = 0; i < 999; i++) {
            save("new" + i);
        }
        assertThat(state(recent)).isEqualTo("recent");
    }

    private String save(String state) {
        var response = new MockHttpServletResponse();
        requests.saveAuthorizationRequest(OAuth2AuthorizationRequest.authorizationCode().clientId("c").authorizationUri("http://localhost/auth")
                .state(state).build(), new MockHttpServletRequest(), response);
        String cookie = response.getHeader("Set-Cookie");
        assertThat(cookie).startsWith(LoginRequests.COOKIE + "=").contains("Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=600");
        return cookie.substring(cookie.indexOf('=') + 1, cookie.indexOf(';'));
    }

    private String state(String key) {
        var found = requests.loadAuthorizationRequest(with(key));
        return found == null ? null : found.getState();
    }

    private static MockHttpServletRequest with(String key) {
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie("other", "x"), new Cookie(LoginRequests.COOKIE, key));
        return request;
    }
}
