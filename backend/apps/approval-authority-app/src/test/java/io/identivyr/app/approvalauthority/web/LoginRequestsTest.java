package io.identivyr.app.approvalauthority.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

class LoginRequestsTest {

    private Instant now = Instant.parse("2026-12-23T12:00:00Z");
    private final Clock clock = new Clock() {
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
    };
    private static final ClientRegistration CLIENT = ClientRegistration.withRegistrationId("authority").clientId("c").clientSecret("s")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("http://localhost/approval/callback").scope("openid", "profile")
            .authorizationUri("https://localhost/auth").tokenUri("https://localhost/token").build();
    private final LoginRequests requests = new LoginRequests(clock, CLIENT);

    @Test
    void aSignInComesBackWithItsOwnCookieWithinTenMinutes() {
        String first = save("one");
        String second = save("two");
        assertThat(state(first)).isEqualTo("one");
        assertThat(state(second)).isEqualTo("two");
        assertThat(requests.loadAuthorizationRequest(new MockHttpServletRequest())).isNull();

        var response = new MockHttpServletResponse();
        var request = with(first);
        OAuth2AuthorizationRequest found = requests.removeAuthorizationRequest(request, response);
        assertThat(response.getHeader("Set-Cookie")).startsWith(LoginRequests.COOKIE + "=;").contains("Max-Age=0");
        assertThat(request.getAttribute(LoginRequests.RETURN)).isEqualTo("/approval/ledger");
        assertThat(found.getRedirectUri()).isEqualTo("http://localhost/approval/callback");
        assertThat(found.getClientId()).isEqualTo("c");
        assertThat(found.getScopes()).containsExactlyInAnyOrder("openid", "profile");
        assertThat(found.getAttributes()).containsOnly(entry("registration_id", "authority"), entry("nonce", "nonce of one"),
                entry("code_verifier", "verifier of one"), entry(LoginRequests.RETURN, "/approval/ledger"));

        now = now.plus(Duration.ofMinutes(10)).minusMillis(1);
        assertThat(state(second)).isEqualTo("two");
        now = now.plusMillis(1);
        assertThat(state(second)).isNull();
        assertThat(requests.removeAuthorizationRequest(with(second), new MockHttpServletResponse())).isNull();
    }

    @Test
    void savingNothingTakesTheCookieAway() {
        var response = new MockHttpServletResponse();
        requests.saveAuthorizationRequest(null, with(save("one")), response);
        assertThat(response.getHeader("Set-Cookie")).startsWith(LoginRequests.COOKIE + "=;").contains("Max-Age=0");
    }

    /** Whoever starts many sign-ins takes nothing from those of the others. */
    @Test
    void theNumberOfSignInsInProgressHasNoLimitAndNobodysIsLost() {
        String oldest = save("oldest");
        Set<String> all = new HashSet<>();
        for (int i = 0; i < 20_000; i++) {
            all.add(save("same"));
        }
        assertThat(all).as("never the same twice").hasSize(20_000);
        assertThat(all.stream().map(c -> c.substring(0, 16)).distinct()).as("a number is used once").hasSize(20_000);
        assertThat(state(oldest)).isEqualTo("oldest");
    }

    @Test
    void theCookieSaysNothingAndCannotBeChanged() {
        String cookie = save("one");
        byte[] bytes = Base64.getUrlDecoder().decode(cookie);
        assertThat(new String(bytes, StandardCharsets.ISO_8859_1)).doesNotContain("one", "nonce", "verifier", "/approval");
        for (int i = 0; i < bytes.length; i++) {
            byte[] changed = bytes.clone();
            changed[i] ^= 1;
            assertThat(state(Base64.getUrlEncoder().withoutPadding().encodeToString(changed))).as("byte %d", i).isNull();
        }
        for (String other : new String[] {"", "unknown", "*", "AAAAAAAAAAAAAAAA", cookie.substring(4)}) {
            assertThat(state(other)).isNull();
        }
        assertThat(new LoginRequests(clock, CLIENT).loadAuthorizationRequest(with(cookie))).as("of another process").isNull();
    }

    private String save(String state) {
        var response = new MockHttpServletResponse();
        requests.saveAuthorizationRequest(OAuth2AuthorizationRequest.authorizationCode().clientId("c").authorizationUri("https://localhost/auth")
                .state(state).attributes(a -> a.putAll(Map.of("nonce", "nonce of " + state, "code_verifier", "verifier of " + state,
                        LoginRequests.RETURN, "/approval/ledger"))).build(), new MockHttpServletRequest(), response);
        String cookie = response.getHeader("Set-Cookie");
        assertThat(cookie).startsWith(LoginRequests.COOKIE + "=").contains("Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=600");
        assertThat(cookie.length()).isLessThan(4096);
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
