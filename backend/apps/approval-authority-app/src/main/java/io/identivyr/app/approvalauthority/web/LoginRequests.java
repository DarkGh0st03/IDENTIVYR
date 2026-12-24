package io.identivyr.app.approvalauthority.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

/**
 * Sign-ins in progress (state, nonce, PKCE verifier), kept here and named by a cookie of their own.
 *
 * <p>The session cookie is {@code SameSite=Strict}, so the browser does not send it when the identity provider redirects
 * back. This cookie is {@code Lax}, opens nothing by itself, lasts ten minutes and is used once.
 */
final class LoginRequests implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

    /** Name of the attribute, of the sign-in and then of the request, that holds the page to go to afterwards. */
    static final String RETURN = LoginRequests.class.getName() + ".return";
    static final String COOKIE = "__Host-idv-sign-in";
    private static final Duration LIFETIME = Duration.ofMinutes(10);
    private static final int MAX_PENDING = 1000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private record Pending(OAuth2AuthorizationRequest request, Instant until) {
    }

    private final Clock clock;
    /** Oldest first: when full, or expired, the oldest goes. */
    private final Map<String, Pending> pending = new LinkedHashMap<>();

    LoginRequests(Clock clock) {
        this.clock = clock;
    }

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        String key = key(request);
        synchronized (pending) {
            Pending p = key == null ? null : pending.get(key);
            return p != null && clock.instant().isBefore(p.until()) ? p.request() : null;
        }
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorization, HttpServletRequest request, HttpServletResponse response) {
        if (authorization == null) {
            removeAuthorizationRequest(request, response);
            return;
        }
        byte[] value = new byte[32];
        RANDOM.nextBytes(value);
        String key = Base64.getUrlEncoder().withoutPadding().encodeToString(value);
        Instant now = clock.instant();
        synchronized (pending) {
            pending.values().removeIf(p -> !now.isBefore(p.until()));
            if (pending.size() >= MAX_PENDING) {
                pending.remove(pending.keySet().iterator().next());
            }
            pending.put(key, new Pending(authorization, now.plus(LIFETIME)));
        }
        response.addHeader(HttpHeaders.SET_COOKIE, cookie(key, LIFETIME));
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        OAuth2AuthorizationRequest found = loadAuthorizationRequest(request);
        String key = key(request);
        if (key != null) {
            synchronized (pending) {
                pending.remove(key);
            }
            response.addHeader(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO));
        }
        if (found != null) {
            // For the page that follows the sign-in.
            request.setAttribute(RETURN, found.getAttribute(RETURN));
        }
        return found;
    }

    private static String cookie(String value, Duration maxAge) {
        return ResponseCookie.from(COOKIE, value).path("/").secure(true).httpOnly(true).sameSite("Lax").maxAge(maxAge).build().toString();
    }

    private static String key(HttpServletRequest request) {
        if (request.getCookies() != null) {
            for (Cookie c : request.getCookies()) {
                if (c.getName().equals(COOKIE)) {
                    return c.getValue();
                }
            }
        }
        return null;
    }
}
