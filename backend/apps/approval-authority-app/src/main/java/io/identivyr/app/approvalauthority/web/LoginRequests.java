package io.identivyr.app.approvalauthority.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;

/**
 * Sign-ins in progress. State, nonce and PKCE verifier are kept in a cookie, encrypted and authenticated with a key of this
 * process, and nowhere else: starting a sign-in takes no memory, so nobody can push out the sign-ins of others (ADR-064).
 *
 * <p>The session cookie is {@code SameSite=Strict}, so the browser does not send it when the identity provider redirects
 * back. This cookie is {@code Lax}, opens nothing by itself and is valid for ten minutes. That a sign-in ends once is up to
 * the identity provider, whose code can be used once.
 */
final class LoginRequests implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

    /** Name of the attribute, of the sign-in and then of the request, that holds the page to go to afterwards. */
    static final String RETURN = LoginRequests.class.getName() + ".return";
    static final String COOKIE = "__Host-idv-sign-in";
    private static final Duration LIFETIME = Duration.ofMinutes(10);
    private static final int TAG_BITS = 128;
    private static final int IV_BYTES = 12;
    /** None of the values can hold it: they are encoded for a URL, a number, and an address of a page. */
    private static final String BETWEEN = "\n";

    private final Clock clock;
    private final ClientRegistration client;
    private final SecretKeySpec key;
    /** A number used once with this key, and not a random one: anybody can start sign-ins, as many as they like. */
    private final AtomicLong used = new AtomicLong();

    LoginRequests(Clock clock, ClientRegistration client) {
        this.clock = clock;
        this.client = client;
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        this.key = new SecretKeySpec(random, "AES");
    }

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        String value = value(request);
        String plain = value == null ? null : decrypt(value);
        if (plain == null) {
            return null;
        }
        String[] kept = plain.split(BETWEEN, -1);
        if (!clock.instant().isBefore(Instant.ofEpochMilli(Long.parseLong(kept[0])))) {
            return null;
        }
        return OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri(client.getProviderDetails().getAuthorizationUri()).clientId(client.getClientId())
                .redirectUri(client.getRedirectUri()).scopes(client.getScopes()).state(kept[1])
                .attributes(Map.of(OAuth2ParameterNames.REGISTRATION_ID, client.getRegistrationId(), OidcParameterNames.NONCE, kept[2],
                        PkceParameterNames.CODE_VERIFIER, kept[3], RETURN, kept[4]))
                .build();
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorization, HttpServletRequest request, HttpServletResponse response) {
        if (authorization == null) {
            removeAuthorizationRequest(request, response);
            return;
        }
        String value = encrypt(String.join(BETWEEN, List.of(Long.toString(clock.instant().plus(LIFETIME).toEpochMilli()), authorization.getState(),
                authorization.getAttribute(OidcParameterNames.NONCE), authorization.getAttribute(PkceParameterNames.CODE_VERIFIER),
                authorization.getAttribute(RETURN))));
        response.addHeader(HttpHeaders.SET_COOKIE, cookie(value, LIFETIME));
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        OAuth2AuthorizationRequest found = loadAuthorizationRequest(request);
        if (value(request) != null) {
            response.addHeader(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO));
        }
        if (found != null) {
            // For the page that follows the sign-in.
            request.setAttribute(RETURN, found.getAttribute(RETURN));
        }
        return found;
    }

    private String encrypt(String plain) {
        byte[] iv = ByteBuffer.allocate(IV_BYTES).putLong(IV_BYTES - Long.BYTES, used.getAndIncrement()).array();
        try {
            byte[] sealed = cipher(Cipher.ENCRYPT_MODE, iv).doFinal(plain.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(ByteBuffer.allocate(IV_BYTES + sealed.length).put(iv).put(sealed).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the sign-in cannot be kept", e);
        }
    }

    /** Null for anything that this process did not write. */
    private String decrypt(String value) {
        try {
            byte[] all = Base64.getUrlDecoder().decode(value);
            if (all.length <= IV_BYTES) {
                return null;
            }
            byte[] iv = Arrays.copyOf(all, IV_BYTES);
            return new String(cipher(Cipher.DECRYPT_MODE, iv).doFinal(all, IV_BYTES, all.length - IV_BYTES), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return null;
        }
    }

    private Cipher cipher(int mode, byte[] iv) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
        return cipher;
    }

    private static String cookie(String value, Duration maxAge) {
        return ResponseCookie.from(COOKIE, value).path("/").secure(true).httpOnly(true).sameSite("Lax").maxAge(maxAge).build().toString();
    }

    private static String value(HttpServletRequest request) {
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
