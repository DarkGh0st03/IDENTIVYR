package io.identivyr.app.core.security;

import io.identivyr.app.core.api.SignInController;
import io.identivyr.platform.security.SecurityBaselineConfiguration;
import io.identivyr.platform.security.requests.Claim;
import io.identivyr.platform.security.requests.Claim.Kind;
import io.identivyr.platform.security.requests.RequestRules;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.stereotype.Component;

/**
 * Whom the requests of the administrative port count for. A person is whoever the token names, once the token has been
 * checked as the API checks it: a token that somebody invented counts for the address it comes from.
 */
@Component
final class AdminRequestRules implements RequestRules {

    private static final List<String> PROBES = List.of(SecurityBaselineConfiguration.PUBLIC_PROBE_PATHS);
    private static final String LIVENESS = "/actuator/health/liveness";
    private static final byte[] TOO_MANY = "{\"error\":\"request-limit\"}".getBytes(StandardCharsets.US_ASCII);

    private static final String CHECKED = AdminRequestRules.class.getName() + ".checked";

    private final JwtDecoder tokens;
    private final DefaultBearerTokenResolver resolver = new DefaultBearerTokenResolver();

    AdminRequestRules(JwtDecoder adminJwtDecoder) {
        this.tokens = adminJwtDecoder;
    }

    @Override
    public Claim claim(HttpServletRequest request) {
        // As the security rules read it: decoded.
        String path = request.getServletPath() + (request.getPathInfo() == null ? "" : request.getPathInfo());
        boolean reads = request.getMethod().equals("GET") || request.getMethod().equals("HEAD");
        if (reads && (path.equals(LIVENESS) || path.equals(SignInController.PATH))) {
            return Claim.of(Kind.OPEN);
        }
        if (reads && PROBES.contains(path)) {
            return Claim.of(Kind.PROBE);
        }
        if (!path.equals("/api") && !path.startsWith("/api/")) {
            return Claim.of(Kind.FILE); // of the console, or a refusal that costs nothing
        }
        try {
            String token = resolver.resolve(request);
            return token == null ? Claim.of(Kind.STRANGER) : new Claim(Kind.PERSON, check(request, token).getSubject());
        } catch (OAuth2AuthenticationException | BadJwtException e) {
            return Claim.of(Kind.STRANGER);
        } catch (JwtException e) {
            return Claim.of(Kind.UNVERIFIABLE);
        }
    }

    /** What the check of the token gave: a token, or why not. */
    private record Checked(String token, Jwt accepted, JwtException refused) {
    }

    /** Checked once in a request, here and for the API: a second check of an unknown key would read the keys again. */
    Jwt check(HttpServletRequest request, String token) {
        Checked checked = (Checked) request.getAttribute(CHECKED);
        if (checked == null || !checked.token().equals(token)) {
            try {
                checked = new Checked(token, tokens.decode(token), null);
            } catch (JwtException e) {
                checked = new Checked(token, null, e);
            }
            request.setAttribute(CHECKED, checked);
        }
        if (checked.refused() != null) {
            throw checked.refused();
        }
        return checked.accepted();
    }

    /** The API refuses without reading it. */
    @Override
    public boolean refusedWithBody(HttpServletRequest request, HttpServletResponse response) {
        return false;
    }

    @Override
    public void tooMany(HttpServletRequest request, HttpServletResponse response, Claim claim) throws IOException {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        if (claim.kind() == Kind.UNVERIFIABLE) {
            // Perhaps a person who has signed in. The same answer as without the limit.
            response.setHeader(HttpHeaders.RETRY_AFTER, AdminApiErrorResponses.KEYS_RETRY_AFTER);
            response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            return;
        }
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write(TOO_MANY);
    }
}
