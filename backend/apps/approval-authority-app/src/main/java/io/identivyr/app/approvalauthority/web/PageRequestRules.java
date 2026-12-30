package io.identivyr.app.approvalauthority.web;

import io.identivyr.platform.security.SecurityBaselineConfiguration;
import io.identivyr.platform.security.requests.Claim;
import io.identivyr.platform.security.requests.Claim.Kind;
import io.identivyr.platform.security.requests.RequestRules;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Component;

/**
 * Whom the requests of the authority's pages count for. Signed in means that the sign-in was completed: neither a cookie
 * that somebody invented nor a session without a person is enough. Halting everything and revoking an approval, for whoever
 * is signed in, are outside every count: at worst they wait for the previous one of the same person.
 */
@Component
final class PageRequestRules implements RequestRules {

    private static final List<String> PROBES = List.of(SecurityBaselineConfiguration.PUBLIC_PROBE_PATHS);
    private static final String LIVENESS = "/actuator/health/liveness";
    private static final Pattern STOPS = Pattern.compile("/approval/halt|/approval/operations/[^/]+/revoke");

    private final String host;

    PageRequestRules(WebProperties properties) {
        this.host = properties.publicOrigin().getRawAuthority();
    }

    @Override
    public Claim claim(HttpServletRequest request) {
        String path = request.getRequestURI(); // as the security rules read it
        boolean reads = request.getMethod().equals("GET") || request.getMethod().equals("HEAD");
        if (reads && (path.equals(LIVENESS) || path.equals(WebSecurityConfiguration.STYLE) || path.equals(WebSecurityConfiguration.LOGIN))) {
            return Claim.of(Kind.OPEN);
        }
        if (reads && PROBES.contains(path)) {
            return Claim.of(Kind.PROBE);
        }
        if (reads && path.equals(WebSecurityConfiguration.CALLBACK)) {
            return Claim.of(Kind.RETURN);
        }
        HttpSession session = request.getSession(false);
        String person = session == null ? null : signedIn(session);
        if (person == null) {
            return Claim.of(Kind.STRANGER);
        }
        return new Claim(!reads && STOPS.matcher(path).matches() ? Kind.STOP : Kind.PERSON, person);
    }

    /** The person, whatever the session: one account can have many. Null if nobody has signed in. */
    private static String signedIn(HttpSession session) {
        return session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY) instanceof SecurityContext context
                && context.getAuthentication() instanceof Authentication who && who.isAuthenticated() && who.getPrincipal() instanceof OidcUser user
                ? user.getSubject() : null;
    }

    /** Without a sign-in there is nothing that could be sent here. The check of the form would read all of it first. */
    @Override
    public boolean refusedWithBody(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!host.equalsIgnoreCase(request.getHeader(HttpHeaders.HOST))) {
            response.setStatus(HttpStatus.UNAUTHORIZED.value()); // there are no pages under another name
            return true;
        }
        answer(response, HttpStatus.FORBIDDEN, ApprovalPages.message("Not allowed", WebSecurityConfiguration.NOT_ALLOWED));
        return true;
    }

    @Override
    public void tooMany(HttpServletRequest request, HttpServletResponse response, Claim claim) throws IOException {
        if (claim.kind() == Kind.STRANGER) {
            // Starting a sign-in is not counted, so that a person gets in while others ask without end.
            answer(response, HttpStatus.TOO_MANY_REQUESTS, Page.start("Not done")
                    .html("<p class=\"notice\">Too many requests arrived together from people who have not signed in. Nothing was changed.</p><p><a href=\"")
                    .html(WebSecurityConfiguration.LOGIN).html("\">Sign in</a></p>").end());
            return;
        }
        String text = claim.kind() == Kind.STOP
                ? "This request was not carried out. Of your requests, one that halts or revokes is running and another waits. Look at what they did, then try again."
                : "Too many requests arrived together. Nothing was changed. Try again in " + response.getHeader(HttpHeaders.RETRY_AFTER) + " seconds.";
        answer(response, HttpStatus.TOO_MANY_REQUESTS, ApprovalPages.message("Not done", text));
    }

    /** The headers that the security of the pages adds, which has not run yet. */
    private static void answer(HttpServletResponse response, HttpStatus status, String html) throws IOException {
        response.setHeader("Content-Security-Policy", WebSecurityConfiguration.CONTENT_SECURITY_POLICY);
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "same-origin");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        WebSecurityConfiguration.write(response, status, html);
    }
}
