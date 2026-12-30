package io.identivyr.app.core.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrorCodes;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

/**
 * Error responses of the admin API (ADR-034): RFC 6750 §3 Bearer challenges with an error code
 * only, never an {@code error_description} or {@code error_uri}, and never a body.
 *
 * <table>
 *   <caption>Responses</caption>
 *   <tr><th>Situation</th><th>Status</th><th>{@code WWW-Authenticate}</th></tr>
 *   <tr><td>No bearer token</td><td>401</td><td>{@code Bearer realm="identivyr-admin-api"}</td></tr>
 *   <tr><td>Malformed request (for example, several tokens)</td><td>400</td>
 *       <td>{@code Bearer realm="identivyr-admin-api", error="invalid_request"}</td></tr>
 *   <tr><td>Token rejected for any reason</td><td>401</td>
 *       <td>{@code Bearer realm="identivyr-admin-api", error="invalid_token"}</td></tr>
 *   <tr><td>Valid token, request not permitted</td><td>403</td>
 *       <td>{@code Bearer realm="identivyr-admin-api", error="insufficient_scope"}</td></tr>
 *   <tr><td>Valid token and role, but no recent step-up for an administrative mutation (M1.4a)</td>
 *       <td>401</td><td>{@code Bearer realm="identivyr-admin-api", error="insufficient_user_authentication",
 *       acr_values="mfa", max_age="300"} (RFC 9470)</td></tr>
 *   <tr><td>Administrative mutation, session ended or account disabled at the IdP</td><td>401</td>
 *       <td>{@code Bearer realm="identivyr-admin-api", error="invalid_token"}</td></tr>
 *   <tr><td>Administrative mutation, IdP cannot confirm the session</td><td>503</td><td>none</td></tr>
 *   <tr><td>Token cannot be checked because the signing keys cannot be retrieved</td><td>503</td>
 *       <td>none; {@code Retry-After}</td></tr>
 * </table>
 *
 * <p>Every rejection reason (signature, issuer, audience, expiry, {@code acr}, and so on) gives
 * the same {@code invalid_token} challenge, so the response is not an oracle for which check
 * failed. The last case is a server-side condition, not a credential problem: the request fails
 * closed, the client is not told to discard its token, and one warning without the token is
 * logged.
 */
final class AdminApiErrorResponses implements AuthenticationEntryPoint, AuthenticationFailureHandler,
        AccessDeniedHandler {

    static final String REALM = "identivyr-admin-api";
    /** RFC 9470 §3. */
    static final String INSUFFICIENT_USER_AUTHENTICATION = "insufficient_user_authentication";

    /** Seconds, as {@code SigningKeys} limits how often the keys are read. */
    static final String KEYS_RETRY_AFTER = "10";

    private static final Logger LOG = LoggerFactory.getLogger(AdminApiErrorResponses.class);

    /** Entry point: no token, or a token rejected by the resource server. */
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException exception) {
        if (exception instanceof OAuth2AuthenticationException oauth2) {
            if (BearerTokenErrorCodes.INVALID_REQUEST.equals(oauth2.getError().getErrorCode())) {
                challenge(response, HttpStatus.BAD_REQUEST, BearerTokenErrorCodes.INVALID_REQUEST);
            } else {
                challenge(response, HttpStatus.UNAUTHORIZED, BearerTokenErrorCodes.INVALID_TOKEN);
            }
        } else {
            challenge(response, HttpStatus.UNAUTHORIZED, null);
        }
    }

    /** Failure of the bearer-token filter: a rejected token, or keys that cannot be retrieved. */
    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException exception) {
        if (exception instanceof AuthenticationServiceException) {
            LOG.warn("Admin API request not authenticated: the token signing keys could not be retrieved");
            response.setHeader(HttpHeaders.RETRY_AFTER, KEYS_RETRY_AFTER);
            response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            return;
        }
        commence(request, response, exception);
    }

    /** Authenticated, but the request is not permitted. */
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
            AccessDeniedException exception) {
        if (exception instanceof AdminSessionNotActiveException) {
            challenge(response, HttpStatus.UNAUTHORIZED, BearerTokenErrorCodes.INVALID_TOKEN);
            return;
        }
        if (exception instanceof AdminSessionUnverifiableException) {
            response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            return;
        }
        if (exception instanceof StepUpRequiredException stepUp) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"" + REALM + "\", error=\""
                    + INSUFFICIENT_USER_AUTHENTICATION + "\", acr_values=\"" + stepUp.acr() + "\", max_age=\""
                    + stepUp.maxAge().toSeconds() + "\"");
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            return;
        }
        challenge(response, HttpStatus.FORBIDDEN, BearerTokenErrorCodes.INSUFFICIENT_SCOPE);
    }

    private static void challenge(HttpServletResponse response, HttpStatus status, String error) {
        String value = "Bearer realm=\"" + REALM + "\"" + (error == null ? "" : ", error=\"" + error + "\"");
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, value);
        response.setStatus(status.value());
    }
}
