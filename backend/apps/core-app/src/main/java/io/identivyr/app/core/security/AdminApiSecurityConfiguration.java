package io.identivyr.app.core.security;

import io.identivyr.app.core.api.AccessController;
import io.identivyr.app.core.api.AdminSessionController;
import io.identivyr.app.core.api.LedgerController;
import io.identivyr.app.core.api.ObservationRunAdministrationController;
import io.identivyr.app.core.api.ObservedChangesController;
import io.identivyr.app.core.api.GovernanceController;
import io.identivyr.app.core.api.IdentityController;
import io.identivyr.app.core.api.ProjectionController;
import io.identivyr.app.core.api.RemediationController;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.audit.CorrelationIdFilter;
import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.client.RestTemplate;

/**
 * Administrative API security: OAuth 2.0 resource server for admin access tokens (ADR-034).
 *
 * <p>Applies to {@code /api/**} only and is evaluated before the shared baseline, which keeps
 * denying everything else. Inside {@code /api/**} authorization is explicit and deny-by-default:
 * each endpoint names the role it requires, and any other request is denied.
 *
 * <ul>
 *   <li>The administrative mutations, abandoning an open observation run (M1.4a) and proposing a
 *       remediation (M4-C), also need a recent step-up ({@link StepUpAuthorizationManager}); without it the answer is {@code 401
 *       insufficient_user_authentication} (RFC 9470).
 *   <li>Bearer tokens are read from the {@code Authorization} header only (never from the query
 *       string or form body).
 *   <li>Errors follow RFC 6750 §3: a {@code Bearer} challenge with an error code only, and no
 *       body ({@link AdminApiErrorResponses}). Missing token or invalid token: {@code 401}. Valid
 *       token without the required role: {@code 403}. Signing keys unavailable: {@code 503}.
 *   <li>Every request gets a correlation id ({@link CorrelationIdFilter}). A {@code 403} for an
 *       authenticated caller is recorded as an {@code admin.access.denied} audit event, best
 *       effort ({@link AdminAuditRecorder#recordDenied}).
 *   <li>Stateless: no HTTP session and no cookies. CSRF protection is disabled because no
 *       credential is sent automatically by the browser; the bearer token must be attached
 *       explicitly by the client.
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({AdminOidcProperties.class, AdminStepUpProperties.class})
public class AdminApiSecurityConfiguration {

    static final String API_PATHS = "/api/**";

    private static final AdminApiErrorResponses ERRORS = new AdminApiErrorResponses();

    @Bean
    @Order(1)
    SecurityFilterChain adminApiSecurityFilterChain(HttpSecurity http, JwtDecoder adminJwtDecoder,
            AdminOidcProperties properties, AdminStepUpProperties stepUp, AdminAuditRecorder audit, Clock clock)
            throws Exception {
        AccessDeniedHandler deniedAndAudited = (request, response, exception) -> {
            audit.recordDenied(SecurityContextHolder.getContext().getAuthentication(), request, denialReason(exception));
            ERRORS.handle(request, response, exception);
        };
        var liveness = new AdminSessionLiveness(stepUp, properties, AdminAuthoritiesConverter.PLATFORM_ADMIN_ROLE);
        var recentStepUp = new StepUpAuthorizationManager(AdminAuthoritiesConverter.PLATFORM_ADMIN, properties, stepUp, clock,
                liveness::check);
        http.securityMatcher(API_PATHS)
                .addFilterBefore(new CorrelationIdFilter(), BearerTokenAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, AdminSessionController.PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        .requestMatchers(HttpMethod.GET, LedgerController.EVENTS_PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        .requestMatchers(HttpMethod.GET, LedgerController.VERIFICATION_PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        // The current-state projection (M1.4b): read-only views, no step-up needed.
                        .requestMatchers(HttpMethod.GET, ProjectionController.SOURCES_PATH,
                                ProjectionController.SOURCE_MATCHER, ProjectionController.OBJECTS_MATCHER,
                                ProjectionController.RELATIONSHIPS_MATCHER)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        // The identity derivation (M1.4c): read-only, evaluated on request, no step-up needed.
                        .requestMatchers(HttpMethod.GET, IdentityController.SUMMARY_PATH, IdentityController.INVENTORY_PATH,
                                IdentityController.PRINCIPAL_PATH, IdentityController.IDENTITY_PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        // The governance findings (M3-C): read-only, no step-up needed.
                        .requestMatchers(HttpMethod.GET, GovernanceController.FINDINGS_PATH, GovernanceController.FINDING_MATCHER,
                                GovernanceController.LATEST_EVALUATION_PATH, GovernanceController.EVALUATIONS_PATH,
                                GovernanceController.EVALUATION_MATCHER, ObservedChangesController.PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        // The access evaluators (M2-11): read-only. The question is a POST to stay out of the URL; no step-up.
                        .requestMatchers(HttpMethod.GET, AccessController.CAPABILITIES_PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        .requestMatchers(HttpMethod.POST, AccessController.EVALUATIONS_PATH,
                                AccessController.INVERSE_EVALUATIONS_PATH)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        // M1.4a, ADR-041: role and a recent step-up.
                        .requestMatchers(HttpMethod.POST, ObservationRunAdministrationController.ABANDONMENT_MATCHER)
                                .access(recentStepUp)
                        // M4-C, ADR-054: proposing a remediation is a mutation; reading them is not. Nothing here approves one.
                        .requestMatchers(HttpMethod.POST, RemediationController.PATH).access(recentStepUp)
                        .requestMatchers(HttpMethod.GET, RemediationController.PATH, RemediationController.ONE_MATCHER)
                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)
                        .anyRequest().denyAll())
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(jwt -> jwt
                                .decoder(adminJwtDecoder)
                                .jwtAuthenticationConverter(new AdminAuthoritiesConverter(properties.audience())))
                        .authenticationEntryPoint(ERRORS)
                        .accessDeniedHandler(deniedAndAudited)
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override
                            public <O extends BearerTokenAuthenticationFilter> O postProcess(O filter) {
                                filter.setAuthenticationFailureHandler(ERRORS);
                                return filter;
                            }
                        }))
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .rememberMe(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(ERRORS)
                        .accessDeniedHandler(deniedAndAudited)
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override
                            public <O extends BearerTokenAuthenticationFilter> O postProcess(O filter) {
                                filter.setAuthenticationFailureHandler(ERRORS);
                                return filter;
                            }
                        }));
        return http.build();
    }

    /**
     * Decoder for admin access tokens: RS256 only, keys from the configured key set only, then the
     * claim checks of {@link AdminTokenValidators}.
     *
     * <p>Key-set behaviour (Spring Security 7.2 with Nimbus JOSE 10.9, verified by
     * {@code AdminApiKeyAvailabilityIT}; ADR-034 §3): keys are fetched lazily, so the core starts and
     * stays ready while Keycloak is down. A fetched key set is cached in memory for 5 minutes. A
     * token whose {@code kid} is not in the cached set, or any token once the cache has expired,
     * triggers a new fetch. If that fetch fails, the request fails closed with {@code 503}. Within
     * the cache lifetime, tokens signed with a cached key are still validated while Keycloak is
     * unavailable.
     */
    private static String denialReason(Exception exception) {
        if (exception instanceof StepUpRequiredException) {
            return "step-up-required";
        }
        if (exception instanceof AdminSessionNotActiveException) {
            return "session-not-active";
        }
        if (exception instanceof AdminSessionUnverifiableException) {
            return "session-unverifiable";
        }
        return "not-permitted";
    }

    @Bean
    JwtDecoder adminJwtDecoder(AdminOidcProperties properties) {
        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(properties.jwksTimeout());
        requestFactory.setReadTimeout(properties.jwksTimeout());
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(properties.jwkSetUri().toString())
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .restOperations(new RestTemplate(requestFactory))
                .build();
        decoder.setJwtValidator(AdminTokenValidators.create(properties, Clock.systemUTC()));
        return decoder;
    }
}
