package io.identivyr.app.core.security;

import io.identivyr.app.core.audit.AdminApiEndpoints;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.audit.CorrelationIdFilter;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.platform.security.SigningKeys;
import io.identivyr.platform.security.requests.RequestLimits;
import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.client.RestTemplate;

/**
 * Administrative API security: OAuth 2.0 resource server for admin access tokens (ADR-034).
 *
 * <p>Applies to {@code /api/**} only and is evaluated before the shared baseline, which keeps
 * denying everything else. Inside {@code /api/**} authorization is explicit and deny-by-default:
 * {@link AdminRoutes} names the roles of each route, and any other request is denied.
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
    SecurityFilterChain adminApiSecurityFilterChain(HttpSecurity http, AdminRequestRules rules,
            AdminOidcProperties properties, AdminStepUpProperties stepUp, IdentityProviderChannel channel, AdminAuditRecorder audit,
            RequestLimits limits, Clock clock)
            throws Exception {
        AccessDeniedHandler deniedAndAudited = (request, response, exception) -> {
            Authentication caller = SecurityContextHolder.getContext().getAuthentication();
            // One row in the ledger for each: whoever insists gets 429 and no more rows (ADR-064).
            if (!limits.mayBeRefused(caller.getName(), request, response)) {
                return;
            }
            audit.recordDenied(caller, request, denialReason(exception));
            ERRORS.handle(request, response, exception);
        };
        var liveness = new AdminSessionLiveness(stepUp, properties, channel);
        var recentStepUp = new StepUpAuthorizationManager(properties, stepUp, clock, liveness::check);
        var authorities = new AdminAuthoritiesConverter(properties.audience());
        http.securityMatcher(API_PATHS)
                .addFilterBefore(new CorrelationIdFilter(), BearerTokenAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> {
                    for (AdminRoutes.Route route : AdminRoutes.ALL) {
                        var requests = auth.requestMatchers(route.method(), route.path());
                        if (route.need() == AdminRoutes.Need.ACT) {
                            requests.access(recentStepUp);
                        } else {
                            requests.hasAnyAuthority(route.need().authorities());
                        }
                    }
                    auth.anyRequest().denyAll();
                })
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .authenticationManagerResolver(request -> {
                            var provider = new JwtAuthenticationProvider(token -> rules.check(request, token));
                            provider.setJwtAuthenticationConverter(authorities);
                            return new ProviderManager(provider);
                        })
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

    private static String denialReason(Exception exception) {
        if (exception instanceof StepUpRequiredException) {
            return "step-up-required";
        }
        if (exception instanceof RolesNotSeparatedException) {
            return "roles-not-separated";
        }
        if (exception instanceof AdminSessionNotActiveException) {
            return "session-not-active";
        }
        if (exception instanceof AdminSessionUnverifiableException) {
            return "session-unverifiable";
        }
        return "not-permitted";
    }

    /** The paths that the audit may name: here, because the table of the routes is of this package and the audit does not know it. */
    @Bean
    AdminApiEndpoints adminApiEndpoints() {
        return new AdminApiEndpoints(AdminRoutes.paths());
    }

    /**
     * Decoder for admin access tokens: RS256 only, keys from the configured key set only, then the
     * claim checks of {@link AdminTokenValidators}.
     *
     * <p>How the keys are read: {@link SigningKeys} and ADR-064, verified by {@code AdminApiKeyAvailabilityIT}. The core
     * starts and stays ready while Keycloak is down. Without the keys that a token needs, the request fails closed with
     * {@code 503}; tokens signed with a key read less than 5 minutes ago are still checked.
     */
    @Bean
    JwtDecoder adminJwtDecoder(AdminOidcProperties properties, IdentityProviderChannel channel) {
        channel.require("identivyr.security.admin-oidc.issuer-uri", properties.issuerUri(), properties.issuerUri());
        channel.require("identivyr.security.admin-oidc.jwk-set-uri", properties.jwkSetUri(), properties.issuerUri());
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(
                        new SigningKeys(properties.jwkSetUri(), new RestTemplate(channel.requests(properties.jwksTimeout()))))
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .build();
        decoder.setJwtValidator(AdminTokenValidators.create(properties, Clock.systemUTC()));
        return decoder;
    }
}
