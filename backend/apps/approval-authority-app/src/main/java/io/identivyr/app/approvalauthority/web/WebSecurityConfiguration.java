package io.identivyr.app.approvalauthority.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.CrossOriginOpenerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

/**
 * Security of the authority's pages (ADR-052 §2): sign-in with the authority's own confidential client, a session kept on
 * the server, and no token in the browser. Nothing of the console is accepted: neither its access tokens nor its
 * cookies, which belong to another host.
 *
 * <p>The chain covers {@code /approval} on the configured host only. Everything else, the same paths under another host
 * name included, stays with the shared baseline, which refuses it.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(WebProperties.class)
class WebSecurityConfiguration {

    static final String REGISTRATION = "authority";
    static final String LOGIN = "/approval/sign-in/" + REGISTRATION;
    static final String STYLE = "/approval/style.css";
    /** Where to go after sign-in: kept with the sign-in on the server, and only one of these. */
    static final String TO = "to";
    private static final Pattern TARGET =
            Pattern.compile("/approval(/operations/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?");

    static final String CONTENT_SECURITY_POLICY =
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    @Bean
    DecisionAuthorization decisionAuthorization(WebProperties properties, Clock clock) {
        return new DecisionAuthorization(properties, clock);
    }

    @Bean
    ClientRegistrationRepository clientRegistrations(WebProperties p) {
        return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId(REGISTRATION)
                .clientId(p.clientId()).clientSecret(p.clientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(p.publicOrigin() + "/approval/callback")
                .scope("openid", "profile")
                .issuerUri(p.issuer().toString())
                .authorizationUri(p.endpoint("auth")).tokenUri(p.endpoint("token")).jwkSetUri(p.endpoint("certs"))
                .userInfoUri(p.endpoint("userinfo")).userNameAttributeName("sub")
                .build());
    }

    /** Tokens stay in the server's session, never shared between two sessions of the same person. */
    @Bean
    OAuth2AuthorizedClientRepository authorizedClients() {
        return new HttpSessionOAuth2AuthorizedClientRepository();
    }

    @Bean
    JwtDecoderFactory<ClientRegistration> idTokenDecoders(WebProperties properties, Clock clock) {
        return registration -> {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(registration.getProviderDetails().getJwkSetUri())
                    .jwsAlgorithm(SignatureAlgorithm.RS256).restOperations(new RestTemplate(requests(properties.timeout()))).build();
            var timestamps = new JwtTimestampValidator(Duration.ofSeconds(30));
            timestamps.setClock(clock);
            var idToken = new OidcIdTokenValidator(registration);
            idToken.setClock(clock);
            // Without proof of MFA, and of when it was, nobody is signed in at all.
            OAuth2TokenValidator<Jwt> mfa = token -> properties.requiredAcr().equals(token.getClaimAsString("acr"))
                    && token.getClaimAsInstant("auth_time") != null ? OAuth2TokenValidatorResult.success()
                    : OAuth2TokenValidatorResult.failure(new OAuth2Error("insufficient_authentication"));
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(timestamps, idToken, mfa));
            return decoder;
        };
    }

    @Bean
    @Order(1)
    SecurityFilterChain approvalSecurityFilterChain(HttpSecurity http, WebProperties properties, ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientRepository clients, DecisionAuthorization authorization, Clock clock) throws Exception {
        String host = properties.publicOrigin().getRawAuthority();
        var resolver = new DefaultOAuth2AuthorizationRequestResolver(registrations, "/approval/sign-in");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce().andThen(request -> request
                // Always a new authentication: a decision never rests on a session opened elsewhere, the console included.
                .additionalParameters(p -> p.putAll(Map.of("prompt", "login", "acr_values", properties.requiredAcr())))));
        LoginRequests requests = new LoginRequests(clock);

        var tokens = new RestClientAuthorizationCodeTokenResponseClient();
        tokens.setRestClient(RestClient.builder().requestFactory(requests(properties.timeout()))
                .configureMessageConverters(c -> c.addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
        var userinfo = new DefaultOAuth2UserService();
        var userinfoCalls = new RestTemplate(requests(properties.timeout()));
        userinfoCalls.setErrorHandler(new OAuth2ErrorResponseErrorHandler());
        userinfo.setRestOperations(userinfoCalls);
        var users = new OidcUserService();
        users.setOauth2UserService(userinfo);
        users.setRetrieveUserInfo(request -> true);

        http.securityMatcher(request -> (request.getRequestURI().equals("/approval") || request.getRequestURI().startsWith("/approval/"))
                        && host.equalsIgnoreCase(request.getHeader(HttpHeaders.HOST)))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(STYLE).permitAll()
                        .anyRequest().access((authentication, context) ->
                                new AuthorizationDecision(allowed(authentication.get(), authorization))))
                // CSRF stays fully required; the token is only stored when a session already exists, so a request
                // that was never signed in cannot obtain a matching one and no session is opened for it (SR, DoS).
                .csrf(csrf -> csrf.csrfTokenRepository(new SessionBoundCsrfTokenRepository()))
                .oauth2Login(login -> login
                        .loginPage(LOGIN)
                        .clientRegistrationRepository(registrations)
                        .authorizedClientRepository(clients)
                        .authorizationEndpoint(e -> e.authorizationRequestResolver(new ReturningResolver(resolver))
                                .authorizationRequestRepository(requests))
                        .redirectionEndpoint(e -> e.baseUri("/approval/callback"))
                        .tokenEndpoint(e -> e.accessTokenResponseClient(tokens))
                        .userInfoEndpoint(e -> e.oidcUserService(users))
                        .successHandler((request, response, authentication) ->
                                write(response, HttpStatus.OK, Page.goOn("Signed in", returnTo(request))))
                        .failureHandler((request, response, failure) -> write(response, HttpStatus.UNAUTHORIZED, ApprovalPages.message(
                                "Sign-in failed", "The sign-in was not completed. Nothing was changed."))))
                .logout(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .anonymous(a -> { })
                .rememberMe(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint((request, response, e) -> {
                            String target = TARGET.matcher(request.getRequestURI()).matches() && request.getMethod().equals("GET")
                                    ? request.getRequestURI() : "/approval";
                            response.sendRedirect(LOGIN + "?" + TO + "=" + target);
                        })
                        .accessDeniedHandler((request, response, e) -> write(response, HttpStatus.FORBIDDEN, ApprovalPages.message(
                                "Not allowed", "Your account has no role here, or this page was open for too long. Nothing was changed."))))
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY))
                        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN))
                        .crossOriginOpenerPolicy(c -> c.policy(
                                CrossOriginOpenerPolicyHeaderWriter.CrossOriginOpenerPolicy.SAME_ORIGIN))
                        .crossOriginResourcePolicy(c -> c.policy(
                                CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy.SAME_ORIGIN)));
        return http.build();
    }

    /** One of the two roles, and an authentication not too old. An old one is as no authentication: sign in again. */
    private static boolean allowed(Authentication authentication, DecisionAuthorization authorization) {
        if (authentication == null || !(authentication.getPrincipal() instanceof OidcUser user)) {
            return false;
        }
        if (!authorization.current(user)) {
            throw new CredentialsExpiredException("sign in again");
        }
        return !authorization.roles(user).isEmpty();
    }

    /**
     * CSRF is enforced as before, but the token is written only when a session already exists. A caller that has not
     * signed in gets a token that is never stored, so it can never match and the state-changing request stays 403 —
     * and no session is created to hold it. Every form page is reached only after sign-in, when the session is there.
     */
    private static final class SessionBoundCsrfTokenRepository implements CsrfTokenRepository {

        private final HttpSessionCsrfTokenRepository delegate = new HttpSessionCsrfTokenRepository();

        @Override
        public CsrfToken generateToken(HttpServletRequest request) {
            return delegate.generateToken(request);
        }

        @Override
        public void saveToken(CsrfToken token, HttpServletRequest request, HttpServletResponse response) {
            // Clearing (a null token, at sign-out) needs no session; storing one is skipped until a session exists.
            if (token == null || request.getSession(false) != null) {
                delegate.saveToken(token, request, response);
            }
        }

        @Override
        public CsrfToken loadToken(HttpServletRequest request) {
            return delegate.loadToken(request);
        }
    }

    /** Adds to the sign-in the page the person wanted. */
    private record ReturningResolver(DefaultOAuth2AuthorizationRequestResolver resolver)
            implements OAuth2AuthorizationRequestResolver {

        @Override
        public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
            return returning(resolver.resolve(request), request);
        }

        @Override
        public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String registrationId) {
            return returning(resolver.resolve(request, registrationId), request);
        }

        private static OAuth2AuthorizationRequest returning(OAuth2AuthorizationRequest found, HttpServletRequest request) {
            String to = request.getParameter(TO);
            return found == null ? null : OAuth2AuthorizationRequest.from(found)
                    .attributes(a -> a.put(LoginRequests.RETURN, to != null && TARGET.matcher(to).matches() ? to : "/approval")).build();
        }
    }

    private static String returnTo(HttpServletRequest request) {
        return request.getAttribute(LoginRequests.RETURN) instanceof String target ? target : "/approval";
    }

    static void write(HttpServletResponse response, HttpStatus status, String html) throws IOException {
        response.setStatus(status.value());
        response.setContentType("text/html;charset=UTF-8");
        response.getOutputStream().write(html.getBytes(StandardCharsets.UTF_8));
    }

    /** Bounded calls that follow no redirect. */
    private static SimpleClientHttpRequestFactory requests(Duration timeout) {
        var factory = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(HttpURLConnection connection, String method) throws IOException {
                super.prepareConnection(connection, method);
                connection.setInstanceFollowRedirects(false);
            }
        };
        factory.setConnectTimeout(timeout);
        factory.setReadTimeout(timeout);
        return factory;
    }
}
