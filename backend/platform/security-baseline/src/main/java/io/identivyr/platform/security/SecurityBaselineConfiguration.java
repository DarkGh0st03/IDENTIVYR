package io.identivyr.platform.security;

import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * Restrictive-by-default HTTP security shared by every IDENTIVYR runtime.
 *
 * <p>M0.1 deliberately ships no authentication mechanism. Health, liveness and readiness probes
 * are public; every other request is rejected with {@code 401 Unauthorized}. Authentication
 * (admin Keycloak) and authorization arrive in later M0 tasks and must replace, not loosen, this
 * baseline.
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityBaselineConfiguration implements EnvironmentAware {

    /** Probe endpoints that orchestrators may call without credentials. */
    public static final String[] PUBLIC_PROBE_PATHS = {
        "/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness"
    };

    /** Before any port is opened. */
    @Override
    public void setEnvironment(Environment environment) {
        ListeningAddress.require(environment);
    }

    @Bean
    SecurityFilterChain baselineSecurityFilterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.GET, PUBLIC_PROBE_PATHS).permitAll()
                        .anyRequest().denyAll())
                // A refused request must leave no state behind. This chain denies everything but the probes and is
                // stateless, so it holds no CSRF token; keeping CSRF on would only have the token repository open a
                // session that the request never uses. Disabling it changes no behaviour the baseline relies on.
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .rememberMe(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(errors -> errors.authenticationEntryPoint(
                        new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        return http.build();
    }

    /**
     * Replaces Spring Boot's development user, so that no generated password is ever created or
     * written to the logs.
     */
    @Bean
    AuthenticationManager authenticationManager() {
        return new RejectAllAuthenticationManager();
    }
}
