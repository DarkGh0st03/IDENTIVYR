package io.identivyr.app.core.security;

import io.identivyr.app.core.api.SignInController;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/** The one address of the API that needs no token, and only for reading: {@link SignInController}. */
@Configuration(proxyBeanMethods = false)
class SignInSecurityConfiguration {

    private static final Set<String> READ = Set.of(HttpMethod.GET.name(), HttpMethod.HEAD.name());

    @Bean
    @Order(0)
    SecurityFilterChain signInSecurityFilterChain(HttpSecurity http) throws Exception {
        http.securityMatcher(request -> READ.contains(request.getMethod()) && request.getRequestURI().equals(SignInController.PATH))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }
}
