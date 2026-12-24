package io.identivyr.app.approvalauthority.channel;

import io.identivyr.app.approvalauthority.operation.AuthorityProperties;
import io.identivyr.platform.security.ServiceIdentity;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * Security of the service port: the client certificate is the only credential, its single SPIFFE name must equal a
 * configured identity, and each identity has one role with its own requests. The chain covers every request of the port,
 * so the pages do not exist there, and these paths do not exist on the port of the pages. No service can decide: there
 * is no request to confirm, approve or resume.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ChannelProperties.class)
class ChannelConfiguration {

    static final String CORE = "CORE";
    static final String EXECUTOR = "EXECUTOR";

    @Bean
    ChannelListener channelListener(ChannelProperties properties, AuthorityProperties authority) {
        if (properties.enabled() && authority.targets().stream().anyMatch(t -> t.executor().equals(properties.core()))) {
            throw new IllegalArgumentException("identivyr.authority.channel.core must not be an executor");
        }
        return new ChannelListener(properties);
    }

    @Bean
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> channelConnector(ChannelListener listener) {
        return listener::addTo;
    }

    @Bean
    @Order(0)
    SecurityFilterChain serviceChannel(HttpSecurity http, ChannelListener listener, ChannelProperties properties,
            AuthorityProperties authority) throws Exception {
        UserDetailsService services = identity -> {
            String role;
            if (identity.equals(properties.core())) {
                role = CORE;
            } else if (authority.targets().stream().anyMatch(t -> t.executor().equals(identity))) {
                role = EXECUTOR;
            } else {
                throw new UsernameNotFoundException("not a configured service");
            }
            return User.withUsername(identity).password("{noop}not-used").roles(role).build();
        };
        String operation = ChannelController.OPERATIONS + "/*";
        http.securityMatcher(listener::isServiceRequest)
                .x509(x509 -> x509
                        .x509PrincipalExtractor(certificate -> ServiceIdentity.of(certificate).orElse(null))
                        .userDetailsService(services))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.PUT, operation, ChannelController.CHECKPOINTS + "/*").hasRole(CORE)
                        .requestMatchers(HttpMethod.GET, operation).hasRole(CORE)
                        .requestMatchers(HttpMethod.GET, ChannelController.WORK).hasRole(EXECUTOR)
                        .requestMatchers(HttpMethod.PUT, operation + "/attempts/*", operation + "/attempts/*/outcome").hasRole(EXECUTOR)
                        .anyRequest().denyAll())
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .rememberMe(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .anonymous(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                        .accessDeniedHandler((request, response, denied) -> response.setStatus(HttpStatus.FORBIDDEN.value())));
        return http.build();
    }
}
