package io.identivyr.app.core.observation;

import io.identivyr.platform.security.ServiceIdentity;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.metrics.Metrics.Label;
import java.time.Clock;
import java.util.List;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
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
 * Wiring of the observation-ingest listener and its security (M1.1).
 *
 * <p>The ingest security chain applies to every request that arrives on the ingest port, whatever its
 * path, and is evaluated before the admin API chain, so admin paths do not exist on that port and
 * ingest paths do not exist on the admin port (the shared baseline denies them there).
 *
 * <ul>
 *   <li>Authentication: the client certificate only, already validated by TLS. The peer's service
 *       identity is its single SPIFFE-style URI name, and it must equal a configured client identity
 *       exactly. Bearer tokens, cookies and passwords are ignored: an admin browser token is never a
 *       service credential.
 *   <li>Authorization: deny by default; only the three {@code PUT} operations, for role
 *       {@code READ_PLANE}, and what each other {@link ServicePeer} declares, for its own role.
 *       What a read plane may deliver (connector instance, source system, connector
 *       type, mode, boundary, capabilities, consistency, source identity) is checked per run and per
 *       delivery by {@link ConnectorAuthorization}.
 *   <li>Stateless, no session, no CSRF token (no browser credential is ever accepted here).
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({ObservationIngestProperties.class, ObservationPublicationProperties.class})
public class ObservationIngestConfiguration {

    static final String READ_PLANE = "READ_PLANE";

    @Bean
    ObservationIngestListener observationIngestListener(ObservationIngestProperties properties) {
        return new ObservationIngestListener(properties);
    }

    @Bean
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> observationIngestConnector(ObservationIngestListener listener) {
        return listener::addTo;
    }

    @Bean
    JdbcObservationStore observationStore(DataSource dataSource) {
        return new JdbcObservationStore(dataSource);
    }

    @Bean
    ConnectorAuthorization connectorAuthorization(ObservationIngestProperties properties) {
        return new ConnectorAuthorization(properties);
    }

    @Bean
    ObservationIngestService observationIngestService(JdbcObservationStore store, ObservationIngestProperties properties,
            ConnectorAuthorization authorization, Clock clock, ObservationPublisher publisher) {
        return new ObservationIngestService(store, properties, authorization, clock, publisher::wake);
    }

    @Bean
    ObservationPublisher observationPublisher(JdbcObservationStore store, ConnectorAuthorization authorization,
            ObservationIngestProperties ingest, ObservationPublicationProperties properties, Clock clock, Metrics metrics) {
        metrics.gauge("identivyr_observation_runs", "Observation runs that are not concluded: being received, or waiting for their publication.",
                Label.of("status", "OPEN", "COMPLETING"), store::notConcluded);
        return new ObservationPublisher(store, authorization, properties, clock, ingest.enabled(), metrics);
    }

    @Bean
    @Order(-1) // before every other: on its port nothing else answers
    SecurityFilterChain observationIngestSecurityFilterChain(HttpSecurity http, ObservationIngestListener listener,
            ObservationIngestProperties properties, ObjectProvider<ServicePeer> others) throws Exception {
        List<ServicePeer> peers = others.orderedStream().toList();
        UserDetailsService clients = identity -> {
            String role = properties.isClient(identity) ? READ_PLANE
                    : peers.stream().filter(p -> p.isPeer().test(identity)).map(ServicePeer::role).findFirst().orElse(null);
            if (!properties.enabled() || role == null) {
                throw new UsernameNotFoundException("not a configured service");
            }
            // Pre-authenticated by the client certificate: there is no password.
            return User.withUsername(identity).password("{noop}not-used").roles(role).build();
        };
        String runs = ObservationIngestController.RUNS;
        http.securityMatcher(listener::isIngestRequest)
                .x509(x509 -> x509
                        .x509PrincipalExtractor(certificate -> ServiceIdentity.of(certificate).orElse(null))
                        .userDetailsService(clients))
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers(HttpMethod.PUT, runs + "/*", runs + "/*/batches/*", runs + "/*/completion").hasRole(READ_PLANE);
                    for (ServicePeer peer : peers) {
                        peer.routes().forEach(r -> auth.requestMatchers(r.method(), r.pattern()).hasRole(peer.role()));
                    }
                    auth.anyRequest().denyAll();
                })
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
