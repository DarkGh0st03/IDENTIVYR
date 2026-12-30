package io.identivyr.platform.security.requests;

import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.requests.Refusals.Reason;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;

/** {@link RequestLimits} for a runtime that people use: it brings its {@link RequestRules}. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(RequestLimitProperties.class)
public class RequestLimitsConfiguration implements EnvironmentAware {

    /** The names of all the settings, for a program that refuses those it does not know. */
    public static final Set<ConfigurationPropertyName> SETTINGS = Stream.concat(Stream.of(ClientAddress.INTERMEDIARY),
                    Stream.concat(Stream.of("stranger", "probe", "person", "not-allowed").flatMap(r -> Stream.of(r + ".per-minute", r + ".at-once")),
                            Stream.of("strangers-at-once", "person-at-once", "returns-at-once", "connections")).map(n -> "identivyr.requests.limits." + n))
            .map(ConfigurationPropertyName::of).collect(Collectors.toUnmodifiableSet());

    static final String FORWARDED = "server.forward-headers-strategy";

    /** The server, once there is one. */
    static final class Connections {

        private volatile GuardedProtocol server;

        void signedIn(HttpServletRequest request) {
            if (server != null) {
                server.signedIn(request.getServletConnection().getConnectionId());
            }
        }
    }

    /** Otherwise the server would replace the address of the connection with one that the client writes. */
    @Override
    public void setEnvironment(Environment environment) {
        if (!"none".equalsIgnoreCase(environment.getProperty(FORWARDED))) {
            throw new IllegalArgumentException(FORWARDED + " must be none: the address of a request is the one it comes from");
        }
        for (String header : new String[] {"server.tomcat.remoteip.remote-ip-header", "server.tomcat.remoteip.protocol-header"}) {
            if (environment.containsProperty(header)) {
                throw new IllegalArgumentException(header + " must not be set: name the intermediary in " + ClientAddress.INTERMEDIARY);
            }
        }
    }

    @Bean
    Refusals requestRefusals(Metrics metrics) {
        return new Refusals(metrics, System::nanoTime);
    }

    @Bean
    Connections requestConnections() {
        return new Connections();
    }

    @Bean
    RequestLimits requestLimits(RequestRules rules, RequestLimitProperties properties, Refusals refusals, Connections connections,
            @Value("${" + ClientAddress.INTERMEDIARY + ":}") String intermediary,
            @Value("${server.tomcat.threads.max:200}") int threads) {
        return new RequestLimits(rules, properties, new ClientAddress(intermediary), refusals, connections, threads, System::nanoTime);
    }

    /** After the measures, before everything else. */
    @Bean
    FilterRegistrationBean<RequestLimits> requestLimitsFilter(RequestLimits limits) {
        var filter = new FilterRegistrationBean<>(limits);
        filter.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return filter;
    }

    @Bean
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> requestLimitsServer(RequestLimitProperties properties, Refusals refusals,
            Connections connections) {
        return factory -> {
            factory.setProtocol(GuardedProtocol.class.getName());
            factory.addConnectorCustomizers(connector -> {
                GuardedProtocol protocol = (GuardedProtocol) connector.getProtocolHandler();
                protocol.guard(properties.connections(), () -> refusals.add(Reason.CONNECTION));
                protocol.setMaxSwallowSize(0);
                connections.server = protocol;
            });
            factory.addEngineValves(new UnreadBody());
        };
    }
}
