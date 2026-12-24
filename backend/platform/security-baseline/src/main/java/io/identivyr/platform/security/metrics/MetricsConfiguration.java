package io.identivyr.platform.security.metrics;

import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/** Measures of a runtime with an HTTP port (H-1). They are always kept, and shown only with {@code identivyr.metrics.port}. */
@Configuration(proxyBeanMethods = false)
public class MetricsConfiguration {

    @Bean
    Metrics metrics() {
        return new Metrics();
    }

    /** Before everything else, so that refusals are measured too. */
    @Bean
    FilterRegistrationBean<RequestMetrics> requestMetrics(Metrics metrics, ObjectProvider<RequestMappingHandlerMapping> mappings) {
        var filter = new FilterRegistrationBean<>(new RequestMetrics(metrics, () -> routes(mappings)));
        filter.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return filter;
    }

    @Bean
    @ConditionalOnExpression("!'${identivyr.metrics.port:}'.isBlank()")
    MetricsListener metricsListener(Metrics metrics, @Value("${identivyr.metrics.port}") int port) {
        return new MetricsListener(metrics, port);
    }

    private static List<String> routes(ObjectProvider<RequestMappingHandlerMapping> mappings) {
        return mappings.stream().flatMap(m -> m.getHandlerMethods().keySet().stream()).flatMap(i -> i.getPatternValues().stream())
                .distinct().sorted().toList();
    }
}
