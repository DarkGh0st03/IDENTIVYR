package io.identivyr.app.core.security;

import io.identivyr.app.core.audit.CorrelationIdFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

/**
 * The answer to a request that failed, on every port of the core: the status and the correlation id, with no content.
 *
 * <p>For such a request the container asks itself for {@code /error}. The rules for requests from outside deny that path, as
 * every other that is not listed, so without this the caller is told 403 whatever went wrong. This filter takes only what the
 * container dispatches as an error, and answers before those rules. They stay as they are: a client that asks for
 * {@code /error} is refused, and a refusal is left to them, which tell 401 to who has not signed in.
 */
@Configuration(proxyBeanMethods = false)
class InternalErrorConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(InternalErrorConfiguration.class);

    @Bean
    FilterRegistrationBean<Filter> internalErrorAnswer() {
        var registration = new FilterRegistrationBean<Filter>(
                (request, response, chain) -> {
                    if (request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer status && status == 403) {
                        chain.doFilter(request, response);
                    } else {
                        answer((HttpServletRequest) request, (HttpServletResponse) response);
                    }
                });
        registration.setName("internalErrorAnswer");
        registration.setDispatcherTypes(DispatcherType.ERROR);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    private static void answer(HttpServletRequest request, HttpServletResponse response) {
        int status = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer code ? code : 500;
        String id = CorrelationIdFilter.of(request);
        response.setHeader(CorrelationIdFilter.HEADER, id);
        response.setStatus(status);
        if (status >= 500) {
            // The container logs the exception itself, just before and on the same thread.
            LOG.error("A request failed with status {}, correlation id {}", status, id);
        }
    }
}
