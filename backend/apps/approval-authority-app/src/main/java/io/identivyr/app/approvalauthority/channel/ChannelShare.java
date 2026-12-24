package io.identivyr.app.approvalauthority.channel;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.Semaphore;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * How many requests of each service are carried out at the same time. Together they are fewer than the connections to the
 * database, so whatever a service does, one is left for the pages: a person can always halt and revoke. The core cannot
 * take the executor's share either. A request beyond the share is refused at once and can be repeated.
 */
@Configuration(proxyBeanMethods = false)
class ChannelShare implements WebMvcConfigurer {

    /** For each service. The pool of {@code application.yml} has five connections. */
    static final int REQUESTS = 2;
    private static final byte[] UNAVAILABLE = "{\"error\":\"unavailable\"}".getBytes(StandardCharsets.US_ASCII);

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new Share(Map.of(ChannelConfiguration.CORE, new Semaphore(REQUESTS), ChannelConfiguration.EXECUTOR, new Semaphore(REQUESTS))))
                .addPathPatterns("/service/**");
    }

    private record Share(Map<String, Semaphore> shares) implements HandlerInterceptor {

        private static final String TAKEN = ChannelShare.class.getName();

        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws java.io.IOException {
            Semaphore share = shares.get(request.isUserInRole(ChannelConfiguration.CORE) ? ChannelConfiguration.CORE : ChannelConfiguration.EXECUTOR);
            if (share.tryAcquire()) {
                request.setAttribute(TAKEN, share);
                return true;
            }
            response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            response.setContentType("application/json");
            response.getOutputStream().write(UNAVAILABLE);
            return false;
        }

        @Override
        public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception failure) {
            ((Semaphore) request.getAttribute(TAKEN)).release();
        }
    }
}
