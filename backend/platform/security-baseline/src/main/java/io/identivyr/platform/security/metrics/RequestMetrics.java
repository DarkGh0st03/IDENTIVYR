package io.identivyr.platform.security.metrics;

import io.identivyr.platform.security.metrics.Metrics.Label;
import io.identivyr.platform.security.metrics.Metrics.Timer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

/**
 * Number, status and duration of the requests, by the pattern of the route in the code and never by the address asked.
 * A request that no route answered, or that was refused before it, counts under {@link Metrics#OTHER}.
 */
final class RequestMetrics extends OncePerRequestFilter {

    private static final double[] LIMITS = {0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60};
    private static final List<String> STATUS = Stream.of(200, 201, 202, 204, 302, 303, 400, 401, 403, 404, 405, 409, 413, 415, 422, 429, 500, 503)
            .map(String::valueOf).toList();

    private final Supplier<Timer> requests;

    /** {@code routes} is asked at the first request: the routes are known only once the application has started. */
    RequestMetrics(Metrics metrics, Supplier<List<String>> routes) {
        this.requests = new Supplier<>() {
            private Timer timer;

            @Override
            public synchronized Timer get() {
                if (timer == null) {
                    timer = metrics.timer("identivyr_http_requests_seconds", "Requests answered, by route.", LIMITS, new Label("route", routes.get()),
                            Label.of("method", "GET", "HEAD", "POST", "PUT", "DELETE"), new Label("status", STATUS));
                }
                return timer;
            }
        };
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        long start = System.nanoTime();
        boolean answered = false;
        try {
            chain.doFilter(request, response);
            answered = true;
        } finally {
            Object route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            requests.get().record(Duration.ofNanos(System.nanoTime() - start), String.valueOf(route), request.getMethod(),
                    String.valueOf(answered ? response.getStatus() : 500));
        }
    }
}
