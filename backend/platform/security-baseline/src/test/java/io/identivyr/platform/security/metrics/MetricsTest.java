package io.identivyr.platform.security.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.platform.security.metrics.Metrics.Label;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class MetricsTest {

    private final Metrics metrics = new Metrics();
    private final MetricsListener listener = new MetricsListener(metrics, 0);

    @BeforeEach
    void start() {
        listener.start();
    }

    @AfterEach
    void stop() {
        listener.stop();
    }

    @Test
    void writesTheTextFormat() {
        Metrics.Timer timer = metrics.timer("t_seconds", "Some time.", new double[] {0.5, 2}, Label.of("result", "done", "failed"));
        timer.record(Duration.ofMillis(500), "done");
        timer.record(Duration.ofSeconds(1), "done");
        timer.record(Duration.ofSeconds(3), "done");
        metrics.gauge("g", "Some number.", Label.of("state", "a", "b"), () -> Map.of("b", 4L));
        assertThat(metrics.text()).isEqualTo("""
                # HELP t_seconds Some time.
                # TYPE t_seconds histogram
                t_seconds_bucket{result="done",le="0.5"} 1
                t_seconds_bucket{result="done",le="2.0"} 2
                t_seconds_bucket{result="done",le="+Inf"} 3
                t_seconds_sum{result="done"} 4.5
                t_seconds_count{result="done"} 3
                # HELP g Some number.
                # TYPE g gauge
                g{state="a"} 0
                g{state="b"} 4
                """);
    }

    @Test
    void aValueThatWasNotForeseenIsNotShown() {
        Metrics.Timer timer = metrics.timer("t", "T.", new double[] {1}, Label.of("route", "/people/{id}"));
        for (String value : new String[] {"/people/mario.rossi", "x\"} 1\nfake 2", "null"}) {
            timer.record(Duration.ZERO, value);
        }
        metrics.gauge("g", "G.", Label.of("state", "a"), () -> Map.of("mario.rossi", 1L, "anna", 2L));
        assertThat(metrics.text()).contains("t_count{route=\"other\"} 3").contains("g{state=\"other\"} 3").doesNotContain("mario", "anna", "fake", "null");
        assertThatThrownBy(() -> timer.record(Duration.ZERO)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void whatCannotBeReadIsLeftOut() {
        metrics.gauge("g", "G.", Label.of("state", "a"), () -> {
            throw new IllegalStateException("no database for mario.rossi");
        });
        assertThat(metrics.text()).isEmpty();
    }

    @Test
    void answersOneAddressOnLoopbackOnly() throws Exception {
        metrics.gauge("g", "G.", Label.of("state", "a"), () -> Map.of("a", 1L));
        String own = "127.0.0.1:" + listener.port();
        assertThat(ask("GET /metrics", own)).startsWith("HTTP/1.1 200").contains("g{state=\"a\"} 1");
        assertThat(ask("GET /metrics", "localhost:" + listener.port())).startsWith("HTTP/1.1 200");
        assertThat(ask("GET /metrics", "attacker.example:" + listener.port())).startsWith("HTTP/1.1 404");
        assertThat(ask("GET /", own)).startsWith("HTTP/1.1 404");
        assertThat(ask("GET /metrics/x", own)).startsWith("HTTP/1.1 404");
        assertThat(ask("GET /actuator/health", own)).startsWith("HTTP/1.1 404");
        assertThat(ask("POST /metrics", own)).startsWith("HTTP/1.1 405");
        for (NetworkInterface network : NetworkInterface.networkInterfaces().toList()) {
            for (InetAddress address : network.inetAddresses().filter(a -> !a.isLoopbackAddress()).toList()) {
                assertThatThrownBy(() -> {
                    try (Socket socket = new Socket()) {
                        socket.connect(new InetSocketAddress(address, listener.port()), 1000);
                    }
                }).as(address.toString()).isInstanceOf(java.io.IOException.class);
            }
        }
    }

    private String ask(String request, String host) throws Exception {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), listener.port())) {
            socket.getOutputStream().write((request + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
