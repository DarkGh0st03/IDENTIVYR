package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

/**
 * The baseline denies every request but the probes and keeps no state. A request that is refused must leave no state
 * behind, and in particular must not make the server open a session: a stateless chain that denies all keeps no CSRF
 * token, so there is nothing for a session to hold.
 */
@SpringBootTest(classes = BaselineNoSessionTest.App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "server.address=127.0.0.1")
class BaselineNoSessionTest {

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(SecurityBaselineConfiguration.class)
    static class App {
    }

    @Value("${local.server.port}")
    private int port;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpRequest.Builder to(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
    }

    @Test
    void aRefusedRequestOpensNoSession() throws Exception {
        for (String[] call : new String[][] {{"POST", "/no-such"}, {"POST", "/"}, {"POST", "/actuator/health"},
                {"DELETE", "/x"}, {"PUT", "/api/v1/admin/session"}, {"GET", "/no-such"}, {"POST", "/index.html"}}) {
            var response = http.send(to(call[1]).method(call[0], BodyPublishers.noBody()).build(), BodyHandlers.ofString());
            assertThat(response.statusCode()).as("%s %s", call[0], call[1]).isEqualTo(401);
            assertThat(response.headers().firstValue("set-cookie")).as("a refused %s %s opened a session", call[0], call[1]).isEmpty();
        }
    }

}
