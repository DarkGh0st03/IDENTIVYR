package io.identivyr.testsupport.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.testsupport.api.ApiDescription.Exchange;
import io.identivyr.testsupport.api.JsonSchema.Result;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The answers that no route describes and that are right all the same: each only where it is, and nothing more. */
class ApiDescriptionTest {

    private static final String SIGN_IN = "/pages/sign-in?to=/pages/x";
    private static final String RULE = "\"x-sign-in-first\": {\"addresses\": \"/pages(/.*)?\", \"location\": \"/pages/sign-in\\\\?to=/pages.*\"},";
    private static final String DESCRIPTION = """
            {"openapi": "3.1.1", %s "paths": {
              "/pages/style": {"get": {"responses": {"200": {"description": "x", "content": {"text/css": {"schema": {"type": "string"}}}}}}},
              "/pages/halt": {"post": {"responses": {"303": {"description": "x"}}}}}}""";

    @TempDir
    private Path directory;
    private ApiDescription described;

    @BeforeEach
    void read() throws IOException {
        described = with(RULE);
    }

    private ApiDescription with(String rule) throws IOException {
        return ApiDescription.read(Files.writeString(directory.resolve(rule.isEmpty() ? "without.json" : "with.json"), DESCRIPTION.formatted(rule)));
    }

    private static Exchange exchange(boolean services, String method, String path, int status, String location, String type, String answer) {
        return new Exchange(services, method, path, Map.of(), Set.of(), new byte[0], status, type,
                location == null ? Map.of() : Map.of("Location", location), answer.getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> toSignIn(ApiDescription d, boolean services, String method, String path, String location, String answer) {
        return d.judge(exchange(services, method, path, 302, location, null, answer)).problems();
    }

    @Test
    @DisplayName("To sign in, before anything is said of the address: only a request that changes nothing, from there, to there, without a body")
    void signInFirst() throws IOException {
        for (String method : List.of("GET", "HEAD", "OPTIONS")) {
            for (String path : List.of("/pages", "/pages/x", "/pages/halt")) {
                assertThat(toSignIn(described, false, method, path, SIGN_IN, "")).as("%s %s", method, path).isEmpty();
            }
        }
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            assertThat(toSignIn(described, false, method, "/pages/x", SIGN_IN, "")).as(method).hasSize(1);
        }
        assertThat(toSignIn(described, true, "GET", "/pages/x", SIGN_IN, "")).as("the port for services").hasSize(1);
        assertThat(toSignIn(described, false, "GET", "/other", SIGN_IN, "")).as("another address").hasSize(1);
        assertThat(toSignIn(described, false, "GET", "/pages/x", "https://elsewhere/pages/sign-in?to=/pages", "")).as("to another place").hasSize(1);
        assertThat(toSignIn(described, false, "GET", "/pages/x", null, "")).as("to no place").hasSize(1);
        assertThat(toSignIn(described, false, "GET", "/pages/x", SIGN_IN, "x")).as("with a body").hasSize(1);
        assertThat(toSignIn(with(""), false, "GET", "/pages/x", SIGN_IN, "")).as("a description that does not say it").hasSize(1);
    }

    @Test
    @DisplayName("HEAD is compared as the GET, with or without its body, and shows nothing of the description")
    void head() {
        for (String body : List.of("", "x")) {
            Result result = described.judge(exchange(false, "HEAD", "/pages/style", 200, null, "text/css", body));
            assertThat(result.problems()).isEmpty();
            assertThat(result.used()).isEmpty();
        }
        assertThat(described.judge(exchange(false, "HEAD", "/pages/style", 204, null, null, "")).problems()).hasSize(1);
        assertThat(described.judge(exchange(false, "HEAD", "/pages/halt", 200, null, null, "")).problems()).as("only a POST is there").hasSize(1);
        assertThat(described.judge(exchange(false, "GET", "/pages/style", 200, null, "text/css", "x")).used()).containsExactly("GET /pages/style 200");
        assertThat(described.judge(exchange(false, "GET", "/pages/style", 200, null, null, "")).problems()).as("a GET needs its body").hasSize(1);
    }

    @Test
    @DisplayName("OPTIONS may name the methods of an address that is described, and nothing else")
    void options() {
        assertThat(described.judge(exchange(false, "OPTIONS", "/pages/halt", 200, null, null, "")).problems()).isEmpty();
        assertThat(described.judge(exchange(false, "OPTIONS", "/pages/halt", 200, null, null, "x")).problems()).as("with a body").hasSize(1);
        assertThat(described.judge(exchange(false, "OPTIONS", "/pages/halt", 204, null, null, "")).problems()).as("another status").hasSize(1);
        assertThat(described.judge(exchange(false, "OPTIONS", "/pages/x", 200, null, null, "")).problems()).as("an address not described").hasSize(1);
        assertThat(described.judge(exchange(true, "OPTIONS", "/pages/halt", 200, null, null, "")).problems()).as("the port for services").hasSize(1);
    }
}
