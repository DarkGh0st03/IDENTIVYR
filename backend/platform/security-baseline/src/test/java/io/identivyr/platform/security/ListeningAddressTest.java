package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.mock.env.MockEnvironment;

class ListeningAddressTest {

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @Import(SecurityBaselineConfiguration.class)
    static class App {
    }

    private static ConfigurableApplicationContext start(String... settings) {
        String[] arguments = new String[settings.length + 1];
        arguments[0] = "--server.port=0";
        System.arraycopy(settings, 0, arguments, 1, settings.length);
        return SpringApplication.run(App.class, arguments);
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "127.0.0.2", "::1", "localhost", " 127.0.0.1 "})
    @DisplayName("An address of this computer is accepted, for each of the two ports")
    void local(String address) {
        ListeningAddress.require(new MockEnvironment().withProperty("server.address", address).withProperty("management.server.address", address));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0", "::", "10.0.0.1", "192.168.1.5", "169.254.1.1", "no-such-host.invalid", "", " "})
    @DisplayName("Any other is refused, for each of the two ports, and the message says what to do")
    void elsewhere(String address) {
        assertThatIllegalArgumentException().isThrownBy(() -> ListeningAddress.require(new MockEnvironment().withProperty("server.address", address)))
                .withMessageStartingWith("server.address (IDENTIVYR_BIND_ADDRESS)").withMessageContaining("put a program that speaks TLS in front of it");
        assertThatIllegalArgumentException().isThrownBy(() -> ListeningAddress.require(
                new MockEnvironment().withProperty("server.address", "127.0.0.1").withProperty("management.server.address", address)))
                .withMessageStartingWith("management.server.address (IDENTIVYR_BIND_ADDRESS)");
    }

    @Test
    @DisplayName("With no address Spring listens everywhere: that is refused too, also for a management port of its own")
    void notSet() {
        assertThatIllegalArgumentException().isThrownBy(() -> ListeningAddress.require(new MockEnvironment()));
        assertThatIllegalArgumentException().isThrownBy(() -> ListeningAddress.require(
                new MockEnvironment().withProperty("server.address", "127.0.0.1").withProperty("management.server.port", "1")))
                .withMessageStartingWith("management.server.address");
    }

    @Test
    @DisplayName("Every program with the baseline has the check: it starts here and not elsewhere, whichever way the address is given")
    void programs() {
        try (var context = start("--server.address=127.0.0.1")) {
            assertThat(context.isRunning()).isTrue();
        }
        for (String address : List.of("--server.address=0.0.0.0", "--SERVER_ADDRESS=0.0.0.0", "--no-address")) {
            assertThatThrownBy(() -> start(address)).as(address).hasStackTraceContaining("server.address (IDENTIVYR_BIND_ADDRESS)");
        }
    }
}
