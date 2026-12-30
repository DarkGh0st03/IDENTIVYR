package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.env.MockEnvironment;

/** No setting of the server may put an address that the client writes in the place of the one it comes from. */
class RequestLimitsConfigurationTest {

    private static void with(MockEnvironment environment) {
        new RequestLimitsConfiguration().setEnvironment(environment);
    }

    @Test
    void theStrategyMustBeNone() {
        assertThatCode(() -> with(new MockEnvironment().withProperty("server.forward-headers-strategy", "none"))).doesNotThrowAnyException();
        for (String other : new String[] {"native", "framework", ""}) {
            assertThatIllegalArgumentException().as(other)
                    .isThrownBy(() -> with(new MockEnvironment().withProperty("server.forward-headers-strategy", other)))
                    .withMessageContaining("server.forward-headers-strategy must be none");
        }
        assertThatIllegalArgumentException().as("not set").isThrownBy(() -> with(new MockEnvironment()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"server.tomcat.remoteip.remote-ip-header", "server.tomcat.remoteip.protocol-header"})
    void norMayTomcatReadIt(String header) {
        assertThatIllegalArgumentException().isThrownBy(() -> with(new MockEnvironment()
                .withProperty("server.forward-headers-strategy", "none").withProperty(header, "x-forwarded-for")))
                .withMessageContaining(header + " must not be set");
    }
}
