package io.identivyr.testsupport;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class TestPortsTest {

    @Test
    void everyPortIsAnotherOneAndOutsideTheRangesOfTheSystem() {
        Set<Integer> ports = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            int port = TestPorts.reserve();
            assertThat(port).isBetween(TestPorts.FIRST, TestPorts.END - 2).isEven();
            assertThat(ports.add(port)).isTrue();
        }
    }

    @Test
    void aReservedPortCanBeOpenedAndIsNotGivenAgain() throws Exception {
        int port = TestPorts.reserve();
        assertThat(TestPorts.take(port)).isFalse();
        try (ServerSocket program = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
            assertThat(program.getLocalPort()).isEqualTo(port);
        }
        assertThat(TestPorts.take(port)).as("also after the program has ended").isFalse();
    }

    @Test
    void aPortThatAProgramHasOpenIsNotGivenAndCanBeLater() throws Exception {
        int port = freePair();
        try (ServerSocket program = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
            assertThat(TestPorts.take(port)).isFalse();
        }
        assertThat(TestPorts.take(port)).as("the refusal left nothing open").isTrue();
    }

    private static int freePair() {
        for (int port = TestPorts.FIRST; port < TestPorts.END; port += 2) {
            try (ServerSocket one = new ServerSocket(port, 1, InetAddress.getLoopbackAddress());
                    ServerSocket two = new ServerSocket(port + 1, 1, InetAddress.getLoopbackAddress())) {
                return one.getLocalPort();
            } catch (java.io.IOException e) {
                // in use: the next one
            }
        }
        throw new IllegalStateException("no free pair of ports");
    }
}
