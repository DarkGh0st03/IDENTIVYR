package io.identivyr.platform.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import org.springframework.core.env.Environment;

/**
 * The HTTP ports of the runtimes carry session cookies and access tokens without TLS, so they are for this computer only
 * (SR-014, ADR-064). A program told to listen elsewhere does not start.
 */
final class ListeningAddress {

    private ListeningAddress() {
    }

    static void require(Environment environment) {
        require("server.address", environment.getProperty("server.address"));
        // On a port of its own and with no address, the management server listens everywhere: it does not take the other's.
        if (environment.containsProperty("management.server.address") || environment.containsProperty("management.server.port")) {
            require("management.server.address", environment.getProperty("management.server.address"));
        }
    }

    private static void require(String property, String address) {
        boolean loopback;
        try {
            loopback = address != null && !address.isBlank() && InetAddress.getByName(address.strip()).isLoopbackAddress();
        } catch (UnknownHostException e) {
            loopback = false;
        }
        if (!loopback) {
            throw new IllegalArgumentException(property + " (IDENTIVYR_BIND_ADDRESS) must be an address of this computer only, such as 127.0.0.1: the port has no TLS."
                    + " To serve other computers, put a program that speaks TLS in front of it, on this computer");
        }
    }
}
