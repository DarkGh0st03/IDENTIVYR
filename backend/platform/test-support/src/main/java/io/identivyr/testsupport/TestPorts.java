package io.identivyr.testsupport;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Ports for a test that must know the number before the program under test opens it. Whoever can read the port afterwards
 * asks for port 0 instead.
 *
 * <p>Asking the system for a free port, closing it and using it later does not work: until then the system gives the same
 * number to any connection or container. These ports are outside the ranges that Linux (32768 to 60999), Windows and macOS
 * (from 49152) give away by themselves, and outside those of the validation's labs (20000 to 20999).
 */
public final class TestPorts {

    static final int FIRST = 22000;
    static final int END = 32000;
    /** Open until this JVM ends: the odd port after each reserved one. Another test JVM must open it to take the same. */
    private static final List<ServerSocket> GUARDS = new ArrayList<>();

    private TestPorts() {
    }

    /** A port on loopback that is free now, and that no other caller gets while this JVM runs. */
    public static int reserve() {
        for (int attempt = 0; attempt < 1000; attempt++) {
            int port = ThreadLocalRandom.current().nextInt(FIRST / 2, END / 2) * 2;
            if (take(port)) {
                return port;
            }
        }
        throw new IllegalStateException("no free port between " + FIRST + " and " + END);
    }

    static synchronized boolean take(int port) {
        ServerSocket guard;
        try {
            guard = open(port + 1);
        } catch (IOException e) {
            return false;
        }
        try {
            open(port).close();
        } catch (IOException e) {
            closed(guard);
            return false;
        }
        GUARDS.add(guard);
        return true;
    }

    private static ServerSocket open(int port) throws IOException {
        return new ServerSocket(port, 1, InetAddress.getLoopbackAddress());
    }

    private static void closed(ServerSocket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
