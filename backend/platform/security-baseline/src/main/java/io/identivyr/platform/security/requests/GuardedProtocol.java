package io.identivyr.platform.security.requests;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.SocketChannel;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tomcat's own protocol, with one more rule: an address has a number of connections, and the next one closes its oldest that
 * does nothing. Tomcat has no such rule: whoever holds all the connections open, without asking anything, keeps everybody out.
 *
 * <p>A connection does something while a request whose headers have all arrived is being answered. One that has sent half of
 * its headers does nothing. Those that carried a person who signed in are closed last.
 *
 * <p>It relies on what Tomcat does inside: that a new connection passes through {@code setSocketOptions}, and that the lock
 * of a connection is held while its request is answered. {@code RequestLimitsServerTest} fails when the version of Tomcat
 * changes, so that somebody looks at it again.
 */
public final class GuardedProtocol extends Http11NioProtocol {

    /** The version for which the class was read and tried. */
    static final String TOMCAT = "11.0.30";
    /** So many below Tomcat's own maximum, at which it stops accepting: then no rule could run any more. */
    private static final int SPARE = 100;

    private final Guarded endpoint;

    /** Made by Tomcat, from the name of the class. */
    public GuardedProtocol() {
        this(new Guarded());
    }

    private GuardedProtocol(Guarded endpoint) {
        super(endpoint);
        this.endpoint = endpoint;
    }

    void guard(int perAddress, Runnable closed) {
        endpoint.perAddress = perAddress;
        endpoint.whenClosed = closed;
    }

    /** The connection with this identifier has carried a person who signed in. */
    void signedIn(String connection) {
        endpoint.signedIn.add(connection);
    }

    private static final class Guarded extends NioEndpoint {

        private volatile int perAddress = Integer.MAX_VALUE;
        private volatile Runnable whenClosed = () -> { };
        private final Set<String> signedIn = ConcurrentHashMap.newKeySet();
        /** Oldest first, each with its address. Used by the one thread that accepts. */
        private final Map<SocketChannel, Object> open = new LinkedHashMap<>();

        @Override
        protected boolean setSocketOptions(SocketChannel socket) {
            Object address;
            try {
                address = socket.getRemoteAddress() instanceof InetSocketAddress from ? ClientAddress.key(from.getAddress()) : "";
            } catch (IOException e) {
                return false; // already closed: Tomcat puts it away
            }
            synchronized (open) {
                if (open.size() >= Math.min(perAddress, getMaxConnections() - SPARE)) {
                    open.keySet().removeIf(s -> !s.isOpen());
                    forgetClosed();
                    if (open.values().stream().filter(address::equals).count() >= perAddress) {
                        makeRoom(address);
                    } else if (open.size() >= getMaxConnections() - SPARE) {
                        makeRoom(null);
                    }
                }
                open.put(socket, address);
            }
            return super.setSocketOptions(socket);
        }

        /** Closes the oldest that does nothing, of that address or of all; one that a person used only if there is no other. */
        private void makeRoom(Object address) {
            if (!closeOldest(address, false)) {
                closeOldest(address, true);
            }
        }

        private boolean closeOldest(Object address, boolean ofPeopleToo) {
            for (Iterator<Map.Entry<SocketChannel, Object>> all = open.entrySet().iterator(); all.hasNext();) {
                Map.Entry<SocketChannel, Object> next = all.next();
                SocketWrapperBase<NioChannel> connection = connections.get(next.getKey());
                if (connection == null || address != null && !address.equals(next.getValue())
                        || !ofPeopleToo && signedIn.contains(id(connection)) || !connection.getLock().tryLock()) {
                    continue;
                }
                try {
                    connection.close();
                } finally {
                    connection.getLock().unlock();
                }
                all.remove();
                whenClosed.run();
                return true;
            }
            return false;
        }

        private void forgetClosed() {
            if (signedIn.size() > open.size()) {
                signedIn.retainAll(connections.values().stream().map(Guarded::id).collect(Collectors.toSet()));
            }
        }

        private static String id(SocketWrapperBase<?> connection) {
            return connection.getServletConnection("", "").getConnectionId();
        }
    }
}
