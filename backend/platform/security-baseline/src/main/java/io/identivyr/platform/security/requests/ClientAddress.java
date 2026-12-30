package io.identivyr.platform.security.requests;

import jakarta.servlet.http.HttpServletRequest;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The address that a request counts for: the one it comes from. What a client writes in {@code X-Forwarded-For} is ignored,
 * unless the request comes from the one intermediary of the configuration, which adds the address it saw as the last value.
 */
final class ClientAddress {

    static final String INTERMEDIARY = "identivyr.requests.trusted-intermediary";
    private static final String FORWARDED = "X-Forwarded-For";

    private final InetAddress intermediary;

    ClientAddress(String intermediary) {
        try {
            this.intermediary = intermediary.isBlank() ? null : InetAddress.ofLiteral(intermediary.strip());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(INTERMEDIARY + " (IDENTIVYR_TRUSTED_INTERMEDIARY) must be an address, such as 127.0.0.1, and not a name");
        }
        // The port is open to this computer only.
        if (this.intermediary != null && !this.intermediary.isLoopbackAddress()) {
            throw new IllegalArgumentException(INTERMEDIARY + " (IDENTIVYR_TRUSTED_INTERMEDIARY) must be an address of this computer: requests from others do not arrive");
        }
    }

    Object of(HttpServletRequest request) {
        InetAddress address = InetAddress.ofLiteral(request.getRemoteAddr());
        if (address.equals(intermediary)) {
            address = forwarded(Collections.list(request.getHeaders(FORWARDED)), address);
        }
        return key(address);
    }

    /**
     * Addresses that one computer can choose among count together: those of a network of IPv6 (/64), and all those that a
     * program of this computer can call from (127.0.0.0/8, ::1).
     */
    static Object key(InetAddress address) {
        if (address.isLoopbackAddress()) {
            return "this computer";
        }
        return address instanceof Inet6Address ? "/64 " + Arrays.toString(Arrays.copyOf(address.getAddress(), 8)) : address.getHostAddress();
    }

    private static InetAddress forwarded(List<String> headers, InetAddress otherwise) {
        if (headers.isEmpty()) {
            return otherwise;
        }
        String last = headers.getLast();
        try {
            return InetAddress.ofLiteral(last.substring(last.lastIndexOf(',') + 1).strip());
        } catch (IllegalArgumentException e) {
            return otherwise;
        }
    }
}
