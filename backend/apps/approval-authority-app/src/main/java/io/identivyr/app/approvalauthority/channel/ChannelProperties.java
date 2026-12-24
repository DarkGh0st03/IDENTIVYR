package io.identivyr.app.approvalauthority.channel;

import io.identivyr.platform.security.ServiceIdentity;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The authority's mutual-TLS port for services (ADR-052 §4), apart from its pages. Disabled by default; when enabled,
 * every value is checked at start, with the address rules of the core's ingest listener (ADR-038).
 *
 * @param address loopback only, or with {@code labNetworkBind} one private address given literally
 * @param port {@code 0} picks a free port (tests)
 * @param keystore PKCS#12 store with the authority's key and certificate
 * @param truststore PKCS#12 store with the service CA only
 * @param core the only identity that may submit operations. The executors are those of the authority's targets
 */
@ConfigurationProperties("identivyr.authority.channel")
public record ChannelProperties(boolean enabled, String address, boolean labNetworkBind, Integer port, Path keystore,
        String keystorePassword, Path truststore, String truststorePassword, String core) {

    public ChannelProperties {
        address = address == null ? "127.0.0.1" : address;
        port = port == null ? 8444 : port;
        if (enabled) {
            try {
                InetAddress bind = InetAddress.getByName(address);
                boolean lab = labNetworkBind && bind instanceof Inet4Address && bind.getHostAddress().equals(address)
                        && bind.isSiteLocalAddress() && !address.endsWith(".0") && !address.endsWith(".255");
                if (!bind.isLoopbackAddress() && !lab) {
                    throw invalid("address", "must be a loopback address, or for a lab one private IPv4 address");
                }
            } catch (UnknownHostException e) {
                throw invalid("address", "is not a valid address");
            }
            if (port < 0 || port > 65535) {
                throw invalid("port", "must be between 0 and 65535");
            }
            if (keystore == null || truststore == null || !Files.isRegularFile(keystore) || !Files.isRegularFile(truststore)) {
                throw invalid("keystore/truststore", "must be existing files");
            }
            if (keystorePassword == null || keystorePassword.isBlank() || truststorePassword == null || truststorePassword.isBlank()) {
                throw invalid("keystore-password/truststore-password", "are required");
            }
            try {
                ServiceIdentity.require(core);
            } catch (IllegalArgumentException e) {
                throw invalid("core", "must be a service identity");
            }
        }
    }

    private static IllegalArgumentException invalid(String name, String reason) {
        return new IllegalArgumentException("identivyr.authority.channel." + name + " " + reason);
    }

    /** Never the passwords. */
    @Override
    public String toString() {
        return "ChannelProperties[" + enabled + ", " + address + ":" + port + "]";
    }
}
