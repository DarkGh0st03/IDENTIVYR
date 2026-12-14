package io.identivyr.app.core.observation;

import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.platform.security.ServiceIdentity;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The core's observation-ingest listener (M1.1): a separate mutual-TLS port on which read planes
 * deliver runs, apart from the admin API.
 *
 * <p>Disabled by default. When enabled, every value is checked at startup and the runtime does not
 * start with a partial or unsafe configuration: loopback address only (or, for a disposable lab, one
 * private address named explicitly; see {@code labNetworkBind}), key and trust stores present,
 * exact client identities, and each connector instance bound to one source system, each source
 * system to one connector instance (a single writer per source).
 *
 * <p>Since M1.2 each connector instance also carries the core's own authorization policy for it
 * ({@link ConnectorAuthorization}): connector type, discovery modes, the partitions and types it may
 * cover, the consistency classes and capabilities it may claim, and optionally the source identity it
 * must report. The connector's own declarations are claims checked against this policy, never
 * authority. The policy is static for the life of the process: changing it means restarting the core,
 * and every later delivery of a run already open is checked again against the new policy.
 *
 * @param enabled whether the listener runs
 * @param address bind address; loopback only, unless {@code labNetworkBind}
 * @param labNetworkBind M1.3, ADR-038 amendment: allow {@code address} to be one private (RFC 1918)
 *     unicast address instead of loopback, so that read-plane containers on a disposable lab network
 *     reach the core through that network's gateway (the CI laboratory, where the containers cannot
 *     reach the host's loopback). Never a wildcard, a public, link-local or multicast address, and
 *     never the default; client certificates and the connector policy apply unchanged. A private
 *     address is not network isolation: who can reach it depends on the host's interfaces and the
 *     Docker topology (ADR-038, M1.3 amendment)
 * @param port TCP port; {@code 0} picks a free port (tests)
 * @param keystore PKCS#12 store with the core's key and certificate (its service identity)
 * @param keystorePassword from the core's secrets directory ({@code identivyr_ingest_keystore_password})
 * @param truststore PKCS#12 store with the service CA only
 * @param truststorePassword from the core's secrets directory ({@code identivyr_ingest_truststore_password})
 * @param clients the read planes allowed to deliver, by exact service identity
 * @param maxRequestBytes largest accepted request body
 * @param abandonOpenRunsAfter an open run without activity for this long is abandoned when a new run
 *     of the same source system starts
 */
@ConfigurationProperties("identivyr.observation-ingest")
public record ObservationIngestProperties(
        boolean enabled,
        String address,
        boolean labNetworkBind,
        Integer port,
        Path keystore,
        String keystorePassword,
        Path truststore,
        String truststorePassword,
        List<Client> clients,
        Integer maxRequestBytes,
        Duration abandonOpenRunsAfter) {

    static final int DEFAULT_MAX_REQUEST_BYTES = 4 * 1024 * 1024;
    static final int LIMIT_MAX_REQUEST_BYTES = 16 * 1024 * 1024;

    /** A read plane allowed to deliver, and the connector instances it may deliver for. */
    public record Client(String identity, List<Instance> connectorInstances) {
    }

    /**
     * A connector instance, the source system it observes, and what the core authorizes it to deliver.
     *
     * @param id the connector instance
     * @param source the source system it is bound to
     * @param connectorType the only connector implementation allowed to deliver for it
     * @param modes allowed discovery modes ({@code FULL}, {@code INCREMENTAL})
     * @param grants the partitions it may cover and, per grant, the types it may observe there
     * @param consistency the consistency classes it may claim beyond {@code FUZZY}, which claims nothing
     *     and is always allowed ({@code POINT_IN_TIME}, {@code BRACKETED})
     * @param capabilities the capabilities it may claim; must include {@code FULL_DISCOVERY}
     * @param sourceIdentity if set, every completion must report exactly this source identity (for
     *     Kubernetes, the {@code kube-system} namespace UID of the one cluster it may observe)
     */
    public record Instance(String id, String source, String connectorType, List<String> modes, List<Grant> grants,
            List<String> consistency, List<String> capabilities, String sourceIdentity) {
    }

    /**
     * Partitions, named exactly ({@code source}, {@code cluster} or {@code namespace:<name>}; no
     * wildcards), and the object and relationship types the instance may observe in each of them.
     */
    public record Grant(List<String> partitions, List<String> objectTypes, List<String> relationshipTypes) {
    }

    public ObservationIngestProperties {
        address = address == null ? "127.0.0.1" : address;
        port = port == null ? 8443 : port;
        clients = clients == null ? List.of() : List.copyOf(clients);
        maxRequestBytes = maxRequestBytes == null ? DEFAULT_MAX_REQUEST_BYTES : maxRequestBytes;
        abandonOpenRunsAfter = abandonOpenRunsAfter == null ? Duration.ofMinutes(15) : abandonOpenRunsAfter;
        if (enabled) {
            validate(address, labNetworkBind, port, keystore, keystorePassword, truststore, truststorePassword, clients, maxRequestBytes,
                    abandonOpenRunsAfter);
        }
    }

    /**
     * A literal RFC 1918 IPv4 unicast address: 10/8, 172.16/12 or 192.168/16; no name, no wildcard.
     * The {@code .0}/{@code .255} rule is a coarse guard only: without the prefix length it cannot tell
     * a subnet's network or broadcast address from a host address.
     */
    static boolean isPrivateUnicast(String literal, InetAddress address) {
        return address instanceof java.net.Inet4Address && address.getHostAddress().equals(literal)
                && address.isSiteLocalAddress() && !address.isAnyLocalAddress() && !address.isMulticastAddress()
                && !literal.endsWith(".0") && !literal.endsWith(".255");
    }

    private static void validate(String address, boolean labNetworkBind, int port, Path keystore, String keystorePassword, Path truststore,
            String truststorePassword, List<Client> clients, int maxRequestBytes, Duration abandonAfter) {
        try {
            InetAddress bind = InetAddress.getByName(address);
            if (!bind.isLoopbackAddress() && !(labNetworkBind && isPrivateUnicast(address, bind))) {
                throw invalid("address", labNetworkBind
                        ? "must be a loopback address or one private (RFC 1918) IPv4 address, given literally"
                        : "must be a loopback address");
            }
        } catch (UnknownHostException e) {
            throw invalid("address", "is not a valid address");
        }
        if (port < 0 || port > 65535) {
            throw invalid("port", "must be between 0 and 65535");
        }
        if (keystore == null || truststore == null) {
            throw invalid("keystore/truststore", "are required");
        }
        if (!Files.isRegularFile(keystore) || !Files.isRegularFile(truststore)) {
            throw invalid("keystore/truststore", "must be existing files");
        }
        if (keystorePassword == null || keystorePassword.isBlank() || truststorePassword == null || truststorePassword.isBlank()) {
            throw invalid("keystore-password/truststore-password", "are required (secret files in the core's secrets directory)");
        }
        if (clients.isEmpty()) {
            throw invalid("clients", "must name at least one read plane");
        }
        if (maxRequestBytes < 1024 || maxRequestBytes > LIMIT_MAX_REQUEST_BYTES) {
            throw invalid("max-request-bytes", "must be between 1 KiB and 16 MiB");
        }
        if (abandonAfter.isNegative() || abandonAfter.isZero()) {
            throw invalid("abandon-open-runs-after", "must be positive");
        }
        Set<String> identities = new HashSet<>();
        Map<String, String> sourceOfInstance = new HashMap<>();
        Map<String, String> instanceOfSource = new HashMap<>();
        for (Client client : clients) {
            if (client == null) {
                throw invalid("clients", "must not hold empty entries");
            }
            try {
                ServiceIdentity.require(client.identity());
            } catch (IllegalArgumentException e) {
                throw invalid("clients.identity", e.getMessage());
            }
            if (!identities.add(client.identity())) {
                throw invalid("clients.identity", "lists an identity twice");
            }
            if (client.connectorInstances() == null || client.connectorInstances().isEmpty()) {
                throw invalid("clients.connector-instances", "must name at least one instance per client");
            }
            for (Instance instance : client.connectorInstances()) {
                if (instance == null) {
                    throw invalid("clients.connector-instances", "must not hold empty entries");
                }
                try {
                    new ConnectorInstanceId(instance.id());
                    new SourceSystemKey(instance.source());
                    ConnectorAuthorization.Policy.of(client.identity(), instance);
                } catch (IllegalArgumentException e) {
                    throw invalid("clients.connector-instances", e.getMessage());
                }
                if (sourceOfInstance.put(instance.id(), instance.source()) != null) {
                    throw invalid("clients.connector-instances", "names a connector instance twice");
                }
                if (instanceOfSource.put(instance.source(), instance.id()) != null) {
                    throw invalid("clients.connector-instances", "binds a source system to two connector instances");
                }
            }
        }
    }

    /** Whether the identity belongs to a configured client. */
    public boolean isClient(String identity) {
        return clients.stream().anyMatch(c -> c.identity().equals(identity));
    }

    private static IllegalArgumentException invalid(String property, String problem) {
        return new IllegalArgumentException("identivyr.observation-ingest." + property + " " + problem);
    }
}
