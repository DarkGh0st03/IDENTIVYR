package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The ingest listener's bind address (ADR-038 §3 and its M1.3 amendment): loopback only, unless a lab
 * names one private address explicitly. Validation stops at the first problem, address first: a valid
 * address therefore fails on the missing key stores, an invalid one on the address.
 */
class ObservationIngestAddressTest {

    private static ObservationIngestProperties enabled(String address, boolean labNetworkBind) {
        return new ObservationIngestProperties(true, address, labNetworkBind, 0, null, null, null, null, List.of(), null,
                Duration.ofMinutes(15));
    }

    private static void accepted(String address, boolean labNetworkBind) {
        assertThatThrownBy(() -> enabled(address, labNetworkBind)).hasMessageContaining("keystore/truststore");
    }

    private static void refused(String address, boolean labNetworkBind) {
        assertThatThrownBy(() -> enabled(address, labNetworkBind)).hasMessageContaining("address");
    }

    @Test
    void loopbackIsTheDefault() {
        accepted("127.0.0.1", false);
        accepted("::1", false);
        refused("172.18.0.1", false);
        refused("10.0.0.1", false);
        refused("0.0.0.0", false);
    }

    @Test
    void aLabMayBindOnePrivateAddress() {
        accepted("127.0.0.1", true);
        accepted("172.18.0.1", true);
        accepted("10.89.0.1", true);
        accepted("192.168.49.1", true);
    }

    @Test
    void aLabNeverBindsAWildcardAPublicOrANamedAddress() {
        refused("0.0.0.0", true);
        refused("::", true);
        refused("8.8.8.8", true);
        refused("169.254.1.1", true);
        refused("224.0.0.1", true);
        refused("172.32.0.1", true);
        refused("172.18.0.0", true);
        refused("192.168.1.255", true);
        refused("fd00::1", true);
        refused("localhost.localdomain.invalid", true);
    }
}
