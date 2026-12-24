package io.identivyr.app.approvalauthority.channel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.app.approvalauthority.support.Authority;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ChannelPropertiesTest {

    private static final String CORE = "spiffe://identivyr.lab/core";

    @TempDir
    private Path directory;
    private Path store;

    @BeforeEach
    void store() throws IOException {
        store = Files.createFile(directory.resolve("store.p12"));
    }

    @Test
    void theAddressIsLoopbackUnlessALabOptsIn() {
        for (String loopback : new String[] {"127.0.0.1", "::1"}) {
            assertThat(of(loopback, false, 0).address()).isEqualTo(loopback);
        }
        assertThat(of("172.18.0.1", true, 0).address()).isEqualTo("172.18.0.1");
        invalid("172.18.0.1", false);
        for (String bad : new String[] {"0.0.0.0", "8.8.8.8", "172.18.0.0", "172.18.0.255", "fd00::1", "not an address", "172.18.1"}) {
            invalid(bad, true);
        }
    }

    @Test
    void everythingElseIsRequiredWhenItIsEnabled() {
        ChannelProperties p = new ChannelProperties(true, null, false, null, store, "the-password", store, "the-password", CORE);
        assertThat(p.address()).isEqualTo("127.0.0.1");
        assertThat(p.port()).isEqualTo(8444);
        assertThat(p.toString()).doesNotContain("the-password");
        assertThat(of("127.0.0.1", false, 65535).port()).isEqualTo(65535);
        for (int bad : new int[] {-1, 65536}) {
            assertThatIllegalArgumentException().isThrownBy(() -> of("127.0.0.1", false, bad)).withMessageContaining(".port");
        }
        for (Path bad : new Path[] {null, directory, directory.resolve("missing")}) {
            invalid("keystore", bad, "p", store, "p", CORE);
            invalid("keystore", store, "p", bad, "p", CORE);
        }
        for (String bad : new String[] {null, " "}) {
            invalid("password", store, bad, store, "p", CORE);
            invalid("password", store, "p", store, bad, CORE);
            invalid("core", store, "p", store, "p", bad);
        }
    }

    @Test
    void nothingIsCheckedWhileItIsDisabled() {
        assertThat(new ChannelProperties(false, null, false, null, null, null, null, null, null).enabled()).isFalse();
    }

    @Test
    void theCoreIsNoExecutor() {
        ChannelProperties executor = new ChannelProperties(true, null, false, 0, store, "p", store, "p", Authority.EXECUTOR);
        assertThatIllegalArgumentException().isThrownBy(() -> new ChannelConfiguration().channelListener(executor, Authority.properties()))
                .withMessageContaining("must not be an executor");
        assertThat(new ChannelConfiguration().channelListener(of("127.0.0.1", false, 0), Authority.properties())).isNotNull();
    }

    private ChannelProperties of(String address, boolean lab, int port) {
        return new ChannelProperties(true, address, lab, port, store, "p", store, "p", CORE);
    }

    private void invalid(String address, boolean lab) {
        assertThatIllegalArgumentException().as(address).isThrownBy(() -> of(address, lab, 0)).withMessageContaining(".address");
    }

    private static void invalid(String name, Path keystore, String keyPassword, Path truststore, String trustPassword, String core) {
        assertThatIllegalArgumentException().isThrownBy(() -> new ChannelProperties(true, "127.0.0.1", false, 0, keystore, keyPassword,
                truststore, trustPassword, core)).withMessageContaining(name);
    }
}
