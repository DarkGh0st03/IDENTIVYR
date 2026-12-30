package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientAddressTest {

    private static Object of(String intermediary, String from, String... forwarded) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(from);
        for (String f : forwarded) {
            request.addHeader("X-Forwarded-For", f);
        }
        return new ClientAddress(intermediary).of(request);
    }

    @Test
    void whatAClientWritesIsIgnored() {
        assertThat(of("", "192.0.2.7", "198.51.100.1")).isEqualTo("192.0.2.7");
        assertThat(of("127.0.0.1", "192.0.2.7", "198.51.100.1")).isEqualTo("192.0.2.7");
        assertThat(of("", "127.0.0.1", "198.51.100.1")).isEqualTo("this computer");
    }

    @Test
    void ofTheIntermediaryOnlyTheLastValueCounts() {
        assertThat(of("127.0.0.1", "127.0.0.1", "198.51.100.1")).isEqualTo("198.51.100.1");
        assertThat(of("127.0.0.1", "127.0.0.1", "203.0.113.9, 198.51.100.1")).isEqualTo("198.51.100.1");
        assertThat(of("127.0.0.1", "127.0.0.1", "203.0.113.9", "10.0.0.1 ,198.51.100.1 ")).isEqualTo("198.51.100.1");
    }

    /** A name is never looked up: the lookup would be a request to somebody's server. */
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "example.org", "198.51.100.1,", "198.51.100.1:443", "unknown", "300.1.1.1", "[::1]:80"})
    void anythingElseCountsForTheIntermediary(String value) {
        assertThat(of("127.0.0.1", "127.0.0.1", value)).isEqualTo("this computer");
    }

    @Test
    void withoutTheHeaderTooItIsTheIntermediary() {
        assertThat(of("127.0.0.1", "127.0.0.1")).isEqualTo("this computer");
    }

    /** ADR-064, declared: a program of this computer can call as the intermediary does, and then chooses its address. */
    @Test
    void aProgramOfThisComputerCanPretendToBeTheIntermediary() {
        assertThat(of("127.0.0.1", "127.0.0.1", "198.51.100.1")).isNotEqualTo(of("127.0.0.1", "127.0.0.1", "198.51.100.2"));
    }

    @ParameterizedTest
    @CsvSource({"2001:db8:1:2::1, 2001:db8:1:2:ffff::9, true", "2001:db8:1:2::1, 2001:db8:1:3::1, false", "127.0.0.1, 127.9.8.7, true",
        "127.0.0.1, ::1, true", "192.0.2.1, ::ffff:192.0.2.1, true", "192.0.2.1, 192.0.2.2, false"})
    void addressesThatOneComputerChoosesAmongCountTogether(String one, String other, boolean together) {
        assertThat(of("", one).equals(of("", other))).isEqualTo(together);
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "proxy.example", "192.0.2.1", "0.0.0.0", "127.0.0.1/8"})
    void theIntermediaryIsAnAddressOfThisComputer(String value) {
        assertThatThrownBy(() -> new ClientAddress(value)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("IDENTIVYR_TRUSTED_INTERMEDIARY");
    }
}
