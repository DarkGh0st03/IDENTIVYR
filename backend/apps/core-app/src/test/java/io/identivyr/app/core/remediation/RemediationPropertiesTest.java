package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.app.core.remediation.RemediationProperties.Authority;
import io.identivyr.app.core.remediation.RemediationProperties.Source;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RemediationPropertiesTest {

    private static final String AUTHORITY = "spiffe://identivyr.lab/approval-authority";
    private static final String EXECUTOR = "spiffe://identivyr.lab/executor";
    private static final String VERIFIER = "spiffe://identivyr.lab/verifier";
    private static final URI PAGE = URI.create("http://approval.localhost:8083/approval");

    @TempDir
    Path directory;
    private Path store;

    @BeforeEach
    void store() throws Exception {
        store = Files.createFile(directory.resolve("store.p12"));
    }

    private Authority authority(String endpoint, String identity) {
        return new Authority(URI.create(endpoint), identity, store, "p", store, "p", null);
    }

    private RemediationProperties properties(Authority authority, URI page, List<Source> sources, String verifier) {
        return new RemediationProperties(true, authority, page, sources, verifier, null, null, null, null);
    }

    private void refused(String part, Authority authority, URI page, List<Source> sources, String verifier) {
        assertThatIllegalArgumentException().isThrownBy(() -> properties(authority, page, sources, verifier))
                .withMessageStartingWith("identivyr.remediation." + part);
    }

    @Test
    void complete() {
        Authority good = authority("https://127.0.0.1:8444", AUTHORITY);
        RemediationProperties p = properties(good, PAGE, List.of(new Source("k8s", EXECUTOR, true)), VERIFIER);
        assertThat(p.clockMargin()).isEqualTo(Duration.ofSeconds(10));
        assertThat(p.isVerifier(VERIFIER)).isTrue();
        assertThat(p.isVerifier(EXECUTOR)).isFalse();
        assertThat(p.source("k8s")).isPresent();
        assertThat(p.source("other")).isEmpty();
        assertThat(p.authority().timeout()).isEqualTo(Duration.ofSeconds(10));
        String longest = "a".repeat(63);
        Authority patient = new Authority(good.endpoint(), AUTHORITY, store, "p", store, "p", Duration.ofMinutes(1));
        assertThat(properties(patient, PAGE, List.of(new Source(longest, EXECUTOR, false)), VERIFIER).source(longest)).isPresent();
        assertThat(p.toString()).doesNotContain("p,").doesNotContain("store.p12");
        // Without the verifier nothing is anybody's.
        assertThat(properties(good, PAGE, List.of(new Source("k8s", EXECUTOR, false)), " ").isVerifier(" ")).isFalse();
        assertThat(new RemediationProperties(false, null, null, null, VERIFIER, null, null, null, null).isVerifier(VERIFIER)).isFalse();
    }

    @Test
    void whatIsMissingOrUnsafeStopsTheStart() {
        Authority good = authority("https://127.0.0.1:8444", AUTHORITY);
        List<Source> sources = List.of(new Source("k8s", EXECUTOR, true));
        refused("authority.endpoint", null, PAGE, sources, VERIFIER);
        for (String endpoint : new String[] {"http://127.0.0.1", "https://u@h", "https://h?q", "https://h#f", "https:///x"}) {
            refused("authority.endpoint", authority(endpoint, AUTHORITY), PAGE, sources, VERIFIER);
        }
        refused("authority.identity", authority("https://h", "authority"), PAGE, sources, VERIFIER);
        refused("authority.keystore/truststore", new Authority(good.endpoint(), AUTHORITY, directory, "p", store, "p", null), PAGE, sources, VERIFIER);
        refused("authority.keystore/truststore", new Authority(good.endpoint(), AUTHORITY, store, "p", null, "p", null), PAGE, sources, VERIFIER);
        refused("authority.keystore-password", new Authority(good.endpoint(), AUTHORITY, store, " ", store, "p", null), PAGE, sources, VERIFIER);
        refused("authority.keystore-password", new Authority(good.endpoint(), AUTHORITY, store, "p", store, null, null), PAGE, sources, VERIFIER);
        for (Duration timeout : new Duration[] {Duration.ZERO, Duration.ofSeconds(-1), Duration.ofSeconds(61)}) {
            refused("authority.timeout", new Authority(good.endpoint(), AUTHORITY, store, "p", store, "p", timeout), PAGE, sources, VERIFIER);
        }
        for (String page : new String[] {"http://example.com", "http://localhost.example.com", "http://evillocalhost", "javascript:alert(1)", "https:///x"}) {
            refused("authority-page", good, URI.create(page), sources, VERIFIER);
        }
        refused("authority-page", good, null, sources, VERIFIER);
        refused("sources", good, PAGE, List.of(), VERIFIER);
        refused("sources.source", good, PAGE, List.of(sources.getFirst(), sources.getFirst()), VERIFIER);
        refused("sources.source", good, PAGE, List.of(new Source("K8S", EXECUTOR, false)), VERIFIER);
        refused("sources.source", good, PAGE, List.of(new Source("a".repeat(64), EXECUTOR, false)), VERIFIER);
        refused("sources.source", good, PAGE, List.of(new Source(null, EXECUTOR, false)), VERIFIER);
        refused("sources.executor", good, PAGE, List.of(new Source("k8s", "x", false)), VERIFIER);
        // Nobody holds two of the parts.
        refused("sources.executor", good, PAGE, List.of(new Source("k8s", AUTHORITY, false)), VERIFIER);
        refused("sources.executor", good, PAGE, List.of(new Source("k8s", VERIFIER, false)), VERIFIER);
        refused("verifier", good, PAGE, sources, AUTHORITY);
        refused("verifier", good, PAGE, sources, null);
        refused("verifier", good, PAGE, sources, "verifier");
    }

    @Test
    void timesHaveLimits() {
        Duration[][] bad = {{Duration.ofSeconds(59), null, null, null}, {Duration.ofHours(25), null, null, null},
                {null, Duration.ofMillis(-1), null, null}, {null, Duration.ofMinutes(6), null, null}, {null, null, Duration.ofSeconds(59), null},
                {null, null, Duration.ofDays(8), null}, {null, null, null, Duration.ofMillis(99)}, {null, null, null, Duration.ofMinutes(6)}};
        for (Duration[] d : bad) {
            assertThatIllegalArgumentException().isThrownBy(() -> new RemediationProperties(false, null, null, null, null, d[0], d[1], d[2], d[3]));
        }
        for (Duration[] d : new Duration[][] {{Duration.ofMinutes(1), Duration.ZERO, Duration.ofMinutes(1), Duration.ofMillis(100)},
                {Duration.ofHours(24), Duration.ofMinutes(5), Duration.ofDays(7), Duration.ofMinutes(5)}}) {
            RemediationProperties p = new RemediationProperties(false, null, null, null, null, d[0], d[1], d[2], d[3]);
            assertThat(List.of(p.operationLifetime(), p.clockMargin(), p.verificationTimeout(), p.pollInterval())).containsExactly(d);
        }
    }
}
