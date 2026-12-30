package io.identivyr.app.approvalauthority.support;

import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The whole authority with its database, a local identity provider, the mutual-TLS port and a clock that tests can move.
 * Test classes extend it and share one running instance.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT,
        classes = {ApprovalAuthorityApplication.class, AuthorityRuntime.TestClock.class})
public abstract class AuthorityRuntime {

    public static final MutableClock CLOCK = new MutableClock();
    public static final AuthorityTestDatabase DATABASE = AuthorityTestDatabase.shared();
    protected static final LocalIdentityProvider IDP = new LocalIdentityProvider("identivyr-approval-authority", CLOCK);
    protected static final int PORT = TestPorts.reserve();
    protected static final int METRICS_PORT = TestPorts.reserve();
    protected static final String ORIGIN = "http://localhost:" + PORT;
    public static final TestServicePki PKI;

    static {
        try {
            PKI = TestServicePki.create(Files.createTempDirectory("authority-pki"));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    public static class TestClock {
        @Bean
        @Primary
        Clock testClock() {
            return CLOCK;
        }
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws IOException {
        configure(registry, IDP, PORT, METRICS_PORT);
    }

    /** The settings of an authority on these ports, with this identity provider. */
    public static void configure(DynamicPropertyRegistry registry, LocalIdentityProvider idp, int port, int metricsPort) throws IOException {
        DATABASE.register(registry);
        Path directory = Files.createTempDirectory("authority-key");
        Path key = Authority.keyFile(directory);
        var server = PKI.issue(Authority.IDENTITY, TestServicePki.Usage.SERVER);
        registry.add("server.port", () -> port);
        registry.add("identivyr.metrics.port", () -> metricsPort);
        registry.add("identivyr.authority.signing-key-id", () -> Authority.KEY_ID);
        registry.add("identivyr.authority.signing-key-file", key::toString);
        registry.add("identivyr.authority.targets[0].source", () -> Authority.SOURCE);
        registry.add("identivyr.authority.targets[0].cluster-uid", () -> Authority.CLUSTER);
        registry.add("identivyr.authority.targets[0].executor", () -> Authority.EXECUTOR);
        registry.add("identivyr.authority.targets[1].source", () -> "other");
        registry.add("identivyr.authority.targets[1].cluster-uid", () -> Authority.OTHER_CLUSTER);
        registry.add("identivyr.authority.targets[1].executor", () -> Authority.OTHER_EXECUTOR);
        registry.add("identivyr.authority.people[0]", () -> Authority.REQUESTER + "," + Authority.REQUESTER_AGAIN);
        registry.add("identivyr.authority.people[1]", () -> Authority.APPROVER);
        registry.add("identivyr.authority.web.public-origin", () -> "http://localhost:" + port);
        registry.add("identivyr.authority.web.issuer", idp::issuer);
        registry.add("identivyr.authority.web.client-secret", () -> idp.clientSecret);
        registry.add("identivyr.authority.web.timeout", () -> "1s");
        registry.add("identivyr.authority.channel.enabled", () -> "true");
        registry.add("identivyr.authority.channel.port", () -> "0");
        registry.add("identivyr.authority.channel.keystore", () -> server.path().toString());
        registry.add("identivyr.authority.channel.keystore-password", server::passwordText);
        registry.add("identivyr.authority.channel.truststore", () -> PKI.truststore().path().toString());
        registry.add("identivyr.authority.channel.truststore-password", () -> PKI.truststore().passwordText());
    }
}
