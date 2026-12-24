package io.identivyr.app.approvalauthority.support;

import io.identivyr.app.approvalauthority.operation.AuthorityProperties;
import io.identivyr.app.approvalauthority.operation.AuthorityProperties.ExecutionTarget;
import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationService.Checkpoint;
import io.identivyr.app.approvalauthority.persistence.LedgerVerification;
import io.identivyr.approval.GrantSigner;
import io.identivyr.approval.GrantVerifier;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.evidence.IntegrityReport;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import javax.sql.DataSource;

/** Names, keys and operations of the authority's tests. */
public final class Authority {

    public static final String IDENTITY = "spiffe://identivyr.lab/approval-authority";
    public static final String CORE = "spiffe://identivyr.lab/core";
    public static final String EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes";
    public static final String OTHER_EXECUTOR = "spiffe://identivyr.lab/executor/other";
    public static final String SOURCE = "kubernetes-lab";
    public static final String CLUSTER = "c0a80001-0000-4000-8000-000000000001";
    public static final String OTHER_CLUSTER = "c0a80001-0000-4000-8000-000000000009";
    public static final String REQUESTER = "11111111-aaaa-4bbb-8ccc-222222222222";
    /** A second account of the requester, declared as such. */
    public static final String REQUESTER_AGAIN = "55555555-aaaa-4bbb-8ccc-666666666666";
    public static final String APPROVER = "33333333-dddd-4eee-8fff-444444444444";
    /** An account that nobody declared: it may be anybody's, the requester's included. */
    public static final String UNDECLARED = "77777777-aaaa-4bbb-8ccc-888888888888";
    public static final String KEY_ID = "approval-test";
    public static final KeyPair KEY = key();

    private static final AtomicLong SEQUENCE = new AtomicLong();

    private Authority() {
    }

    public static AuthorityProperties properties() {
        return properties(20);
    }

    public static AuthorityProperties properties(int maxOpenOperations) {
        return new AuthorityProperties(IDENTITY, KEY_ID, Path.of("not-used"), List.of(new ExecutionTarget(SOURCE, CLUSTER, EXECUTOR),
                new ExecutionTarget("other", OTHER_CLUSTER, OTHER_EXECUTOR)), Set.of("identivyr-system"), null, null, null, 2, maxOpenOperations,
                List.of(Set.of(REQUESTER, REQUESTER_AGAIN), Set.of(APPROVER)));
    }

    public static OperationService service(DataSource dataSource, AuthorityProperties properties, Clock clock) {
        return new OperationService(dataSource, properties, new GrantSigner(KEY_ID, KEY.getPrivate()), clock);
    }

    public static GrantVerifier verifier(String executor, Clock clock) {
        return new GrantVerifier(IDENTITY, executor, Map.of(KEY_ID, KEY.getPublic()), clock, Duration.ZERO);
    }

    public static RoleBindingDeletion operation(Clock clock) {
        return operation(clock.instant(), SOURCE, CLUSTER, EXECUTOR, "payments", "ci-deploy", REQUESTER, Duration.ofHours(8));
    }

    public static RoleBindingDeletion operation(Instant now, String source, String cluster, String executor, String namespace,
            String name, String requester, Duration lifetime) {
        Instant created = Instant.ofEpochSecond(now.getEpochSecond());
        return new RoleBindingDeletion(UUID.randomUUID(), requester, executor, "G03:kind-lab:0001", source, cluster, namespace, name,
                "d0a80001-0000-4000-8000-000000000002", RoleBindingDeletion.RoleKind.CLUSTER_ROLE, "edit", "ci", "deployer",
                created, created.plus(lifetime));
    }

    /** The next position of a well-behaved core. */
    public static Checkpoint checkpoint() {
        long sequence = SEQUENCE.incrementAndGet();
        byte[] hash = new byte[32];
        hash[0] = (byte) sequence;
        return new Checkpoint(sequence, hash);
    }

    /** Verifies the authority's whole ledger; returns its event types in order. */
    public static List<String> verifiedLedger(AuthorityTestDatabase database) throws SQLException {
        try (Connection connection = database.app()) {
            IntegrityReport report = LedgerVerification.verify(connection);
            if (!report.verified()) {
                throw new AssertionError("ledger: " + report);
            }
            List<String> types = new ArrayList<>();
            try (var rows = connection.createStatement().executeQuery("SELECT event_type FROM ledger_event ORDER BY sequence")) {
                while (rows.next()) {
                    types.add(rows.getString(1));
                }
            }
            return types;
        }
    }

    public static Path keyFile(Path directory) throws IOException {
        return keyFile(directory, KEY.getPrivate().getEncoded(), "rw-------");
    }

    public static Path keyFile(Path directory, byte[] pkcs8, String permissions) throws IOException {
        Path file = Files.createTempFile(directory, "key", ".pem");
        // The header is built here so that the source holds nothing that looks like a key.
        String type = "PRIVATE KEY-----\n";
        Files.writeString(file, "-----BEGIN " + type + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pkcs8)
                + "\n-----END " + type);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
        return file;
    }

    private static KeyPair key() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
