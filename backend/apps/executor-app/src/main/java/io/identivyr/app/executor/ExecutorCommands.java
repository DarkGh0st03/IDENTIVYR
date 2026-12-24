package io.identivyr.app.executor;

import io.identivyr.app.executor.authority.ApprovalAuthority;
import io.identivyr.app.executor.http.BoundedHttp;
import io.identivyr.app.executor.kubernetes.KubernetesTarget;
import io.identivyr.app.executor.ledger.ExecutorDatabase;
import io.identivyr.app.executor.ledger.JdbcExecutionLedger;
import io.identivyr.app.executor.ledger.LedgerUnavailableException;
import io.identivyr.approval.GrantVerifier;
import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.remediation.ExecutionState;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

/**
 * The executor's commands. Each is one short run that opens no port; the host decides when to run it.
 *
 * <ul>
 *   <li>{@code execute}: one {@link Executor#pass}. Exit status: that of {@link Executor.Result}, or 5 if the ledger is
 *       not available or another executor is active (nothing was sent to the target after that), or 2 for a
 *       configuration error.
 *   <li>{@code abandon <operation id>}: a person takes over an attempt that no observation can settle. It only
 *       changes the ledger, {@code UNKNOWN} to {@code ABANDONED}; the authority keeps {@code UNKNOWN}.
 *   <li>{@code migrate}: applies the ledger's migrations, with the migration role's own credential in
 *       {@code IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR}.
 * </ul>
 */
final class ExecutorCommands {

    static final int CONFIGURATION_ERROR = 2;
    static final int LEDGER_UNAVAILABLE = 5;
    static final String MIGRATION_PASSWORD = "executor_migrator_db_password";
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

    private ExecutorCommands() {
    }

    static int execute(Map<String, String> environment, PrintStream out, PrintStream err) {
        ExecutorConfiguration c;
        ApprovalAuthority authority;
        KubernetesTarget target;
        GrantVerifier verifier;
        String ledgerPassword;
        Clock clock = Clock.systemUTC();
        try {
            c = ExecutorConfiguration.load(environment);
            authority = new ApprovalAuthority(new BoundedHttp(c.authorityEndpoint(), ServiceTls.clientContext(c.keystore(),
                    c.secret(ExecutorConfiguration.KEYSTORE_PASSWORD).toCharArray(), c.truststore(),
                    c.secret(ExecutorConfiguration.TRUSTSTORE_PASSWORD).toCharArray(), c.authorityIdentity()),
                    c.authorityTimeout(), "TLSv1.3"));
            target = new KubernetesTarget(new BoundedHttp(c.apiServer(), ServiceTls.trusting(c.clusterCa()), c.targetTimeout(),
                    "TLSv1.3", "TLSv1.2"), c.secret(ExecutorConfiguration.KUBERNETES_TOKEN));
            verifier = new GrantVerifier(c.authorityIdentity(), c.identity(), c.authorityKeys(), clock, CLOCK_SKEW);
            ledgerPassword = c.secret(ExecutorConfiguration.LEDGER_PASSWORD);
        } catch (IllegalArgumentException | IOException | GeneralSecurityException e) {
            err.println("execute: configuration error: " + e.getMessage());
            return CONFIGURATION_ERROR;
        }
        try (JdbcExecutionLedger ledger = JdbcExecutionLedger.open(c.ledgerUrl(), ledgerPassword, c.ledgerCertificate(), clock)) {
            Executor.Result result = new Executor(ledger, authority, target, verifier, c.rules(), c::halted, c.maxAttempts(),
                    c.quietPeriod(), clock, ExecutorCommands::pause, line -> out.println("execute: " + line)).pass();
            out.println("execute: " + result);
            return result.status();
        } catch (LedgerUnavailableException e) {
            err.println("execute: stopped: " + e.getMessage());
            return LEDGER_UNAVAILABLE;
        }
    }

    private static void pause(Duration duration) {
        try {
            Thread.sleep(duration);
        } catch (InterruptedException e) {
            // Stopping is safe at any moment, concluding too early is not.
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }

    static int abandon(String operation, Map<String, String> environment, PrintStream out, PrintStream err) {
        UUID operationId;
        ExecutorConfiguration c;
        String ledgerPassword;
        try {
            operationId = UUID.fromString(operation);
            c = ExecutorConfiguration.load(environment);
            ledgerPassword = c.secret(ExecutorConfiguration.LEDGER_PASSWORD);
        } catch (IllegalArgumentException | IOException | GeneralSecurityException e) {
            err.println("abandon: configuration error: " + e.getMessage());
            return CONFIGURATION_ERROR;
        }
        try (JdbcExecutionLedger ledger = JdbcExecutionLedger.open(c.ledgerUrl(), ledgerPassword, c.ledgerCertificate(), Clock.systemUTC())) {
            var entry = ledger.find(operationId);
            if (entry.isEmpty() || entry.get().state() != ExecutionState.UNKNOWN) {
                err.println("abandon: only an operation in state UNKNOWN can be abandoned");
                return 1;
            }
            ledger.move(operationId, entry.get().grantId(), ExecutionState.UNKNOWN, ExecutionState.ABANDONED);
            out.println("abandon: operation " + operationId + " is left to a person");
            return 0;
        } catch (LedgerUnavailableException e) {
            err.println("abandon: " + e.getMessage());
            return LEDGER_UNAVAILABLE;
        }
    }

    static int migrate(Map<String, String> environment, PrintStream out, PrintStream err) {
        String url = environment.get("IDENTIVYR_EXECUTOR_DB_URL");
        String secrets = environment.getOrDefault("IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR", "/run/secrets/identivyr-executor-migration");
        try {
            if (url == null) {
                throw new IllegalArgumentException("IDENTIVYR_EXECUTOR_DB_URL is not set");
            }
            var result = ExecutorDatabase.migrate(url, ExecutorConfiguration.secret(Path.of(secrets), MIGRATION_PASSWORD),
                    Path.of(secrets, DatabaseChannel.CERTIFICATE_FILE));
            out.println("migrate: " + result.migrationsExecuted + " migration(s) applied now");
            return 0;
        } catch (IllegalArgumentException | IOException e) {
            err.println("migrate: configuration error: " + e.getMessage());
            return CONFIGURATION_ERROR;
        } catch (RuntimeException e) {
            // Flyway names the migration and the SQL state, never the password.
            err.println("migrate: FAILED: " + e.getMessage());
            return 1;
        }
    }
}
