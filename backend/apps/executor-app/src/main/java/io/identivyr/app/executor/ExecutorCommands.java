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
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import io.identivyr.remediation.ExecutionState;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.ToIntFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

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
    /**
     * The event does not name the ledger: the tests of SG-2 look for that word in the output, and must find it only in
     * the line written for a person.
     */
    private static final String NO_STORE = "store-unavailable";
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

    /** The end of the line that {@link Executor} writes when an attempt has a new state. */
    private static final Pattern MOVED = Pattern.compile("operation ([0-9a-f-]{36}) attempt \\d+ \\([0-9a-f-]{36}\\): ([A-Z_]+)(: .*)?");
    private static final Set<String> STATES = Arrays.stream(ExecutionState.values()).map(Enum::name).collect(Collectors.toUnmodifiableSet());

    private ExecutorCommands() {
    }

    private static int record(String command, WhenStopped whenStopped, PrintStream err, ToIntFunction<CommandEvent> body) {
        return CommandEvent.record(ExecutorCommands.class, "identivyr-executor", command, whenStopped, err, body);
    }

    static int unknown(PrintStream err) {
        return record("unknown", WhenStopped.SAY_SO, err, event -> {
            event.reason("unknown-command");
            return CONFIGURATION_ERROR;
        });
    }

    /**
     * For the event only: what the pass has done is in the ledger, and is decided without this. Whatever goes wrong here
     * leaves out a part of the event, never the exit status or the exception of the pass.
     */
    static void note(List<String> lines, CommandEvent event) {
        try {
            for (String line : lines) {
                Matcher moved = MOVED.matcher(line);
                if (moved.matches() && STATES.contains(moved.group(2))) {
                    event.operation(UUID.fromString(moved.group(1))).add(moved.group(2).toLowerCase(Locale.ROOT).replace('_', '-'));
                }
            }
        } catch (RuntimeException e) {
            // The event says what was noted before.
        }
    }

    static int execute(Map<String, String> environment, PrintStream out, PrintStream err) {
        return record("execute", WhenStopped.SAY_NOTHING, err, event -> {
            List<String> lines = new ArrayList<>();
            try {
                return execute(environment, out, err, event, lines);
            } finally {
                note(lines, event); // The ledger is closed: nothing can be sent any more.
            }
        });
    }

    private static int execute(Map<String, String> environment, PrintStream out, PrintStream err, CommandEvent event, List<String> lines) {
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
            event.failed(e).reason("configuration-error");
            return CONFIGURATION_ERROR;
        }
        try (JdbcExecutionLedger ledger = JdbcExecutionLedger.open(c.ledgerUrl(), ledgerPassword, c.ledgerCertificate(), clock)) {
            Executor.Result result = new Executor(ledger, authority, target, verifier, c.rules(), c::halted, c.maxAttempts(),
                    c.quietPeriod(), clock, ExecutorCommands::pause, line -> {
                        out.println("execute: " + line);
                        lines.add(line);
                    }).pass();
            out.println("execute: " + result);
            event.outcome(result);
            if (result == Executor.Result.UNSETTLED) {
                event.unknown();
            }
            return result.status();
        } catch (LedgerUnavailableException e) {
            err.println("execute: stopped: " + e.getMessage());
            event.reason(NO_STORE);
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
        return record("abandon", WhenStopped.SAY_SO, err, event -> abandon(operation, environment, out, err, event));
    }

    private static int abandon(String operation, Map<String, String> environment, PrintStream out, PrintStream err, CommandEvent event) {
        UUID operationId;
        ExecutorConfiguration c;
        String ledgerPassword;
        try {
            operationId = UUID.fromString(operation);
            c = ExecutorConfiguration.load(environment);
            ledgerPassword = c.secret(ExecutorConfiguration.LEDGER_PASSWORD);
        } catch (IllegalArgumentException | IOException | GeneralSecurityException e) {
            err.println("abandon: configuration error: " + e.getMessage());
            event.failed(e).reason("configuration-error");
            return CONFIGURATION_ERROR;
        }
        try (JdbcExecutionLedger ledger = JdbcExecutionLedger.open(c.ledgerUrl(), ledgerPassword, c.ledgerCertificate(), Clock.systemUTC())) {
            event.operation(operationId);
            var entry = ledger.find(operationId);
            if (entry.isEmpty() || entry.get().state() != ExecutionState.UNKNOWN) {
                err.println("abandon: only an operation in state UNKNOWN can be abandoned");
                event.reason("not-in-state-unknown");
                return 1;
            }
            ledger.move(operationId, entry.get().grantId(), ExecutionState.UNKNOWN, ExecutionState.ABANDONED);
            out.println("abandon: operation " + operationId + " is left to a person");
            return 0;
        } catch (LedgerUnavailableException e) {
            err.println("abandon: " + e.getMessage());
            event.reason(NO_STORE);
            return LEDGER_UNAVAILABLE;
        }
    }

    static int migrate(Map<String, String> environment, PrintStream out, PrintStream err) {
        return record("migrate", WhenStopped.SAY_SO, err, event -> migrate(environment, out, err, event));
    }

    private static int migrate(Map<String, String> environment, PrintStream out, PrintStream err, CommandEvent event) {
        String url = environment.get("IDENTIVYR_EXECUTOR_DB_URL");
        String secrets = environment.getOrDefault("IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR", "/run/secrets/identivyr-executor-migration");
        try {
            if (url == null) {
                throw new IllegalArgumentException("IDENTIVYR_EXECUTOR_DB_URL is not set");
            }
            var result = ExecutorDatabase.migrate(url, ExecutorConfiguration.secret(Path.of(secrets), MIGRATION_PASSWORD),
                    Path.of(secrets, DatabaseChannel.CERTIFICATE_FILE));
            out.println("migrate: " + result.migrationsExecuted + " migration(s) applied now");
            event.count("migrations", result.migrationsExecuted);
            return 0;
        } catch (IllegalArgumentException | IOException e) {
            err.println("migrate: configuration error: " + e.getMessage());
            event.failed(e).reason("configuration-error");
            return CONFIGURATION_ERROR;
        } catch (RuntimeException e) {
            // Flyway names the migration and the SQL state, never the password.
            err.println("migrate: FAILED: " + e.getMessage());
            event.failed(e).reason("migration-failed");
            return 1;
        }
    }
}
