package io.identivyr.app.approvalauthority.persistence;

import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;

/**
 * The {@code verify-ledger} command: checks the whole hash chain of the authority's ledger, read-only, and prints the
 * position and hash of its last event. Kept elsewhere, that line shows later whether the ledger was cut or rewritten.
 * Exit status 0 verified, 1 not verified, 2 not run.
 */
public final class LedgerVerification {

    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-approval";
    static final String PASSWORD_FILE = "approval_app_db_password";

    private LedgerVerification() {
    }

    public static IntegrityReport verify(Connection connection) throws SQLException {
        return verify(connection, null);
    }

    /** @param checkpoint a position written down earlier, outside the database, or {@code null} */
    static IntegrityReport verify(Connection connection, Checkpoint checkpoint) throws SQLException {
        connection.setReadOnly(true);
        connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
        connection.setAutoCommit(false);
        ChainVerifier verifier = new ChainVerifier(checkpoint, Clock.systemUTC());
        IntegrityReport report = verifier.finish(AuthorityLedger.scan(connection, verifier));
        connection.rollback();
        return report;
    }

    public static int run(Map<String, String> environment) {
        return CommandEvent.record(LedgerVerification.class, "identivyr-approval-authority", "verify-ledger", WhenStopped.SAY_SO, System.err, event -> run(environment, event));
    }

    private static int run(Map<String, String> environment, CommandEvent event) {
        return onDatabase("verify-ledger", environment, event, connection -> {
            IntegrityReport report = verify(connection);
            System.out.println("verify-ledger: " + report.status() + ", " + report.eventCount() + " event(s), last "
                    + report.lastSequence() + " " + report.lastHash());
            report.findings().forEach(f -> System.out.println("verify-ledger: " + f));
            event.outcome(report.status()).count("events", report.eventCount()).count("findings", report.findings().size());
            return report.verified() ? 0 : 1;
        });
    }

    @FunctionalInterface
    interface Reading {
        int read(Connection connection) throws SQLException;
    }

    /** What a command that only reads does with the database, as the runtime role; 2 if it cannot be read. */
    static int onDatabase(String command, Map<String, String> environment, CommandEvent event, Reading reading) {
        String url = environment.getOrDefault("IDENTIVYR_APPROVAL_DB_URL", AuthorityDatabaseMigration.DEFAULT_URL);
        Path secrets = Path.of(environment.getOrDefault("IDENTIVYR_APPROVAL_SECRETS_DIR", DEFAULT_SECRETS_DIR));
        try (Connection connection = DriverManager.getConnection(DatabaseChannel.url(url, secrets.resolve(DatabaseChannel.CERTIFICATE_FILE)), "approval_app",
                Files.readString(secrets.resolve(PASSWORD_FILE)).strip())) {
            return reading.read(connection);
        } catch (IOException | IllegalArgumentException e) {
            System.err.println(command + ": no usable credential in " + secrets + " (set IDENTIVYR_APPROVAL_SECRETS_DIR)");
            event.failed(e).reason("credential-missing");
            return 2;
        } catch (SQLException e) {
            System.err.println(command + ": the database cannot be read (SQL state " + e.getSQLState() + ")");
            event.failed(e).reason("database-unavailable");
            return 2;
        }
    }
}
