package io.identivyr.app.approvalauthority.persistence;

import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.platform.security.DatabaseChannel;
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
        connection.setReadOnly(true);
        connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
        connection.setAutoCommit(false);
        ChainVerifier verifier = new ChainVerifier(null, Clock.systemUTC());
        IntegrityReport report = verifier.finish(AuthorityLedger.scan(connection, verifier));
        connection.rollback();
        return report;
    }

    public static int run(Map<String, String> environment) {
        String url = environment.getOrDefault("IDENTIVYR_APPROVAL_DB_URL", AuthorityDatabaseMigration.DEFAULT_URL);
        Path secrets = Path.of(environment.getOrDefault("IDENTIVYR_APPROVAL_SECRETS_DIR", DEFAULT_SECRETS_DIR));
        try (Connection connection = DriverManager.getConnection(DatabaseChannel.url(url, secrets.resolve(DatabaseChannel.CERTIFICATE_FILE)), "approval_app",
                Files.readString(secrets.resolve(PASSWORD_FILE)).strip())) {
            IntegrityReport report = verify(connection);
            System.out.println("verify-ledger: " + report.status() + ", " + report.eventCount() + " event(s), last "
                    + report.lastSequence() + " " + report.lastHash());
            report.findings().forEach(f -> System.out.println("verify-ledger: " + f));
            return report.verified() ? 0 : 1;
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("verify-ledger: no usable credential in " + secrets + " (set IDENTIVYR_APPROVAL_SECRETS_DIR)");
            return 2;
        } catch (SQLException e) {
            System.err.println("verify-ledger: the database cannot be read (SQL state " + e.getSQLState() + ")");
            return 2;
        }
    }
}
