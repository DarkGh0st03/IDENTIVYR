package io.identivyr.app.core.persistence;

import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.IntegrityReport;
import java.time.Clock;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * The {@code verify-ledger} command: checks the whole hash chain of the core's ledger, read-only, before the core is
 * started, for example after a restore. Prints the position and hash of the last event. Kept elsewhere, that line shows
 * later whether the ledger was cut or rewritten. Exit status 0 verified, 1 not verified, 2 not run.
 */
public final class LedgerVerification {

    private LedgerVerification() {
    }

    /** Nothing but the configuration of the core. */
    static class Settings {
    }

    public static int run(String[] args) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(Settings.class).web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN").run(args)) {
            IntegrityReport report = ChainVerifier.verify(new JdbcLedger(CommandDataSource.of(context.getEnvironment())), null, Clock.systemUTC());
            System.out.println("verify-ledger: " + report.status() + ", " + report.eventCount() + " event(s), last "
                    + report.lastSequence() + " " + report.lastHash());
            report.findings().forEach(f -> System.out.println("verify-ledger: " + f));
            return report.verified() ? 0 : 1;
        } catch (RuntimeException e) {
            System.err.println("verify-ledger: the database cannot be read (" + e.getClass().getSimpleName() + ")");
            return 2;
        }
    }
}
