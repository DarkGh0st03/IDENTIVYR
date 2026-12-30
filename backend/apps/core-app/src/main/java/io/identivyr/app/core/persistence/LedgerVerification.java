package io.identivyr.app.core.persistence;

import io.identivyr.app.core.persistence.LedgerComparisons.Comparison;
import io.identivyr.app.core.persistence.LedgerComparisons.Difference;
import io.identivyr.app.core.persistence.LedgerComparisons.Result;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * The {@code verify-ledger} command: checks the whole hash chain of the core's ledger, read-only, before the core is
 * started, for example after a restore. Prints the position and hash of the last event. Kept elsewhere, that line shows
 * later whether the ledger was cut or rewritten. Exit status 0 verified, 1 not verified, 2 not run.
 *
 * <p>With {@code --identivyr.verify-ledger.positions=FILE}, the list that the authority's {@code core-positions} writes, it also
 * compares the ledger with every position in it, and records how that ended in the ledger ({@link LedgerComparisons}). Exit
 * status 0 equal and recorded, 1 different, 2 not done or not recorded, 3 no position to compare with yet. A list that lost
 * positions is different at every run, until it has them again or somebody accepts it with
 * {@code --identivyr.verify-ledger.accept-list=true}, once, which the ledger then says.
 */
public final class LedgerVerification {

    static final String POSITIONS = "identivyr.verify-ledger.positions";
    static final String ACCEPT_LIST = "identivyr.verify-ledger.accept-list";

    private LedgerVerification() {
    }

    /** Nothing but the configuration of the core. */
    static class Settings {
    }

    public static int run(String[] args) {
        return CommandEvent.record(LedgerVerification.class, "identivyr-core", "verify-ledger", WhenStopped.SAY_SO, System.err, event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(Settings.class).web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN").run(args)) {
            String positions = context.getEnvironment().getProperty(POSITIONS);
            String accept = context.getEnvironment().getProperty(ACCEPT_LIST, "false");
            if (!accept.equals("false") && (!accept.equals("true") || positions == null)) {
                System.err.println("verify-ledger: " + ACCEPT_LIST + " is true or false, and only goes with " + POSITIONS);
                event.reason("options-not-valid");
                return 2;
            }
            if (positions != null) {
                return compare(positions, accept.equals("true"), new LedgerComparisons(CommandDataSource.of(context.getEnvironment()), Clock.systemUTC()), event);
            }
            IntegrityReport report = ChainVerifier.verify(new JdbcLedger(CommandDataSource.of(context.getEnvironment())), null, Clock.systemUTC());
            say(report, event);
            event.outcome(report.status());
            return report.verified() ? 0 : 1;
        } catch (RuntimeException e) {
            System.err.println("verify-ledger: the database cannot be read (" + e.getClass().getSimpleName() + ")");
            event.failed(e).reason("database-unavailable");
            return 2;
        }
    }

    private static void say(IntegrityReport report, CommandEvent event) {
        System.out.println("verify-ledger: " + report.status() + ", " + report.eventCount() + " event(s), last "
                + report.lastSequence() + " " + report.lastHash());
        report.findings().forEach(f -> System.out.println("verify-ledger: " + f));
        event.count("events", report.eventCount()).count("findings", report.findings().size());
    }

    private static int compare(String file, boolean accept, LedgerComparisons comparisons, CommandEvent event) {
        LedgerPositions list;
        try {
            list = LedgerPositions.read(Path.of(file));
        } catch (IOException | InvalidPathException e) {
            System.err.println("verify-ledger: the positions cannot be read ("
                    + (e instanceof LedgerPositions.InvalidException ? e.getMessage() : e.getClass().getSimpleName()) + ")");
            event.failed(e).reason("positions-not-readable");
            return 2;
        }
        Comparison comparison;
        try {
            comparison = comparisons.compare(list, accept);
        } catch (SQLException e) {
            System.err.println("verify-ledger: the database cannot be read (SQL state " + e.getSQLState() + ")");
            event.failed(e).reason("database-unavailable");
            return 2;
        }
        say(comparison.report(), event);
        System.out.println("verify-ledger: " + comparison.result() + ", " + list.positions().size() + " position(s) kept by the authority"
                + (list.isEmpty() ? "" : ", last " + list.positions().lastKey() + " " + list.positions().get(list.positions().lastKey()).hex()));
        comparison.differences().forEach(d -> System.out.println("verify-ledger: " + d.code()
                + (comparison.first() == null || d != Difference.OTHER_EVENT && d != Difference.POSITION_NOT_REACHED ? "" : ", first at " + comparison.first())));
        if (comparison.accepted()) {
            System.out.println("verify-ledger: positions that the authority had are gone, and the list is accepted as it is now");
        }
        event.outcome(comparison.result()).count("positions", list.positions().size());
        boolean recorded = false;
        try {
            comparisons.record(comparison);
            recorded = true;
        } catch (SQLException | RuntimeException e) {
            System.err.println("verify-ledger: how the comparison ended is not in the ledger (" + e.getClass().getSimpleName() + ")");
            event.failed(e).reason("not-recorded");
        }
        if (comparison.result() == Result.DIFFERENT) {
            return 1; // Also if it could not be recorded: that is not the news.
        }
        return !recorded ? 2 : comparison.result() == Result.EQUAL ? 0 : 3;
    }
}
