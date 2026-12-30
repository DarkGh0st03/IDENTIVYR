package io.identivyr.app.core.governance;

import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.DeclarationsFile;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.identity.IdentityProperties;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.InvalidDeclarationsException;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggerConfiguration;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * The {@code governance-evaluate} command (M3-B): evaluates the governance rules once, on the evidence of the last
 * discoveries and the declarations file named by {@code IDENTIVYR_GOVERNANCE_DECLARATIONS}, and appends the result to the
 * history. It is run after the <b>publication</b> of a discovery (ADR-047); nothing starts it by itself, and it writes
 * to no target. One line on standard output says what changed, with counts only; another names the sources with a
 * discovery received and not published yet, and a third one the sources that exceeded a limit: what depends on them was not
 * judged. Exit codes: 0 recorded; 4 recorded, with such sources; 3 refused, with no evaluation recorded (the reason is
 * on standard error, and never repeats the declarations); 1 failed. After a failure of the commit itself the outcome is not
 * known: the last evaluation in the database says it. Every attempt that reaches the ledger leaves a trace there, however
 * it ends ({@link GovernanceAttempts}).
 */
public final class GovernanceEvaluate {

    static final String DECLARATIONS = "IDENTIVYR_GOVERNANCE_DECLARATIONS";
    /** Recorded, and not whole: a limit was exceeded, and what depends on that source was not judged. */
    static final int INCOMPLETE = 4;
    private static final String DRIVER = "org.postgresql";

    private GovernanceEvaluate() {
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, IdentityProperties.class,
            SourceLoadingProperties.class, DatabaseServersProperties.class, MidpointsProperties.class})
    static class EvaluateConfiguration {

        @Bean
        DataSource governanceDataSource(Environment env) {
            return CommandDataSource.of(env);
        }

        @Bean
        GovernanceEvaluator governanceEvaluator(DataSource dataSource, ObservationIngestProperties ingest, ProjectionProperties projection,
                IdentityProperties identity, SourceLoadingProperties loading, DatabaseServersProperties databaseServers,
                MidpointsProperties midpoints) {
            return new GovernanceEvaluator(new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), projection,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC()), identity.configuration(), loading.bounds(),
                    databaseServers.bounds(loading.bounds()), midpoints.bounds(loading.bounds()), DirectoryMembershipEvaluator.DEFAULT_MAX_STEPS);
        }
    }

    public static int run(String[] args, Map<String, String> environment) {
        return CommandEvent.record(GovernanceEvaluate.class, "identivyr-core", "governance-evaluate", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        String file = environment.get(DECLARATIONS);
        if (file == null || file.isBlank()) {
            event.reason("declarations-file-not-configured");
            notConfigured(args);
            return refused("declarations-file-not-configured");
        }
        try (ConfigurableApplicationContext context = context(args, "logging.level.root=WARN")) {
            return attempt(context, Path.of(file), event);
        } catch (IOException | SQLException | RuntimeException e) {
            System.err.println("governance-evaluate failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    private static ConfigurableApplicationContext context(String[] args, String logging) {
        return new SpringApplicationBuilder(EvaluateConfiguration.class).web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", logging).run(args);
    }

    /** One attempt, with its trace in the ledger ({@link GovernanceAttempts}). The trace never changes how the attempt ends. */
    private static int attempt(ConfigurableApplicationContext context, Path file, CommandEvent event) throws IOException, SQLException {
        DataSource dataSource = context.getBean(DataSource.class);
        UUID id = UUID.randomUUID();
        GovernanceAttempts attempts = new GovernanceAttempts(dataSource);
        // Without this event the attempt goes on as it would have: a database that does not answer ends it anyway.
        boolean started = written(() -> attempts.started(id));
        Declarations read = null;
        String end = GovernanceAttempts.FAILED;
        String reason = GovernanceAttempts.UNEXPECTED;
        try {
            Declarations declarations = DeclarationsFile.read(file);
            read = declarations;
            GovernanceEvaluator evaluator = context.getBean(GovernanceEvaluator.class);
            Recorded r = new GovernanceHistory(dataSource).record(id, () -> evaluator.evaluate(declarations));
            end = null;
            event.evaluation(r.sequence()).count("open", r.open()).count("changes", r.changes().values().stream().mapToLong(Integer::longValue).sum())
                    .count("not-published", r.notPublished().size());
            System.out.println("governance-evaluate recorded evaluation " + r.sequence() + ": open " + r.open() + ", changes " + r.changes());
            if (!r.notPublished().isEmpty()) {
                System.out.println("governance-evaluate: received and not published yet, so not evaluated: "
                        + String.join(", ", r.notPublished()) + "; evaluate again after the publication");
            }
            if (!r.overBound().isEmpty()) {
                System.out.println("governance-evaluate: over a limit, so not judged or not all judged: " + r.overBound().entrySet().stream()
                        .map(e -> e.getKey() + " (" + String.join(", ", e.getValue()) + ")").collect(Collectors.joining("; ")));
                event.count("over-bound", r.overBound().size()).reason("sources-over-bound");
                return INCOMPLETE;
            }
            return 0;
        } catch (InvalidDeclarationsException e) {
            end = GovernanceAttempts.REFUSED;
            reason = "declarations-invalid"; // The message can repeat what the file says.
            event.reason(reason);
            return refused("declarations " + e.getMessage());
        } catch (RefusedException e) {
            end = GovernanceAttempts.REFUSED;
            reason = e.code();
            event.reason(reason);
            return refused(e.code());
        } catch (EvaluationRefusedException e) {
            end = GovernanceAttempts.REFUSED;
            reason = e.code();
            event.reason(reason);
            return refused("correlation " + e.code());
        } catch (IOException e) {
            reason = "declarations-not-readable";
            throw e;
        } catch (SQLException e) {
            reason = "database-error";
            throw e;
        } catch (RuntimeException e) {
            if (e.getCause() instanceof SQLException) {
                reason = "database-error";
            }
            throw e;
        } finally {
            if (started && end != null) {
                // At worst the ledger says that it began, and not how it ended: standard error and the event of the command do.
                ended(attempts, id, end, reason, read);
            }
        }
    }

    private static void ended(GovernanceAttempts attempts, UUID id, String end, String reason, Declarations declarations) {
        written(() -> attempts.ended(id, end, reason, declarations));
    }

    /** The driver logs on standard output that a database cannot be reached; the command says it in its own way. */
    private static boolean written(Runnable event) {
        LoggingSystem logging = LoggingSystem.get(GovernanceEvaluate.class.getClassLoader());
        LoggerConfiguration driver = logging.getLoggerConfiguration(DRIVER);
        logging.setLogLevel(DRIVER, LogLevel.OFF);
        try {
            event.run();
            return true;
        } catch (RuntimeException e) {
            return false;
        } finally {
            logging.setLogLevel(DRIVER, driver == null ? null : driver.getConfiguredLevel());
        }
    }

    /** Nothing else of the command needs the database here, so nothing is said if it cannot be reached. */
    private static void notConfigured(String[] args) {
        try (ConfigurableApplicationContext context = context(args, "logging.level.root=OFF")) {
            UUID id = UUID.randomUUID();
            GovernanceAttempts attempts = new GovernanceAttempts(context.getBean(DataSource.class));
            attempts.started(id);
            attempts.ended(id, GovernanceAttempts.REFUSED, "declarations-file-not-configured", null);
        } catch (RuntimeException e) {
            // No trace in the ledger: the reason is on standard error and in the event of the command.
        }
    }

    private static int refused(String reason) {
        System.err.println("governance-evaluate refused: " + reason);
        return 3;
    }
}
