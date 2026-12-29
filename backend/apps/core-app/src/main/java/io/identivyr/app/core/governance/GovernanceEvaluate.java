package io.identivyr.app.core.governance;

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
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * The {@code governance-evaluate} command (M3-B): evaluates the governance rules once, on the evidence of the last
 * discoveries and the declarations file named by {@code IDENTIVYR_GOVERNANCE_DECLARATIONS}, and appends the result to the
 * history. It is run after the <b>publication</b> of a discovery (ADR-047); nothing starts it by itself, and it writes
 * to no target. One line on standard output says what changed, with counts only; another names the sources with a
 * discovery received and not published yet, and a third one the sources that exceeded a limit: what depends on them was not
 * judged. Exit codes: 0 recorded; 4 recorded, with such sources; 3 refused, with nothing recorded (the reason is on
 * standard error, and never repeats the declarations); 1 failed. After a failure of the commit itself the outcome is not
 * known: the last evaluation in the database says it.
 */
public final class GovernanceEvaluate {

    static final String DECLARATIONS = "IDENTIVYR_GOVERNANCE_DECLARATIONS";
    /** Recorded, and not whole: a limit was exceeded, and what depends on that source was not judged. */
    static final int INCOMPLETE = 4;

    private GovernanceEvaluate() {
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, IdentityProperties.class,
            SourceLoadingProperties.class})
    static class EvaluateConfiguration {

        @Bean
        DataSource governanceDataSource(Environment env) {
            return CommandDataSource.of(env);
        }

        @Bean
        GovernanceEvaluator governanceEvaluator(DataSource dataSource, ObservationIngestProperties ingest, ProjectionProperties projection,
                IdentityProperties identity, SourceLoadingProperties loading) {
            return new GovernanceEvaluator(new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), projection,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC()), identity.configuration(), loading.bounds());
        }
    }

    public static int run(String[] args, Map<String, String> environment) {
        String file = environment.get(DECLARATIONS);
        if (file == null || file.isBlank()) {
            return refused("declarations-file-not-configured");
        }
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(EvaluateConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            Declarations declarations = DeclarationsFile.read(Path.of(file));
            GovernanceEvaluator evaluator = context.getBean(GovernanceEvaluator.class);
            Recorded r = new GovernanceHistory(context.getBean(DataSource.class)).record(() -> evaluator.evaluate(declarations));
            System.out.println("governance-evaluate recorded evaluation " + r.sequence() + ": open " + r.open() + ", changes " + r.changes());
            if (!r.notPublished().isEmpty()) {
                System.out.println("governance-evaluate: received and not published yet, so not evaluated: "
                        + String.join(", ", r.notPublished()) + "; evaluate again after the publication");
            }
            if (!r.overBound().isEmpty()) {
                System.out.println("governance-evaluate: over a limit, so not judged or not all judged: " + r.overBound().entrySet().stream()
                        .map(e -> e.getKey() + " (" + String.join(", ", e.getValue()) + ")").collect(Collectors.joining("; ")));
                return INCOMPLETE;
            }
            return 0;
        } catch (InvalidDeclarationsException e) {
            return refused("declarations " + e.getMessage());
        } catch (RefusedException e) {
            return refused(e.code());
        } catch (EvaluationRefusedException e) {
            return refused("correlation " + e.code());
        } catch (java.io.IOException | SQLException | RuntimeException e) {
            System.err.println("governance-evaluate failed: " + e.getClass().getSimpleName());
            return 1;
        }
    }

    private static int refused(String reason) {
        System.err.println("governance-evaluate refused: " + reason);
        return 3;
    }
}
