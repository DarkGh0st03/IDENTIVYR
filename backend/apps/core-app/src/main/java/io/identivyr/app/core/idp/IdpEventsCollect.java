package io.identivyr.app.core.idp;

import io.identivyr.app.core.idp.IdpEventCollection.Gap;
import io.identivyr.app.core.idp.IdpEventCollection.Result;
import io.identivyr.app.core.idp.IdpEventCollection.RunningException;
import io.identivyr.app.core.idp.IdpEventReader.ReadException;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.security.AdminOidcProperties;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.platform.security.IdentityProviderChannelConfiguration;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.sql.SQLException;
import java.time.Clock;
import java.util.stream.Collectors;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Import;

/**
 * The {@code idp-events-collect} command (ADR-062): copies into the ledger the changes made in the administrative realm since
 * the last collection, and exits. It changes nothing at the identity provider. To be run periodically, well within the time
 * for which the realm keeps its events.
 *
 * <p>Exit status: 0 complete; 3 collected, and something may be missing (the names of the gaps are on standard output and in
 * the ledger); 1 not completed; 2 not configured.
 */
public final class IdpEventsCollect {

    private IdpEventsCollect() {
    }

    /** Nothing but the settings. */
    @EnableConfigurationProperties({IdpEventsProperties.class, AdminOidcProperties.class})
    @Import(IdentityProviderChannelConfiguration.class)
    static class Settings {
    }

    public static int run(String[] args) {
        return CommandEvent.record(IdpEventsCollect.class, "identivyr-core", "idp-events-collect", WhenStopped.SAY_SO, System.err,
                event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(Settings.class).web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN").run(args)) {
            IdpEventsProperties properties = context.getBean(IdpEventsProperties.class);
            if (properties.clientSecret().isEmpty()) {
                return ended(event, "client-secret-not-configured", 2);
            }
            return collect(new IdpEventCollection(CommandDataSource.of(context.getEnvironment()),
                    new IdpEventReader(context.getBean(AdminOidcProperties.class).issuerUri(), properties, context.getBean(IdentityProviderChannel.class)),
                    properties.adminEventsLifetime(),
                    Clock.systemUTC()), event);
        } catch (RuntimeException e) {
            event.failed(e);
            return ended(event, "configuration-not-valid", 2);
        }
    }

    private static int collect(IdpEventCollection collection, CommandEvent event) {
        String reason;
        try {
            Result result = collection.collect();
            String gaps = result.gaps().stream().map(Gap::code).collect(Collectors.joining(", "));
            event.count("recorded", result.recorded()).count("gaps", result.gaps().size());
            System.out.println("idp-events-collect: collection " + result.sequence() + ", " + result.recorded() + " new event(s), "
                    + (gaps.isEmpty() ? "nothing missing" : "something may be missing: " + gaps));
            if (!gaps.isEmpty()) {
                event.reason("gap");
                return 3;
            }
            return 0;
        } catch (RunningException e) {
            return ended(event, "collection-under-way", 1); // The other one leaves its own trace.
        } catch (ReadException e) {
            reason = e.code();
        } catch (SQLException e) {
            event.failed(e);
            reason = "database-error";
        } catch (RuntimeException e) {
            event.failed(e);
            reason = "unexpected-error";
        }
        try {
            collection.failed(reason);
        } catch (RuntimeException e) {
            // No trace in the ledger: the reason is on standard error and in the event of the command.
        }
        return ended(event, reason, 1);
    }

    private static int ended(CommandEvent event, String reason, int status) {
        event.reason(reason);
        System.err.println("idp-events-collect: " + reason);
        return status;
    }
}
