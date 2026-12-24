package io.identivyr.app.core.governance;

import java.time.Clock;
import javax.sql.DataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The governance history as the core serves it (M3-C): read only. */
@Configuration(proxyBeanMethods = false)
public class GovernanceConfiguration {

    @Bean
    GovernanceReader governanceReader(DataSource dataSource, Clock clock) {
        return new GovernanceReader(dataSource, clock);
    }
}
