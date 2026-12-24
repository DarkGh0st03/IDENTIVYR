package io.identivyr.app.core.remediation;

import javax.sql.DataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** What the history says about changes. It is there also where remediation is not enabled: then every deletion was made outside it. */
@Configuration(proxyBeanMethods = false)
public class ObservedChangesConfiguration {

    @Bean
    ObservedChanges observedChanges(DataSource dataSource) {
        return new ObservedChanges(dataSource);
    }
}
