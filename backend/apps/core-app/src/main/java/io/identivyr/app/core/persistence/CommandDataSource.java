package io.identivyr.app.core.persistence;

import io.identivyr.platform.security.DatabaseChannel;
import java.nio.file.Path;
import javax.sql.DataSource;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** The platform database for a command that needs no pool: the address, role and channel of {@code application.yml}. */
public final class CommandDataSource {

    private CommandDataSource() {
    }

    public static DataSource of(Environment env) {
        String url = DatabaseChannel.url(env.getRequiredProperty("spring.datasource.url"),
                Path.of(env.getRequiredProperty("spring.datasource.hikari.data-source-properties.sslrootcert")));
        return new DriverManagerDataSource(url, env.getRequiredProperty("spring.datasource.username"),
                env.getProperty("spring.datasource.password", ""));
    }
}
