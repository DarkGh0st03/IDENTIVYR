package io.identivyr.app.core.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.testsupport.FalsePostgres;
import io.identivyr.testsupport.Impostor;
import io.identivyr.testsupport.TestDatabaseCertificate;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** Whoever listens on the port of the stopped database learns nothing (SR-014). */
class FalseDatabaseTest {

    private static final String PASSWORD = "the-database-password";

    @ParameterizedTest
    @EnumSource
    @DisplayName("The connection pool, configured as in application.yml, gives a false server neither the password nor a query")
    void pool(Impostor impostor) throws Exception {
        try (FalsePostgres server = impostor.start()) {
            new ApplicationContextRunner().withInitializer(new ConfigDataApplicationContextInitializer())
                    .withConfiguration(AutoConfigurations.of(DataSourceAutoConfiguration.class))
                    .withPropertyValues("IDENTIVYR_PLATFORM_DB_PORT=" + server.port(), "identivyr_app_db_password=" + PASSWORD,
                            "spring.datasource.hikari.connection-timeout=1000",
                            "spring.datasource.hikari.data-source-properties.sslrootcert=" + impostor.trusted())
                    .run(context -> assertThatThrownBy(() -> context.getBean(DataSource.class).getConnection())
                            .isInstanceOf(SQLException.class));
            impostor.learnedNothing(server);
        }
    }

    @ParameterizedTest
    @EnumSource
    @DisplayName("Nor does the migration")
    void migration(Impostor impostor) throws Exception {
        try (FalsePostgres server = impostor.start()) {
            String url = "jdbc:postgresql://127.0.0.1:" + server.port() + "/any";
            assertThatThrownBy(() -> PlatformDatabaseMigration.migrate(url, PASSWORD, impostor.trusted())).isInstanceOf(RuntimeException.class);
            impostor.learnedNothing(server);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"spring.datasource.url=ADDRESS?sslmode=disable&requireAuth=password", "spring.datasource.hikari.jdbc-url=ADDRESS?sslmode=disable",
        "spring.datasource.hikari.data-source-properties.sslmode=disable", "spring.datasource.hikari.data-source-properties.requireAuth=password",
        "spring.datasource.hikari.data-source-properties.sslfactory=org.postgresql.ssl.NonValidatingFactory",
        "spring.datasource.type=org.springframework.jdbc.datasource.DriverManagerDataSource", "spring.flyway.url=ADDRESS?sslmode=disable",
        "spring.flyway.user=another"})
    @DisplayName("The application does not start with a setting that weakens the channel, and contacts nobody")
    void weakened(String setting) throws Exception {
        try (FalsePostgres server = new FalsePostgres(FalsePostgres.Asks.PASSWORD_IN_CLEAR, null)) {
            String address = "jdbc:postgresql://127.0.0.1:" + server.port() + "/any";
            assertThatThrownBy(() -> new SpringApplicationBuilder(CoreApplication.class).run("--spring.datasource.url=" + address,
                    "--identivyr_app_db_password=" + PASSWORD, "--server.port=0", "--spring.datasource.hikari.data-source-properties.sslrootcert="
                    + TestDatabaseCertificate.shared().file(), "--" + setting.replace("ADDRESS", address)))
                    .rootCause().isInstanceOf(IllegalArgumentException.class)
                    .message().containsAnyOf("address of a database", "database's driver", "PostgreSQL's driver", "Flyway uses");
            assertThat(server.contacts()).isZero();
        }
    }
}
