package io.identivyr.platform.security;

import com.zaxxer.hikari.HikariDataSource;
import java.util.List;
import javax.sql.DataSource;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/**
 * Holds the connection pool of an application to {@link DatabaseChannel}. The pool is looked at as it was finally
 * configured, whatever set it, and before it opens its first connection: otherwise the application does not start.
 */
@Configuration(proxyBeanMethods = false)
public class DatabaseChannelConfiguration {

    /** With any of these Flyway opens connections of its own, without the settings of the pool. */
    private static final List<String> FLYWAY = List.of("spring.flyway.url", "spring.flyway.user");

    @Bean
    static BeanPostProcessor databaseChannelCheck(Environment environment) {
        for (String property : FLYWAY) {
            if (environment.containsProperty(property)) {
                throw new IllegalArgumentException(property + " is not allowed: Flyway uses the application's connections");
            }
        }
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String name) {
                if (bean instanceof DataSource source) {
                    check(source);
                }
                return bean;
            }
        };
    }

    static void check(DataSource source) {
        if (!(source instanceof HikariDataSource pool) || pool.getDataSource() != null || pool.getDataSourceClassName() != null
                || pool.getDataSourceJNDI() != null || !"org.postgresql.Driver".equals(pool.getDriverClassName())) {
            throw new IllegalArgumentException("the database is reached only through the pool and PostgreSQL's driver");
        }
        DatabaseChannel.check(pool.getJdbcUrl(), pool.getDataSourceProperties());
    }
}
