package io.identivyr.app.core.persistence;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.containers.ExecConfig;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * A real platform database for integration tests (ADR-035): the image pinned for {@code platform-db}
 * in {@code infra/admin-plane/compose.yaml}, initialized by the same init script (roles, database,
 * schema, {@code pg_hba.conf}), and migrated by the same code as the {@code migrate} command. The
 * tests therefore exercise the deployed role separation, not a simplified copy.
 *
 * <p>Passwords are random per run and exist only in memory and in the throwaway container.
 * Docker is required; without it the tests fail rather than skip.
 *
 * <p>{@link #shared()} is one database for every test class in the JVM; tests that tamper with the
 * ledger or stop the database use {@link #dedicated()} instead.
 */
public final class PlatformTestDatabase implements AutoCloseable {

    public static final Path REPOSITORY = repositoryRoot();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static PlatformTestDatabase shared;

    private final String superuserPassword = randomSecret();
    private final String migratorPassword = randomSecret();
    private final String appPassword = randomSecret();
    private final GenericContainer<?> container;

    @SuppressWarnings("resource") // Closed by close(); Testcontainers also reaps it.
    private PlatformTestDatabase() {
        container = new GenericContainer<>(image())
                .withEnv("POSTGRES_PASSWORD_FILE", "/run/secrets/platform_db_superuser_password")
                .withEnv("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")
                .withCopyToContainer(Transferable.of(superuserPassword, 0644), "/run/secrets/platform_db_superuser_password")
                .withCopyToContainer(Transferable.of(migratorPassword, 0644), "/run/secrets/identivyr_migrator_db_password")
                .withCopyToContainer(Transferable.of(appPassword, 0644), "/run/secrets/identivyr_app_db_password")
                .withCopyFileToContainer(
                        MountableFile.forHostPath(REPOSITORY.resolve("infra/admin-plane/platform-db/initdb/10-identivyr-platform.sh"), 0755),
                        "/docker-entrypoint-initdb.d/10-identivyr-platform.sh")
                .withExposedPorts(5432)
                // The init-time server logs this once, the real server a second time.
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\n", 2)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        container.start();
        PlatformDatabaseMigration.migrate(jdbcUrl(), migratorPassword);
    }

    /** The database shared by all test classes; started and migrated on first use. */
    public static synchronized PlatformTestDatabase shared() {
        if (shared == null) {
            shared = new PlatformTestDatabase();
        }
        return shared;
    }

    /** A new, migrated database for one test class; close it when done. */
    public static PlatformTestDatabase dedicated() {
        return new PlatformTestDatabase();
    }

    /**
     * Points the core runtime at this database, as the runtime role.
     *
     * <p>Test contexts only: the pool keeps no idle connection ({@code minimum-idle} 0) and closes an
     * idle one after 10 s (Hikari's minimum), retired by its housekeeper within about 30 s more. Spring
     * caches every test context for the JVM, and each keeps its own pool against the shared database,
     * whose runtime role has the deployed connection limit (20). Without this, connections opened
     * under load stay open in every cached context until the limit refuses the next context. The pool
     * maximum stays the runtime's (5), so concurrency tests are unchanged, and so does the role's
     * limit.
     */
    public void register(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", this::jdbcUrl);
        registry.add("spring.datasource.password", () -> appPassword);
        registry.add("spring.datasource.hikari.minimum-idle", () -> "0");
        registry.add("spring.datasource.hikari.idle-timeout", () -> "10000");
    }

    public String jdbcUrl() {
        return "jdbc:postgresql://" + container.getHost() + ":" + container.getMappedPort(5432) + "/identivyr";
    }

    public String jdbcUrl(String database) {
        return "jdbc:postgresql://" + container.getHost() + ":" + container.getMappedPort(5432) + "/" + database;
    }

    public Connection app() throws SQLException {
        return DriverManager.getConnection(jdbcUrl(), "identivyr_app", appPassword);
    }

    public Connection migrator() throws SQLException {
        return DriverManager.getConnection(jdbcUrl(), "identivyr_migrator", migratorPassword);
    }

    public String appPassword() {
        return appPassword;
    }

    public String migratorPassword() {
        return migratorPassword;
    }

    public String superuserPassword() {
        return superuserPassword;
    }

    public List<String> secrets() {
        return List.of(superuserPassword, migratorPassword, appPassword);
    }

    public GenericContainer<?> container() {
        return container;
    }

    /**
     * Runs SQL as the database superuser through the Unix socket inside the container (the only way
     * the superuser can log in). Stands in for an attacker or operator with full database control.
     * Returns psql's unaligned output; fails if psql fails.
     */
    public String superuser(String sql) {
        try {
            var result = container.execInContainer(ExecConfig.builder()
                    .user("postgres")
                    .command(new String[] {"psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-d", "identivyr", "-tA", "-c", sql})
                    .build());
            if (result.getExitCode() != 0) {
                throw new IllegalStateException("psql failed: " + result.getStderr());
            }
            return result.getStdout().strip();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** Empties the ledger and resets its head, as the superuser with triggers bypassed. Tests only. */
    public void resetLedger() {
        superuser("SET session_replication_role = replica; "
                + "DELETE FROM identivyr.ledger_event; "
                + "UPDATE identivyr.ledger_head SET last_sequence = 0, last_hash = decode(repeat('00', 32), 'hex');");
    }

    @Override
    public void close() {
        container.stop();
    }

    private static DockerImageName image() {
        try {
            String compose = Files.readString(REPOSITORY.resolve("infra/admin-plane/compose.yaml"), StandardCharsets.UTF_8);
            var matcher = Pattern.compile("\\n  platform-db:\\r?\\n(?:    .*\\r?\\n)*?    image:\\s*(postgres:[^@\\s]+@sha256:[0-9a-f]{64})")
                    .matcher(compose);
            if (!matcher.find()) {
                throw new IllegalStateException("No digest-pinned platform-db image in compose.yaml");
            }
            return DockerImageName.parse(matcher.group(1));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String randomSecret() {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        var value = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            value.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        }
        return value.toString();
    }

    private static Path repositoryRoot() {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null && !Files.exists(directory.resolve("infra/admin-plane/compose.yaml"))) {
            directory = directory.getParent();
        }
        if (directory == null) {
            throw new IllegalStateException("Repository root (infra/admin-plane/compose.yaml) not found");
        }
        return directory;
    }
}
