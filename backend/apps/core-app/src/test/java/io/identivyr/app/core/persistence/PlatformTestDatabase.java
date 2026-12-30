package io.identivyr.app.core.persistence;

import io.identivyr.testsupport.PostgresTestImage;
import io.identivyr.testsupport.TestDatabaseCertificate;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.testcontainers.containers.ExecConfig;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * A real platform database for integration tests (ADR-035): the image of {@code platform-db}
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
    public static final TestDatabaseCertificate CERTIFICATE = TestDatabaseCertificate.shared();
    private static final SecureRandom RANDOM = new SecureRandom();
    /** The keys that name viewed objects in the ledger: one, new for each run. */
    public static final Path VIEWED_OBJECT_KEYS = viewedObjectKeys();
    private static PlatformTestDatabase shared;

    private final String superuserPassword = randomSecret();
    private final String migratorPassword = randomSecret();
    private final String appPassword = randomSecret();
    private final GenericContainer<?> container;

    @SuppressWarnings("resource") // Closed by close(); Testcontainers also reaps it.
    private PlatformTestDatabase(String version) {
        container = new GenericContainer<>(image())
                .withEnv("POSTGRES_PASSWORD_FILE", "/run/secrets/platform_db_superuser_password")
                .withEnv("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")
                .withCopyToContainer(Transferable.of(superuserPassword, 0644), "/run/secrets/platform_db_superuser_password")
                .withCopyToContainer(Transferable.of(migratorPassword, 0644), "/run/secrets/identivyr_migrator_db_password")
                .withCopyToContainer(Transferable.of(appPassword, 0644), "/run/secrets/identivyr_app_db_password")
                .withCopyToContainer(Transferable.of(CERTIFICATE.certificate(), 0644), "/run/secrets/database_server_certificate")
                .withCopyToContainer(Transferable.of(CERTIFICATE.key(), 0644), "/run/secrets/database_server_key")
                .withCopyFileToContainer(
                        MountableFile.forHostPath(REPOSITORY.resolve("infra/admin-plane/platform-db/initdb/10-identivyr-platform.sh"), 0755),
                        "/docker-entrypoint-initdb.d/10-identivyr-platform.sh")
                .withExposedPorts(5432)
                // The init-time server logs this once, the real server a second time.
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\n", 2)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        container.start();
        if (version == null) {
            migrate();
        } else {
            migrateTo(version);
        }
    }

    /** Applies every pending migration, with the code of the {@code migrate} command. */
    public MigrateResult migrate() {
        return PlatformDatabaseMigration.migrate(jdbcUrl(), migratorPassword, CERTIFICATE.file());
    }

    /** The configuration of {@link PlatformDatabaseMigration}, which has no target of its own, up to an older version. */
    public MigrateResult migrateTo(String version) {
        return Flyway.configure().dataSource(jdbcUrl(), PlatformDatabaseMigration.MIGRATION_ROLE, migratorPassword)
                .schemas(PlatformDatabaseMigration.SCHEMA).defaultSchema(PlatformDatabaseMigration.SCHEMA).createSchemas(false)
                .initSql("SET ROLE " + PlatformDatabaseMigration.OWNER_ROLE).locations(PlatformDatabaseMigration.LOCATION)
                .target(version).load().migrate();
    }

    /**
     * Replaces the observation rows with those of a newer database, without the columns this one does not have:
     * what an earlier release would hold after the same history, which the current code can no longer write there.
     */
    public void copyObservationsFrom(PlatformTestDatabase newer) {
        String inherited = "SELECT string_agg(quote_ident(attname), ',' ORDER BY attnum) FROM pg_attribute WHERE attnum > 0"
                + " AND NOT attisdropped AND attgenerated = '' AND attrelid = 'identivyr.%s'::regclass";
        try {
            Path file = Files.createTempFile("identivyr-copy", ".tsv");
            try {
                for (String table : List.of("observation_run", "observation_batch", "observation_coverage", "observation_problem",
                        "object_observation", "relationship_observation", "source_object", "source_object_version",
                        "source_relationship")) {
                    String columns = superuser(inherited.formatted(table));
                    newer.superuser("COPY (SELECT " + columns + " FROM identivyr." + table + ") TO '/tmp/copy.tsv'");
                    newer.container.copyFileFromContainer("/tmp/copy.tsv", file.toString());
                    container.copyFileToContainer(MountableFile.forHostPath(file, 0644), "/tmp/copy.tsv");
                    superuser("SET session_replication_role = replica; DELETE FROM identivyr." + table + "; COPY identivyr." + table
                            + " (" + columns + ") FROM '/tmp/copy.tsv'");
                }
                // The generated ids continue after the copied ones, as they would have.
                superuser("SELECT setval(pg_get_serial_sequence('identivyr.source_object', 'object_id'),"
                        + " (SELECT coalesce(max(object_id), 1) FROM identivyr.source_object)),"
                        + " setval(pg_get_serial_sequence('identivyr.source_relationship', 'relationship_id'),"
                        + " (SELECT coalesce(max(relationship_id), 1) FROM identivyr.source_relationship))");
            } finally {
                Files.delete(file);
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The database shared by all test classes; started and migrated on first use. */
    public static synchronized PlatformTestDatabase shared() {
        if (shared == null) {
            shared = new PlatformTestDatabase(null);
        }
        return shared;
    }

    /** A new, migrated database for one test class; close it when done. */
    public static PlatformTestDatabase dedicated() {
        return new PlatformTestDatabase(null);
    }

    /** A new database as an earlier release left it, for the tests of an upgrade; close it when done. */
    public static PlatformTestDatabase atVersion(String version) {
        return new PlatformTestDatabase(version);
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
        registry.add("spring.datasource.hikari.data-source-properties.sslrootcert", () -> CERTIFICATE.file().toString());
        registry.add("spring.datasource.hikari.minimum-idle", () -> "0");
        registry.add("spring.datasource.hikari.idle-timeout", () -> "10000");
        registry.add("identivyr.viewed-objects.keys-file", VIEWED_OBJECT_KEYS::toString);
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

    /** The image compose.yaml gives {@code platform-db}; it must be the one built from the repository. */
    private static DockerImageName image() {
        String image = PostgresTestImage.build(REPOSITORY);
        try {
            String compose = Files.readString(REPOSITORY.resolve("infra/admin-plane/compose.yaml"), StandardCharsets.UTF_8);
            var matcher = Pattern.compile("\\n  platform-db:\\r?\\n(?:    .*\\r?\\n)*?    image:\\s*(\\S+)").matcher(compose);
            if (!matcher.find() || !matcher.group(1).equals(image)) {
                throw new IllegalStateException("platform-db in compose.yaml does not use " + image);
            }
            return DockerImageName.parse(image);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Path viewedObjectKeys() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        try {
            Path file = Files.createTempFile("identivyr-viewed-object-keys", "");
            file.toFile().deleteOnExit();
            return Files.writeString(file, HexFormat.of().formatHex(key) + "\n");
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
