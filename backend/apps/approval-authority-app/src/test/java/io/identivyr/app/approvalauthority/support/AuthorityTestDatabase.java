package io.identivyr.app.approvalauthority.support;

import io.identivyr.app.approvalauthority.persistence.AuthorityDatabaseMigration;
import io.identivyr.testsupport.PostgresTestImage;
import io.identivyr.testsupport.TestDatabaseCertificate;
import java.io.IOException;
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
import org.testcontainers.containers.ExecConfig;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * The authority's real database: the image and the init script of {@code approval-db} in {@code infra/admin-plane}, with
 * the migrations applied by the code of the {@code migrate} command. One server for all tests of the JVM; passwords are
 * random and exist in memory and in the container only. Docker is required.
 */
public final class AuthorityTestDatabase {

    public static final TestDatabaseCertificate CERTIFICATE = TestDatabaseCertificate.shared();
    private static AuthorityTestDatabase shared;

    private final String superuserPassword = secret();
    private final String migratorPassword = secret();
    private final String appPassword = secret();
    private final GenericContainer<?> container;

    @SuppressWarnings("resource") // Testcontainers reaps it.
    private AuthorityTestDatabase() {
        container = new GenericContainer<>(image())
                .withEnv("POSTGRES_PASSWORD_FILE", "/run/secrets/approval_db_superuser_password")
                .withEnv("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")
                .withCopyToContainer(Transferable.of(superuserPassword, 0644), "/run/secrets/approval_db_superuser_password")
                .withCopyToContainer(Transferable.of(migratorPassword, 0644), "/run/secrets/approval_migrator_db_password")
                .withCopyToContainer(Transferable.of(appPassword, 0644), "/run/secrets/approval_app_db_password")
                .withCopyToContainer(Transferable.of(CERTIFICATE.certificate(), 0644), "/run/secrets/database_server_certificate")
                .withCopyToContainer(Transferable.of(CERTIFICATE.key(), 0644), "/run/secrets/database_server_key")
                .withCopyFileToContainer(MountableFile.forHostPath(
                        repository().resolve("infra/admin-plane/approval-db/initdb/10-approval-authority.sh"), 0755),
                        "/docker-entrypoint-initdb.d/10-approval-authority.sh")
                .withExposedPorts(5432)
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\n", 2)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        container.start();
        AuthorityDatabaseMigration.migrate(url(), migratorPassword, CERTIFICATE.file());
    }

    public static synchronized AuthorityTestDatabase shared() {
        if (shared == null) {
            shared = new AuthorityTestDatabase();
        }
        return shared;
    }

    public void register(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", this::url);
        registry.add("spring.datasource.password", () -> appPassword);
        registry.add("spring.datasource.hikari.data-source-properties.sslrootcert", () -> CERTIFICATE.file().toString());
        registry.add("spring.datasource.hikari.minimum-idle", () -> "0");
    }

    public String url() {
        return "jdbc:postgresql://" + container.getHost() + ":" + container.getMappedPort(5432) + "/approval";
    }

    public Connection app() throws SQLException {
        return DriverManager.getConnection(url(), "approval_app", appPassword);
    }

    public String appPassword() {
        return appPassword;
    }

    public String migratorPassword() {
        return migratorPassword;
    }

    public List<String> secrets() {
        return List.of(superuserPassword, migratorPassword, appPassword);
    }

    /** SQL as the superuser, through the socket inside the container: whoever controls the server. */
    public String superuser(String sql) {
        try {
            var result = container.execInContainer(ExecConfig.builder().user("postgres").command(new String[] {
                "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-d", "approval", "-qtA", "-c", sql}).build());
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

    /** Empties everything, bypassing the triggers. */
    public void reset() {
        superuser("SET session_replication_role = replica; SET search_path = approval; DELETE FROM attempt; DELETE FROM decision; "
                + "DELETE FROM operation; DELETE FROM core_checkpoint; UPDATE control SET halted = false; DELETE FROM ledger_event; "
                + "UPDATE ledger_head SET last_sequence = 0, last_hash = decode(repeat('00', 32), 'hex')");
    }

    /** The repository root, where the deployed configuration is. */
    public static Path repository() {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null && !Files.exists(directory.resolve("infra/admin-plane/compose.yaml"))) {
            directory = directory.getParent();
        }
        if (directory == null) {
            throw new IllegalStateException("repository root not found");
        }
        return directory;
    }

    /** An image pinned in the admin plane's Compose file. */
    public static DockerImageName pinned(String name) {
        try {
            var image = Pattern.compile("image:\\s*(" + Pattern.quote(name) + ":[^@\\s]+@sha256:[0-9a-f]{64})")
                    .matcher(Files.readString(repository().resolve("infra/admin-plane/compose.yaml")));
            if (!image.find()) {
                throw new IllegalStateException("no digest-pinned " + name + " in compose.yaml");
            }
            return DockerImageName.parse(image.group(1));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static DockerImageName image() {
        return DockerImageName.parse(PostgresTestImage.build(repository()));
    }

    public static String secret() {
        byte[] value = new byte[16];
        new SecureRandom().nextBytes(value);
        return HexFormat.of().formatHex(value);
    }
}
