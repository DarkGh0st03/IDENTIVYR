package io.identivyr.app.executor;

import io.identivyr.app.executor.ledger.ExecutorDatabase;
import io.identivyr.testsupport.PostgresTestImage;
import io.identivyr.testsupport.TestDatabaseCertificate;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.testcontainers.containers.ExecConfig;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * The executor's database as deployed: the image of the lab's databases, the init script of {@code executor-db} and
 * the migrations. One for the whole JVM; {@link #clear} empties it between tests.
 */
final class ExecutorTestDatabase {

    static final Path REPOSITORY = repositoryRoot();
    static final TestDatabaseCertificate CERTIFICATE = TestDatabaseCertificate.shared();
    private static ExecutorTestDatabase shared;

    private final String migratorPassword = UUID.randomUUID().toString().replace("-", "");
    final String password = UUID.randomUUID().toString().replace("-", "");
    private final GenericContainer<?> container;

    @SuppressWarnings("resource") // Reaped by Testcontainers.
    private ExecutorTestDatabase() {
        container = new GenericContainer<>(DockerImageName.parse(PostgresTestImage.build(REPOSITORY)))
                .withEnv("POSTGRES_PASSWORD_FILE", "/run/secrets/superuser_password")
                .withEnv("POSTGRES_INITDB_ARGS", "--auth-host=scram-sha-256")
                .withCopyToContainer(Transferable.of(UUID.randomUUID().toString(), 0644), "/run/secrets/superuser_password")
                .withCopyToContainer(Transferable.of(migratorPassword, 0644), "/run/secrets/executor_migrator_db_password")
                .withCopyToContainer(Transferable.of(password, 0644), "/run/secrets/executor_db_password")
                .withCopyToContainer(Transferable.of(CERTIFICATE.certificate(), 0644), "/run/secrets/database_server_certificate")
                .withCopyToContainer(Transferable.of(CERTIFICATE.key(), 0644), "/run/secrets/database_server_key")
                .withCopyFileToContainer(MountableFile.forHostPath(
                        REPOSITORY.resolve("infra/admin-plane/executor-db/initdb/10-identivyr-executor.sh"), 0755),
                        "/docker-entrypoint-initdb.d/10-identivyr-executor.sh")
                .withExposedPorts(5432)
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\n", 2)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        container.start();
        ExecutorDatabase.migrate(url(), migratorPassword, CERTIFICATE.file());
    }

    static synchronized ExecutorTestDatabase shared() {
        if (shared == null) {
            shared = new ExecutorTestDatabase();
        }
        return shared;
    }

    String url() {
        return "jdbc:postgresql://" + container.getHost() + ":" + container.getMappedPort(5432) + "/identivyr_executor";
    }

    Connection connect(String role, String secret) throws SQLException {
        return DriverManager.getConnection(url(), role, secret);
    }

    void pause() {
        container.getDockerClient().pauseContainerCmd(container.getContainerId()).exec();
    }

    void resume() {
        container.getDockerClient().unpauseContainerCmd(container.getContainerId()).exec();
    }

    void clear() {
        superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_executor'");
        superuser("TRUNCATE executor.attempt_history, executor.attempt, executor.operation");
    }

    /** The recorded states of every attempt of the operation, attempts in order: {@code "CLAIMED APPLYING APPLIED"}. */
    List<String> history(UUID operationId) {
        String rows = superuser("SELECT string_agg(h.state, ' ' ORDER BY h.entry) FROM executor.attempt_history h"
                + " JOIN executor.attempt a USING (grant_id) WHERE a.operation_id = '" + operationId + "' GROUP BY a.ordinal ORDER BY a.ordinal");
        return rows.isEmpty() ? List.of() : List.of(rows.split("\n"));
    }

    /** SQL as the superuser, through the socket inside the container. */
    String superuser(String sql) {
        try {
            var result = container.execInContainer(ExecConfig.builder().user("postgres").command(new String[] {"psql",
                "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-d", "identivyr_executor", "-tA", "-c", sql}).build());
            if (result.getExitCode() != 0) {
                throw new IllegalStateException(result.getStderr());
            }
            return result.getStdout().strip();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static Path repositoryRoot() {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null && !Files.exists(directory.resolve("infra/admin-plane/compose.yaml"))) {
            directory = directory.getParent();
        }
        if (directory == null) {
            throw new IllegalStateException("repository root not found");
        }
        return directory;
    }
}
