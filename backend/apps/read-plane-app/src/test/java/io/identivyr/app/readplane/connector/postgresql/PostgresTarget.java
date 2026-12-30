package io.identivyr.app.readplane.connector.postgresql;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.testsupport.PostgresTestImage;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.ExecConfig;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;

/**
 * A real PostgreSQL target for the connector's integration tests (M1.3): the image of
 * {@code infra/postgresql-lab/compose.yaml}, configured like the lab's target (TLS 1.3 only, a CA of
 * its own, {@code pg_hba.conf} admitting network logins only by client certificate for the test
 * identities; the superuser only through the Unix socket). Keys and passwords exist only in a
 * temporary directory and the throwaway container.
 */
final class PostgresTarget implements AutoCloseable {

    static final Path REPOSITORY = repositoryRoot();
    static final String DISCOVERY = "idv_discovery";
    static final String OVERPRIVILEGED = "idv_overprivileged";

    private final GenericContainer<?> container;
    private final Path directory;
    final Path ca;
    final Map<String, Path[]> clients = new LinkedHashMap<>();

    @SuppressWarnings("resource")
    PostgresTarget() {
        try {
            directory = Files.createTempDirectory("identivyr-pg-target");
            TestServicePki pki = TestServicePki.create(directory.resolve("pki"));
            ca = pki.caCertificate();
            Store server = pki.issue(null, Usage.SERVER);
            String[] serverPem = pem(server);
            for (String role : new String[] {DISCOVERY, OVERPRIVILEGED}) {
                Store client = pki.issueNamed(role, Usage.CLIENT);
                String[] pem = pem(client);
                Path cert = directory.resolve(role + ".pem");
                Path key = directory.resolve(role + ".pk8");
                Files.writeString(cert, pem[0], StandardCharsets.US_ASCII);
                writeOwnerOnly(key, privateKey(client));
                clients.put(role, new Path[] {cert, key});
            }
            String hba = "local all postgres peer\n"
                    + "hostssl all " + DISCOVERY + " all cert\n"
                    + "hostssl all " + OVERPRIVILEGED + " all cert\n";
            container = new GenericContainer<>(image())
                    .withEnv("POSTGRES_PASSWORD_FILE", "/var/lib/postgresql/superuser_password")
                    .withCopyToContainer(Transferable.of(serverPem[0], 0644), "/etc/idv/server.pem")
                    .withCopyToContainer(Transferable.of(serverPem[1], 0600), "/run/idv/server.key")
                    .withCopyToContainer(Transferable.of(Files.readString(ca), 0644), "/etc/idv/ca.pem")
                    .withCopyToContainer(Transferable.of(hba, 0644), "/etc/idv/pg_hba.conf")
                    .withCopyToContainer(Transferable.of(Long.toHexString(new java.security.SecureRandom().nextLong()), 0600),
                            "/run/idv/superuser_password")
                    .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint("sh", "-c"))
                    .withCommand(new String[] {"install -o postgres -g postgres -m 600 /run/idv/server.key /var/lib/postgresql/server.key"
                            + " && install -o postgres -g postgres -m 600 /run/idv/superuser_password /var/lib/postgresql/superuser_password"
                            + " && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_min_protocol_version=TLSv1.3"
                            + " -c ssl_cert_file=/etc/idv/server.pem -c ssl_key_file=/var/lib/postgresql/server.key"
                            + " -c ssl_ca_file=/etc/idv/ca.pem -c hba_file=/etc/idv/pg_hba.conf"})
                    .withExposedPorts(5432)
                    .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\n", 2)
                            .withStartupTimeout(Duration.ofMinutes(3)));
            container.start();
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("cannot prepare the PostgreSQL target", e);
        }
    }

    /** Runs a psql script as the superuser through the Unix socket; fails on the first error. */
    String superuser(String script) {
        try {
            container.copyFileToContainer(Transferable.of(script, 0644), "/tmp/script.sql");
            ExecResult result = container.execInContainer(ExecConfig.builder().user("postgres")
                    .command(new String[] {"psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-qtA", "-d", "postgres", "-f", "/tmp/script.sql"})
                    .build());
            if (result.getExitCode() != 0) {
                throw new IllegalStateException("psql failed: " + result.getStderr());
            }
            return result.getStdout().strip();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** Runs a shell script as root in the target's container; fails if it does. */
    String shell(String script) {
        try {
            ExecResult result = container.execInContainer("bash", "-c", script);
            if (result.getExitCode() != 0) {
                throw new IllegalStateException("the script failed: " + result.getStderr());
            }
            return result.getStdout().strip();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** The connector's settings for this target (no credentials: those are files). */
    ConnectorConfiguration configuration(String databases, String schemas, Map<String, String> extra) {
        Map<String, String> settings = new LinkedHashMap<>();
        settings.put("host", "localhost");
        settings.put("port", Integer.toString(container.getMappedPort(5432)));
        settings.put("user", DISCOVERY);
        settings.put("ca-file", ca.toAbsolutePath().toString());
        settings.put("databases", databases);
        if (schemas != null) {
            settings.put("schemas", schemas);
        }
        settings.putAll(extra);
        return new ConnectorConfiguration(new ConnectorInstanceId("pg-it"), new SourceSystemKey("finance-db"), settings);
    }

    /** The production TLS connections, as the given role (its client certificate). */
    PostgresqlConnector.Connections connections(ConnectorConfiguration configuration, String role) throws ConnectorException {
        Path[] files = clients.get(role);
        Map<String, String> settings = new LinkedHashMap<>(configuration.settings());
        settings.put("user", role);
        ConnectorConfiguration c = new ConnectorConfiguration(configuration.instance(), configuration.source(), settings);
        return PostgresqlConnector.tls(c, files[0].toAbsolutePath(), files[1].toAbsolutePath());
    }

    /** A plain connection as {@code role} that is NOT read-only: to show what the target itself refuses. */
    Connection writableConnection(String role, String database) throws SQLException {
        Path[] files = clients.get(role);
        Properties p = new Properties();
        p.setProperty("user", role);
        p.setProperty("sslmode", "verify-full");
        p.setProperty("sslrootcert", ca.toAbsolutePath().toString());
        p.setProperty("sslcert", files[0].toAbsolutePath().toString());
        p.setProperty("sslkey", files[1].toAbsolutePath().toString());
        return new org.postgresql.Driver().connect("jdbc:postgresql://localhost:" + container.getMappedPort(5432) + "/" + database, p);
    }

    /** A connection attempt with a password and no client certificate. */
    Connection passwordConnection(String role, String password, String database) throws SQLException {
        Properties p = new Properties();
        p.setProperty("user", role);
        p.setProperty("password", password);
        p.setProperty("sslmode", "verify-full");
        p.setProperty("sslrootcert", ca.toAbsolutePath().toString());
        return new org.postgresql.Driver().connect("jdbc:postgresql://localhost:" + container.getMappedPort(5432) + "/" + database, p);
    }

    @Override
    public void close() {
        container.stop();
    }

    /** Certificate PEM and PKCS #8 private key PEM of a PKCS #12 store (generated by the test PKI). */
    private static String[] pem(Store store) throws IOException, GeneralSecurityException {
        Certificate cert = load(store).getCertificate("service");
        return new String[] {pem("CERTIFICATE", cert.getEncoded()), pem("PRIVATE KEY", privateKey(store))};
    }

    /** One PEM block (RFC 7468) of the given type around DER bytes. */
    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(der) + "\n-----END " + type + "-----\n";
    }

    /**
     * Writes a key readable by its owner only: pgjdbc refuses a key file with group or world access
     * (POSIX file systems; on others the permission is not checked).
     */
    private static void writeOwnerOnly(Path file, byte[] bytes) throws IOException {
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.createFile(file, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
            Files.write(file, bytes);
        } else {
            Files.write(file, bytes);
        }
    }

    private static byte[] privateKey(Store store) throws IOException, GeneralSecurityException {
        return load(store).getKey("service", store.password()).getEncoded();
    }

    private static KeyStore load(Store store) throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            ks.load(in, store.password());
        }
        return ks;
    }

    /** The image of the lab's target; it must be the one built from the repository. */
    private static String image() throws IOException {
        String image = PostgresTestImage.build(REPOSITORY);
        String compose = Files.readString(REPOSITORY.resolve("infra/postgresql-lab/compose.yaml"));
        var matcher = Pattern.compile("\\n +image:\\s*(\\S+)").matcher(compose);
        if (!matcher.find() || !matcher.group(1).equals(image)) {
            throw new IllegalStateException("infra/postgresql-lab/compose.yaml does not use " + image);
        }
        return image;
    }

    private static Path repositoryRoot() {
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.isDirectory(dir.resolve("infra/postgresql-lab"))) {
            dir = dir.getParent();
        }
        if (dir == null) {
            throw new IllegalStateException("repository root not found");
        }
        return dir;
    }
}
