package io.identivyr.app.readplane;

import io.identivyr.app.readplane.connector.hr.HrCsvConnector;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.app.readplane.connector.postgresql.PostgresqlConnector;
import io.identivyr.app.readplane.delivery.CoreDelivery;
import io.identivyr.app.readplane.delivery.ServiceTls;
import io.identivyr.connector.spi.Connector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorContractException;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DeliveryException;
import io.identivyr.connector.spi.DiscoveryRunner;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.SourceSystemKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import javax.net.ssl.SSLContext;

/**
 * The {@code discover} command: one full discovery of one connector instance, delivered to the core
 * over mutual TLS, then exit. The read plane opens no listening port for this; scheduling is left to
 * the host (M1.1).
 *
 * <p>Configuration, without secrets, from the properties file named by
 * {@code IDENTIVYR_READ_PLANE_CONFIG}:
 *
 * <pre>
 * connector.instance=hr-csv-1           connector.type=hr-csv          connector.source=hr
 * connector.setting.directory=/abs/dir  (connector settings; never credentials)
 * core.endpoint=https://127.0.0.1:18443 core.identity=spiffe://identivyr.lab/core
 * tls.keystore=/abs/read-plane.p12      tls.truststore=/abs/service-truststore.p12
 * delivery.batch-size=500  delivery.timeout=PT30S  discovery.timeout=PT10M   (optional)
 * </pre>
 *
 * <p>The key store and trust store passwords are files {@value #KEYSTORE_PASSWORD} and
 * {@value #TRUSTSTORE_PASSWORD} in {@code IDENTIVYR_READ_PLANE_SECRETS_DIR}, never arguments or
 * environment values. The {@code kubernetes} connector reads its short-lived service-account token
 * from the file {@value #KUBERNETES_TOKEN} in the same directory, at the point of use; its settings
 * are {@code api-server}, {@code ca-file}, {@code namespaces} and optionally {@code cluster-uid},
 * {@code page-size}, {@code max-items} and {@code request-timeout}. The {@code postgresql} connector
 * authenticates with the client certificate {@code postgresql_client.pem} and its key
 * {@code postgresql_client.pk8} in the same directory (M1.3); its settings are {@code host},
 * {@code port}, {@code user}, {@code ca-file}, {@code databases}, {@code schemas} and optionally
 * {@code system-identifier}, {@code max-objects}, {@code connect-timeout} and {@code statement-timeout}.
 * The {@code active-directory} connector binds over LDAPS with the password in the file
 * {@code active_directory_password} in the same directory (M1.3); its settings are {@code host},
 * {@code port}, {@code user}, {@code ca-file}, {@code base-dns} and optionally {@code domain-sid},
 * {@code max-objects}, {@code page-size}, {@code member-range}, {@code max-lookups},
 * {@code connect-timeout} and {@code timeout}.
 *
 * <p>Exit status: 0 complete, 3 partial, 4 failed (published or recorded as such by the core), 5
 * delivery failed (nothing is published at the core: the run stays open, unless the core closed it
 * {@code REJECTED} for its source identity), 6 connector contract violation
 * (not published), 2 configuration error.
 */
public final class DiscoverCommand {

    static final String KEYSTORE_PASSWORD = "service_keystore_password";
    static final String TRUSTSTORE_PASSWORD = "service_truststore_password";
    /** The Kubernetes connector's short-lived service-account token, minted per run (never a setting). */
    static final String KUBERNETES_TOKEN = "kubernetes_token";
    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-read-plane";

    private DiscoverCommand() {
    }

    public static int run(Map<String, String> environment, PrintStream out, PrintStream err) {
        Properties config;
        Path secrets = Path.of(environment.getOrDefault("IDENTIVYR_READ_PLANE_SECRETS_DIR", DEFAULT_SECRETS_DIR));
        Connector connector;
        ConnectorInstanceId instance;
        SourceSystemKey source;
        CoreDelivery delivery;
        DiscoveryRunner runner;
        try {
            String configPath = environment.get("IDENTIVYR_READ_PLANE_CONFIG");
            if (configPath == null) {
                throw new IllegalArgumentException("IDENTIVYR_READ_PLANE_CONFIG is not set");
            }
            config = load(Path.of(configPath));
            instance = new ConnectorInstanceId(required(config, "connector.instance"));
            source = new SourceSystemKey(required(config, "connector.source"));
            Map<String, String> settings = new LinkedHashMap<>();
            for (String name : config.stringPropertyNames()) {
                if (name.startsWith("connector.setting.")) {
                    settings.put(name.substring("connector.setting.".length()), config.getProperty(name));
                }
            }
            ConnectorConfiguration configuration = new ConnectorConfiguration(instance, source, settings);
            String type = required(config, "connector.type");
            connector = switch (type) {
                case HrCsvConnector.TYPE -> new HrCsvConnector(configuration, Clock.systemUTC());
                case KubernetesConnector.TYPE -> new KubernetesConnector(configuration, Clock.systemUTC(),
                        KubernetesConnector.https(configuration, secrets.resolve(KUBERNETES_TOKEN)));
                case PostgresqlConnector.TYPE -> new PostgresqlConnector(configuration, Clock.systemUTC(),
                        PostgresqlConnector.tls(configuration, secrets.toAbsolutePath().resolve(PostgresqlConnector.CLIENT_CERTIFICATE),
                                secrets.toAbsolutePath().resolve(PostgresqlConnector.CLIENT_KEY)));
                case ActiveDirectoryConnector.TYPE -> new ActiveDirectoryConnector(configuration, Clock.systemUTC(),
                        JndiDirectory.factory(configuration, secrets.toAbsolutePath().resolve(JndiDirectory.PASSWORD_FILE)));
                default -> throw new IllegalArgumentException("unknown connector type (provided: " + HrCsvConnector.TYPE
                        + ", " + KubernetesConnector.TYPE + ", " + PostgresqlConnector.TYPE + ", " + ActiveDirectoryConnector.TYPE + ")");
            };
            SSLContext tls = ServiceTls.clientContext(Path.of(required(config, "tls.keystore")), secret(secrets, KEYSTORE_PASSWORD),
                    Path.of(required(config, "tls.truststore")), secret(secrets, TRUSTSTORE_PASSWORD),
                    required(config, "core.identity"));
            Duration deliveryTimeout = Duration.parse(config.getProperty("delivery.timeout", "PT30S"));
            delivery = new CoreDelivery(URI.create(required(config, "core.endpoint")), tls, deliveryTimeout, Duration.ofSeconds(1));
            runner = new DiscoveryRunner(Clock.systemUTC(), Integer.parseInt(config.getProperty("delivery.batch-size", "500")),
                    Duration.parse(config.getProperty("discovery.timeout", "PT10M")));
        } catch (IllegalArgumentException | IOException | GeneralSecurityException | ConnectorException e) {
            err.println("discover: configuration error: " + (e instanceof ConnectorException c ? c.code() : e.getMessage()));
            return 2;
        }
        var health = connector.health();
        out.println("discover: " + instance + " (" + connector.descriptor().type() + " " + connector.descriptor().version()
                + ") observing " + source + ", health " + health.status() + health.problem().map(p -> " (" + p + ")").orElse(""));
        try {
            RunCompletion completion = runner.runFull(connector, instance, source, delivery);
            out.println("discover: run " + completion.run() + " " + completion.outcome() + ", consistency "
                    + completion.consistency() + ", " + completion.batchCount() + " batch(es), " + completion.objectCount()
                    + " object(s), " + completion.relationshipCount() + " relationship(s), " + completion.problems().size()
                    + " problem(s)");
            for (Coverage c : completion.coverage()) {
                out.println("discover:   coverage " + c.partition() + " " + c.type().value() + " " + c.status() + " "
                        + c.consistency() + " observed " + c.observed() + " rejected " + c.rejected());
            }
            completion.problems().forEach(p -> out.println("discover:   problem " + p.errorClass() + " " + p.code()
                    + p.locator().map(l -> " at " + l).orElse("") + (p.occurrences() > 1 ? " x" + p.occurrences() : "")));
            return switch (completion.outcome()) {
                case COMPLETE -> 0;
                case PARTIAL -> 3;
                case FAILED -> 4;
            };
        } catch (DeliveryException e) {
            err.println("discover: delivery failed: " + e.code() + "; nothing is published at the core (the run stays open unless the core closed it REJECTED)");
            return 5;
        } catch (ConnectorContractException e) {
            err.println("discover: connector contract violation in run " + e.run() + "; the run is not published");
            return 6;
        }
    }

    private static Properties load(Path path) throws IOException {
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(path)) {
            properties.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
        }
        return properties;
    }

    private static String required(Properties config, String name) {
        String value = config.getProperty(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("missing configuration property " + name);
        }
        return value.strip();
    }

    private static char[] secret(Path directory, String name) throws IOException {
        Path file = directory.resolve(name);
        String value;
        try {
            value = Files.readString(file, StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            throw new IOException("cannot read the secret file " + name + " in IDENTIVYR_READ_PLANE_SECRETS_DIR");
        }
        if (value.isEmpty()) {
            throw new IOException("the secret file " + name + " is empty");
        }
        return value.toCharArray();
    }
}
