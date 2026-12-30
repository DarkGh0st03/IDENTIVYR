package io.identivyr.app.readplane;

import io.identivyr.app.readplane.connector.hr.HrCsvConnector;
import io.identivyr.app.readplane.connector.keycloak.KeycloakConnector;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector;
import io.identivyr.app.readplane.connector.midpoint.MidpointConnector;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.app.readplane.connector.postgresql.PostgresqlConnector;
import io.identivyr.app.readplane.delivery.CoreDelivery;
import io.identivyr.connector.spi.Connector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorContractException;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.Delivery;
import io.identivyr.connector.spi.DeliveryException;
import io.identivyr.connector.spi.DiscoveryRunner;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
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
import java.util.Set;
import java.util.TreeSet;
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
 * delivery.completion-timeout=PT10M  (optional; how long to wait for the core to publish, at most PT1H)
 * </pre>
 *
 * <p>The key store and trust store passwords are files {@value #KEYSTORE_PASSWORD} and
 * {@value #TRUSTSTORE_PASSWORD} in {@code IDENTIVYR_READ_PLANE_SECRETS_DIR}, never arguments or
 * environment values. The {@code kubernetes} connector reads its short-lived service-account token
 * from the file {@value #KUBERNETES_TOKEN} in the same directory, at the point of use; its settings
 * are {@code api-server}, {@code ca-file}, {@code namespaces} and optionally {@code cluster-uid},
 * {@code page-size}, {@code max-items}, {@code request-timeout} and {@code workloads}. The {@code postgresql} connector
 * authenticates with the client certificate {@code postgresql_client.pem} and its key
 * {@code postgresql_client.pk8} in the same directory (M1.3); its settings are {@code host},
 * {@code port}, {@code user}, {@code ca-file}, {@code databases}, {@code schemas} and optionally
 * {@code system-identifier}, {@code max-objects}, {@code connect-timeout} and {@code statement-timeout}.
 * The {@code active-directory} connector binds over LDAPS with the password in the file
 * {@code active_directory_password} in the same directory (M1.3); its settings are {@code host},
 * {@code port}, {@code user}, {@code ca-file}, {@code base-dns} and optionally {@code domain-sid},
 * {@code max-objects}, {@code page-size}, {@code member-range}, {@code max-lookups},
 * {@code connect-timeout}, {@code timeout} and {@code collect-account-dates}.
 * The {@code keycloak} connector signs in with the client secret in the file
 * {@code keycloak_client_secret} in the same directory (ADR-061); its settings are {@code server}, {@code realm},
 * {@code client-id}, {@code ca-file} and optionally {@code read-trusts}, {@code read-accounts} and {@code read-clients}
 * ({@code false} unless set), {@code realm-identity}, {@code page-size}, {@code max-observations}, {@code max-requests} and {@code request-timeout}.
 * The {@code midpoint} connector signs in with the
 * password in the file {@code midpoint_password} in the same directory (ADR-063); its settings are {@code server}, {@code user},
 * {@code ca-file}, {@code directory-resource} and optionally {@code instance-identity}, {@code page-size}, {@code max-observations},
 * {@code max-requests} and {@code request-timeout}.
 *
 * <p>Exit status: 0 complete, 3 partial, 4 failed (published or recorded as such by the core), 5
 * delivery failed or refused (the core confirmed no publication), 6 connector contract violation
 * (not published), 7 the core received the whole run and had not decided it when the wait ended (it is
 * published or rejected later, without this command; ADR-047), 2 configuration error. Only 0 and 3 mean that
 * the core confirmed the publication.
 *
 * <p>A property that this command or the connector type does not read is a configuration error, before the
 * source or the core is contacted: a misspelt {@code cluster-uid}, {@code system-identifier},
 * {@code domain-sid}, {@code realm-identity} or {@code instance-identity} would otherwise leave the identity of the source to the core's
 * check alone, and nobody would know.
 */
public final class DiscoverCommand {

    static final String KEYSTORE_PASSWORD = "service_keystore_password";
    static final String TRUSTSTORE_PASSWORD = "service_truststore_password";
    /** The Kubernetes connector's short-lived service-account token, minted per run (never a setting). */
    static final String KUBERNETES_TOKEN = "kubernetes_token";
    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-read-plane";

    private static final String SETTING = "connector.setting.";
    /** Every property of the file that this command reads, beside the settings of the connector. */
    private static final Set<String> PROPERTIES = Set.of("connector.instance", "connector.type", "connector.source",
            "core.endpoint", "core.identity", "tls.keystore", "tls.truststore",
            "delivery.batch-size", "delivery.timeout", "delivery.completion-timeout", "discovery.timeout");
    /** Every setting that each connector type reads. */
    private static final Map<String, Set<String>> SETTINGS = Map.of(
            HrCsvConnector.TYPE, Set.of("directory"),
            KubernetesConnector.TYPE, Set.of("api-server", "ca-file", "namespaces", "workloads", "cluster-uid", "page-size", "max-items",
                    "request-timeout"),
            PostgresqlConnector.TYPE, Set.of("host", "port", "user", "ca-file", "databases", "schemas", "system-identifier",
                    "max-objects", "connect-timeout", "statement-timeout"),
            ActiveDirectoryConnector.TYPE, Set.of("host", "port", "user", "ca-file", "base-dns", "domain-sid", "max-objects",
                    "page-size", "member-range", "max-lookups", "connect-timeout", "timeout", "collect-account-dates"),
            KeycloakConnector.TYPE, Set.of("server", "realm", "client-id", "ca-file", "read-trusts", "read-accounts", "read-clients", "realm-identity",
                    "page-size", "max-observations", "max-requests", "request-timeout"),
            MidpointConnector.TYPE, Set.of("server", "user", "ca-file", "directory-resource", "instance-identity", "page-size",
                    "max-observations", "max-requests", "request-timeout"));

    private DiscoverCommand() {
    }

    public static int run(Map<String, String> environment, PrintStream out, PrintStream err) {
        return CommandEvent.record(DiscoverCommand.class, "identivyr-read-plane", "discover", WhenStopped.SAY_SO, err,
                event -> run(environment, out, err, event));
    }

    private static int run(Map<String, String> environment, PrintStream out, PrintStream err, CommandEvent event) {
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
                if (name.startsWith(SETTING)) {
                    settings.put(name.substring(SETTING.length()), config.getProperty(name));
                }
            }
            ConnectorConfiguration configuration = new ConnectorConfiguration(instance, source, settings);
            String type = required(config, "connector.type");
            refuseUnknown(config, type);
            if (SETTINGS.containsKey(type)) {
                event.connector(type);
            }
            connector = switch (type) {
                case HrCsvConnector.TYPE -> new HrCsvConnector(configuration, Clock.systemUTC());
                case KubernetesConnector.TYPE -> new KubernetesConnector(configuration, Clock.systemUTC(),
                        KubernetesConnector.https(configuration, secrets.resolve(KUBERNETES_TOKEN)));
                case PostgresqlConnector.TYPE -> new PostgresqlConnector(configuration, Clock.systemUTC(),
                        PostgresqlConnector.tls(configuration, secrets.toAbsolutePath().resolve(PostgresqlConnector.CLIENT_CERTIFICATE),
                                secrets.toAbsolutePath().resolve(PostgresqlConnector.CLIENT_KEY)));
                case ActiveDirectoryConnector.TYPE -> new ActiveDirectoryConnector(configuration, Clock.systemUTC(),
                        JndiDirectory.factory(configuration, secrets.toAbsolutePath().resolve(JndiDirectory.PASSWORD_FILE)));
                case KeycloakConnector.TYPE -> KeycloakConnector.https(configuration, Clock.systemUTC(),
                        secrets.toAbsolutePath().resolve(KeycloakConnector.SECRET_FILE));
                case MidpointConnector.TYPE -> MidpointConnector.https(configuration, Clock.systemUTC(),
                        secrets.toAbsolutePath().resolve(MidpointConnector.PASSWORD_FILE));
                default -> throw new IllegalArgumentException("unknown connector type (provided: " + HrCsvConnector.TYPE
                        + ", " + KubernetesConnector.TYPE + ", " + PostgresqlConnector.TYPE + ", " + ActiveDirectoryConnector.TYPE
                        + ", " + KeycloakConnector.TYPE + ", " + MidpointConnector.TYPE + ")");
            };
            SSLContext tls = ServiceTls.clientContext(Path.of(required(config, "tls.keystore")), secret(secrets, KEYSTORE_PASSWORD),
                    Path.of(required(config, "tls.truststore")), secret(secrets, TRUSTSTORE_PASSWORD),
                    required(config, "core.identity"));
            Duration deliveryTimeout = Duration.parse(config.getProperty("delivery.timeout", "PT30S"));
            delivery = new CoreDelivery(URI.create(required(config, "core.endpoint")), tls, deliveryTimeout, Duration.ofSeconds(1),
                    CoreDelivery.CompletionWait.upTo(Duration.parse(config.getProperty("delivery.completion-timeout", "PT10M"))));
            runner = new DiscoveryRunner(Clock.systemUTC(), Integer.parseInt(config.getProperty("delivery.batch-size", "500")),
                    Duration.parse(config.getProperty("discovery.timeout", "PT10M")));
        } catch (IllegalArgumentException | IOException | GeneralSecurityException | ConnectorException e) {
            err.println("discover: configuration error: " + (e instanceof ConnectorException c ? c.code() : e.getMessage()));
            event.failed(e).reason(e instanceof ConnectorException c ? c.code() : "configuration-error");
            return 2;
        }
        var health = connector.health();
        out.println("discover: " + instance + " (" + connector.descriptor().type() + " " + connector.descriptor().version()
                + ") observing " + source + ", health " + health.status() + health.problem().map(p -> " (" + p + ")").orElse(""));
        LastCompletion sent = new LastCompletion(delivery, event);
        try {
            RunCompletion completion = runner.runFull(connector, instance, source, sent);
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
            event.reason(e.code());
            if (e.code().equals("delivery.completion-pending")) {
                event.unknown();
                err.println("discover: " + e.code() + ": the core received the run and has not published it yet; it decides without this command");
                return 7;
            }
            if (sent.completion != null && sent.completion.outcome() == RunOutcome.FAILED) {
                // A run that read nothing names no source: a core that expects one refuses it for that, not for the cause.
                sent.completion.problems().forEach(p -> err.println("discover: the source could not be read: " + p.errorClass() + " " + p.code()));
            }
            err.println("discover: delivery failed: " + e.code() + "; the core confirmed no publication");
            return 5;
        } catch (ConnectorContractException e) {
            event.run(e.run().value()).reason("connector-contract-violation");
            err.println("discover: connector contract violation in run " + e.run() + "; the run is not published");
            return 6;
        }
    }

    /** The delivery, and the completion last handed to it: what the source said is known also when the core refuses the run. */
    private static final class LastCompletion implements Delivery {

        private final Delivery delivery;
        private final CommandEvent event;
        private RunCompletion completion;

        LastCompletion(Delivery delivery, CommandEvent event) {
            this.delivery = delivery;
            this.event = event;
        }

        @Override
        public void start(RunStart start) throws DeliveryException {
            event.run(start.run().value());
            delivery.start(start);
        }

        @Override
        public void batch(ObservationBatch batch) throws DeliveryException {
            delivery.batch(batch);
        }

        @Override
        public void complete(RunCompletion last) throws DeliveryException {
            completion = last;
            event.outcome(last.outcome()).count("batches", last.batchCount()).count("objects", last.objectCount())
                    .count("relationships", last.relationshipCount()).count("problems", last.problems().size());
            if (last.outcome() == RunOutcome.FAILED && !last.problems().isEmpty()) {
                event.reason(last.problems().getFirst().code());
            }
            delivery.complete(last);
        }
    }

    private static void refuseUnknown(Properties config, String type) {
        Set<String> settings = SETTINGS.get(type);
        if (settings == null) {
            return; // an unknown type has its own error
        }
        for (String name : new TreeSet<>(config.stringPropertyNames())) {
            boolean known = name.startsWith(SETTING) ? settings.contains(name.substring(SETTING.length())) : PROPERTIES.contains(name);
            if (!known) {
                throw new IllegalArgumentException("unknown configuration property " + name + " (the settings of a " + type
                        + " connector are " + SETTING + new TreeSet<>(settings) + ")");
            }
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
