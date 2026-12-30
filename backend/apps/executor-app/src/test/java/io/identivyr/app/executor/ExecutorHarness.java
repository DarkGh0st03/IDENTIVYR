package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The executor as it is run, configuration file and secret files included, against the stand-ins of the authority and
 * the cluster and a real ledger database. {@link #execute} runs the command in this JVM, {@link #start} in a process
 * of its own that a test can kill.
 */
final class ExecutorHarness implements AutoCloseable {

    /** Keys and certificates, made once: it takes seconds. */
    static final class Pki {
        private static Pki shared;
        final TestServicePki pki;
        final Store authority;
        final Store impostor;
        final Store cluster;
        final Store executor;

        private Pki() throws IOException {
            pki = TestServicePki.create(Files.createTempDirectory("identivyr-executor-pki"));
            authority = pki.issue(FakeAuthority.IDENTITY, Usage.SERVER);
            impostor = pki.issue("spiffe://identivyr.lab/core", Usage.SERVER);
            cluster = pki.issue(null, Usage.SERVER);
            executor = pki.issue(FakeAuthority.EXECUTOR, Usage.CLIENT);
        }

        static synchronized Pki get() {
            if (shared == null) {
                try {
                    shared = new Pki();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
            return shared;
        }
    }

    /** @param output without the event, which is held to its own rules */
    record Run(int status, String output, CommandOutput event) {
    }

    final ExecutorTestDatabase database = ExecutorTestDatabase.shared();
    final FakeCluster cluster;
    final FakeAuthority authority;
    final Path directory;
    final Path haltFile;
    final Properties configuration = new Properties();
    private final Map<String, String> environment = new HashMap<>();
    private final AtomicInteger running = new AtomicInteger();
    /** Everything the executor printed, for the search for secrets. */
    final StringBuilder log = new StringBuilder();

    ExecutorHarness() throws Exception {
        this(Pki.get().authority);
    }

    ExecutorHarness(Store authorityKey) throws Exception {
        database.clear();
        Pki pki = Pki.get();
        cluster = new FakeCluster(pki.cluster);
        authority = new FakeAuthority(authorityKey, pki.pki.truststore());
        directory = Files.createTempDirectory("identivyr-executor");
        haltFile = directory.resolve("halt");
        secret(ExecutorConfiguration.KEYSTORE_PASSWORD, pki.executor.passwordText());
        secret(ExecutorConfiguration.TRUSTSTORE_PASSWORD, pki.pki.truststore().passwordText());
        secret(ExecutorConfiguration.KUBERNETES_TOKEN, FakeCluster.TOKEN);
        secret(ExecutorConfiguration.LEDGER_PASSWORD, database.password);
        secret(DatabaseChannel.CERTIFICATE_FILE, ExecutorTestDatabase.CERTIFICATE.certificate());
        set("executor.identity", FakeAuthority.EXECUTOR);
        set("executor.halt-file", haltFile.toString());
        set("executor.quiet-period", "PT2S");
        set("ledger.url", database.url());
        set("authority.endpoint", authority.endpoint().toString());
        set("authority.identity", FakeAuthority.IDENTITY);
        set("authority.key." + FakeAuthority.KEY_ID, key(FakeAuthority.KEY.getPublic()).toString());
        set("authority.timeout", "PT5S");
        set("tls.keystore", pki.executor.path().toString());
        set("tls.truststore", pki.pki.truststore().path().toString());
        kubernetes(cluster.endpoint(), pki.pki.caCertificate(), "payments,orders");
        set("kubernetes.timeout", "PT2S");
        environment.put("IDENTIVYR_EXECUTOR_CONFIG", directory.resolve("executor.properties").toString());
        environment.put("IDENTIVYR_EXECUTOR_SECRETS_DIR", directory.toString());
    }

    void kubernetes(URI server, Path ca, String namespaces) {
        set("kubernetes.api-server", server.toString());
        set("kubernetes.ca-file", ca.toString());
        set("kubernetes.namespaces", namespaces);
    }

    /** A null value removes the setting. */
    void set(String name, String value) {
        if (value == null) {
            configuration.remove(name);
        } else {
            configuration.setProperty(name, value);
        }
    }

    void secret(String name, String value) throws IOException {
        Files.writeString(directory.resolve(name), value);
    }

    Path key(PublicKey key) throws IOException {
        return Files.writeString(directory.resolve("authority-" + UUID.randomUUID() + ".pem"), "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(key.getEncoded()) + "\n-----END PUBLIC KEY-----\n");
    }

    Map<String, String> environment() throws IOException {
        store(configuration, directory.resolve("executor.properties"));
        return environment;
    }

    /** In one step: a process that was started just before may be reading the file, and would find it empty. */
    static void store(Properties configuration, Path file) throws IOException {
        Path whole = Files.createTempFile(file.getParent(), "configuration", null);
        try (var out = Files.newBufferedWriter(whole)) {
            configuration.store(out, null);
        }
        Files.move(whole, file, StandardCopyOption.ATOMIC_MOVE);
    }

    Run execute() throws IOException {
        return run((out, err) -> ExecutorCommands.execute(environment(), out, err));
    }

    Run abandon(UUID operationId) throws IOException {
        return run((out, err) -> ExecutorCommands.abandon(operationId.toString(), environment(), out, err));
    }

    private interface Command {
        int run(PrintStream out, PrintStream err) throws IOException;
    }

    private Run run(Command command) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int alone = running.incrementAndGet();
        Map<String, Long> before = states();
        int status;
        try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            status = command.run(out, out);
        }
        String printed = bytes.toString(StandardCharsets.UTF_8);
        synchronized (log) {
            log.append(printed);
        }
        CommandOutput output = CommandOutput.of(status, printed);
        // The outcome is the word that the command itself printed last, and a status without one has a reason.
        assertThat(output.get("identivyr.outcome")).isEqualTo(output.text().lines().filter(l -> l.matches("execute: [A-Z_]+"))
                .map(l -> l.substring("execute: ".length())).findFirst().orElse(null));
        assertThat(output.get("event.reason")).as(printed).isEqualTo(switch (status) {
            case ExecutorCommands.CONFIGURATION_ERROR -> "configuration-error";
            case ExecutorCommands.LEDGER_UNAVAILABLE -> "store-unavailable";
            case 1 -> output.get("event.action").equals("abandon") ? "not-in-state-unknown" : null;
            default -> null;
        });
        // UNSETTLED is the one end at which the executor cannot say what became of a deletion.
        assertThat(output.get("event.outcome")).as(printed).isEqualTo(status == 0 ? "success"
                : "UNSETTLED".equals(output.get("identivyr.outcome")) ? "unknown" : "failure");
        Map<String, Long> after = states();
        if (running.getAndDecrement() == 1 && alone == 1 && before != null && after != null) {
            Map<String, Long> moved = new TreeMap<>(after);
            before.forEach((state, n) -> moved.merge(state, -n, Long::sum));
            moved.values().removeIf(n -> n == 0);
            moved.remove("claimed"); // The start of an attempt; the executor does not say it.
            Map<String, Long> said = output.counts();
            said.keySet().removeAll(Set.of("operations", "migrations"));
            if (output.get("event.action").equals("execute")) {
                assertThat(said).as("the event and the ledger: %s", printed).isEqualTo(moved);
            }
        }
        return new Run(status, output.text(), output);
    }

    /** How often each state is in the ledger; null while the database cannot be asked. */
    private Map<String, Long> states() {
        Map<String, Long> states = new TreeMap<>();
        try (var connection = DriverManager.getConnection(database.url() + "?connectTimeout=5&socketTimeout=5",
                "identivyr_executor", database.password);
                var rows = connection.createStatement().executeQuery("SELECT state, count(*) FROM executor.attempt_history GROUP BY state")) {
            while (rows.next()) {
                states.put(rows.getString(1).toLowerCase(Locale.ROOT).replace('_', '-'), rows.getLong(2));
            }
            return states;
        } catch (SQLException e) {
            return null;
        }
    }

    /** The {@code execute} command in its own JVM. */
    Process start() throws IOException {
        ProcessBuilder builder = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-XX:TieredStopAtLevel=1", "-cp", System.getProperty("java.class.path"), ExecutorApplication.class.getName(), "execute")
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(directory.resolve("process.log").toFile()));
        builder.environment().putAll(environment());
        return builder.start();
    }

    static void kill(Process process) throws InterruptedException {
        process.destroyForcibly();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            throw new AssertionError("the executor did not die");
        }
    }

    List<String> history(RoleBindingDeletion operation) {
        return database.history(operation.operationId());
    }

    @Override
    public void close() {
        cluster.close();
        authority.close();
    }

    // --- Operations -------------------------------------------------------------------------------

    static RoleBindingDeletion operation() {
        return operation("payments", "deploy-" + UUID.randomUUID(), "edit", "ci", "deployer", FakeCluster.UID);
    }

    static RoleBindingDeletion operation(String namespace, String name, String role, String accountNamespace, String account, String cluster) {
        return operation(namespace, name, role, accountNamespace, account, cluster, UUID.randomUUID().toString(), Instant.now().plusSeconds(3600));
    }

    static RoleBindingDeletion operation(String namespace, String name, String role, String accountNamespace, String account,
            String cluster, String uid, Instant expiresAt) {
        return new RoleBindingDeletion(UUID.randomUUID(), "person-1", FakeAuthority.EXECUTOR, "G03:1", "kubernetes-lab", cluster,
                namespace, name, uid, RoleBindingDeletion.RoleKind.CLUSTER_ROLE, role, accountNamespace, account,
                Instant.now().truncatedTo(ChronoUnit.SECONDS).minusSeconds(60), expiresAt.truncatedTo(ChronoUnit.SECONDS));
    }
}
