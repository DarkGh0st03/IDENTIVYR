package io.identivyr.app.executor;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.platform.security.DatabaseChannel;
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
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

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

    record Run(int status, String output) {
    }

    final ExecutorTestDatabase database = ExecutorTestDatabase.shared();
    final FakeCluster cluster;
    final FakeAuthority authority;
    final Path directory;
    final Path haltFile;
    final Properties configuration = new Properties();
    private final Map<String, String> environment = new HashMap<>();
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
        try (var out = Files.newBufferedWriter(directory.resolve("executor.properties"))) {
            configuration.store(out, null);
        }
        return environment;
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
        int status;
        try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            status = command.run(out, out);
        }
        Run run = new Run(status, bytes.toString(StandardCharsets.UTF_8));
        synchronized (log) {
            log.append(run.output());
        }
        return run;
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
