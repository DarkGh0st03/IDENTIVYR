package io.identivyr.app.readplane;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.testsupport.CommandOutput;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The read plane's {@code discover} command (M1.1): configuration and secret files, exit status per
 * outcome, and nothing secret in its output. Delivery goes to a stand-in for the core; the real core
 * is exercised by the lab end-to-end run ({@code admin-plane.sh discover}).
 */
class DiscoverCommandTest {

    private static final ReadPlanePki PKI = ReadPlanePki.get();

    @TempDir
    Path work;

    @Test
    @DisplayName("A real HR export is discovered and delivered as one complete run: exit 0")
    void completeRun() throws Exception {
        Path hr = HrExports.export(work, 5);
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            Result result = discover(config(hr, core), secrets());

            assertThat(result.status).as(result.err).isZero();
            assertThat(result.out).contains("COMPLETE, consistency BRACKETED", "coverage source hr.employee COMPLETE BRACKETED");
            assertThat(result.event.event()).containsEntry("event.outcome", "success").containsEntry("identivyr.outcome", "COMPLETE")
                    .containsEntry("identivyr.connector", "hr-csv").doesNotContainKeys("event.reason", "error.type");
            Matcher said = Pattern.compile("run (\\S+) COMPLETE.*, (\\d+) batch\\(es\\), (\\d+) object\\(s\\), (\\d+) relationship\\(s\\), (\\d+) problem").matcher(result.out);
            assertThat(said.find()).isTrue();
            assertThat(result.event.get("identivyr.run.id")).isEqualTo(said.group(1));
            assertThat(result.event.counts()).isEqualTo(Map.of("batches", Long.valueOf(said.group(2)), "objects", Long.valueOf(said.group(3)),
                    "relationships", Long.valueOf(said.group(4)), "problems", Long.valueOf(said.group(5))));
            assertThat(core.received()).hasSizeGreaterThanOrEqualTo(3).allMatch(r -> r.peer().orElseThrow().equals(ReadPlanePki.READ_PLANE));
            assertThat(core.received().getFirst().path()).matches("/service/v1/observation-runs/[0-9a-f-]{36}");
            assertThat(core.received().getLast().path()).endsWith("/completion");
            assertNoSecrets(result);
        }
    }

    @Test
    @DisplayName("Rejected records give a partial run (exit 3); an unavailable source a failed run (exit 4)")
    void partialAndFailedRuns() throws Exception {
        Path hr = Files.createDirectories(work.resolve("hr"));
        Files.writeString(hr.resolve("org_units.csv"), "org_unit_id,name,parent_org_unit_id,head_employee_number\nORG-A,Alpha,,\n");
        Files.writeString(hr.resolve("employees.csv"), "employee_number,display_name,org_unit_id,title,"
                + "manager_employee_number,employment_status,hire_date,termination_date\nE1,Ada,ORG-A,,,active,2020-01-01,\nE2,broken\n");
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            Result partial = discover(config(hr, core), secrets());
            assertThat(partial.status).as(partial.err).isEqualTo(3);
            assertThat(partial.out).contains("problem INVALID_SOURCE_DATA hr.malformed-record at employees.csv#L3");
            assertThat(partial.event.event()).containsEntry("event.outcome", "failure").containsEntry("identivyr.outcome", "PARTIAL");

            Result failed = discover(config(work.resolve("absent"), core), secrets());
            assertThat(failed.status).as(failed.err).isEqualTo(4);
            assertThat(failed.out).contains("problem UNAVAILABLE source.directory-unavailable");
            assertThat(failed.event.event()).containsEntry("identivyr.outcome", "FAILED").containsEntry("event.reason", "source.directory-unavailable");
        }
        // A core that expects an identity refuses a run that could not name one: the command still says why it could not.
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondToCompletion(403)) {
            Result refused = discover(config(work.resolve("absent"), core), secrets());
            assertThat(refused.status).isEqualTo(5);
            assertThat(refused.err).contains("the source could not be read: UNAVAILABLE source.directory-unavailable", "the core confirmed no publication");
        }
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondToCompletion(403)) {
            Result refused = discover(config(hr, core), secrets());
            assertThat(refused.status).isEqualTo(5);
            assertThat(refused.err).doesNotContain("could not be read");
        }
    }

    @Test
    @DisplayName("SR-016: when the core cannot take the run, the command says so and exits 5; nothing is claimed published")
    void deliveryFailure() throws Exception {
        Path hr = HrExports.export(work, 5);
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondAlways(503)) {
            Result result = discover(config(hr, core), secrets());
            assertThat(result.status).isEqualTo(5);
            assertThat(result.err).contains("delivery failed: delivery.core-unavailable", "the core confirmed no publication");
            assertThat(result.event.event()).containsEntry("event.outcome", "failure").containsEntry("event.reason", "delivery.core-unavailable")
                    .containsKey("identivyr.run.id");
        }
        try (FakeCore impostor = FakeCore.start(PKI.impostor, PKI.truststore())) {
            Result result = discover(config(hr, impostor), secrets());
            assertThat(result.status).isEqualTo(5);
            assertThat(result.err).contains("delivery.tls-handshake-failed");
            assertThat(impostor.received()).isEmpty();
        }
    }

    @Test
    @DisplayName("ADR-047: a run the core received and has not decided yet is neither published nor failed: exit 7")
    void receivedAndNotDecided() throws Exception {
        Path hr = HrExports.export(work, 5);
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondToCompletion(202, 200)) {
            Result result = discover(config(hr, core), secrets());
            assertThat(result.status).as(result.err).isZero(); // published at the second request
        }
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondToCompletion(202, 202, 202, 202, 202, 202)) {
            Result result = discover(with(config(hr, core), "delivery.completion-timeout", "PT2S"), secrets());
            assertThat(result.status).isEqualTo(7);
            assertThat(result.err).contains("delivery.completion-pending", "has not published it yet");
            assertThat(result.event.event()).containsEntry("event.outcome", "unknown").containsEntry("event.reason", "delivery.completion-pending");
            assertThat(result.out).doesNotContain("COMPLETE", "coverage");
            assertNoSecrets(result);
        }
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            assertThat(discover(with(config(hr, core), "delivery.completion-timeout", "PT2H"), secrets()).status).isEqualTo(2);
        }
    }

    @Test
    @DisplayName("SR-028: configuration errors exit 2; credentials are never configuration values")
    void configurationErrors() throws Exception {
        Path secrets = secrets();
        Path hr = Files.createDirectories(work.resolve("hr"));
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            Result none = run(Map.of(), secrets);
            assertThat(none.status).isEqualTo(2);
            assertThat(none.event.event()).containsEntry("event.reason", "configuration-error").containsEntry("error.type", "java.lang.IllegalArgumentException");
            Map<String, String> base = config(hr, core);

            assertThat(discover(with(base, "connector.type", "ldap"), secrets).err).contains("unknown connector type");
            assertThat(discover(with(base, "connector.setting.directory", "relative/hr"), secrets).status).isEqualTo(2);
            assertThat(discover(with(base, "connector.setting.password", "x"), secrets).status).isEqualTo(2);
            assertThat(discover(with(base, "core.identity", "https://core"), secrets).status).isEqualTo(2);
            assertThat(discover(with(base, "core.endpoint", "http://127.0.0.1:1"), secrets).status).isEqualTo(2);
            Result noSecrets = discover(base, work.resolve("no-secrets"));
            assertThat(noSecrets.status).isEqualTo(2);
            assertThat(noSecrets.err).contains("service_keystore_password");
            assertThat(core.received()).isEmpty();
        }
    }

    @ParameterizedTest(name = "{0}: {1} instead of {2}")
    @CsvSource({"kubernetes, cluster-udi, cluster-uid", "postgresql, system-identifer, system-identifier",
            "active-directory, domain_sid, domain-sid", "kubernetes, domain-sid, cluster-uid", "kubernetes, Cluster-Uid, cluster-uid",
            "keycloak, realm-identty, realm-identity", "midpoint, instance_identity, instance-identity"})
    @DisplayName("A misspelt check of the source's identity is refused: exit 2, and neither the source nor the core is contacted")
    void misspeltSourceIdentity(String type, String wrong, String right) throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()); FakeSource source = new FakeSource()) {
            Map<String, String> config = documented(type, core, source.port());
            String expected = config.remove("connector.setting." + right);
            Result result = discover(with(config, "connector.setting." + wrong, expected), secrets());

            assertThat(result.status).as(result.out + result.err).isEqualTo(2);
            assertThat(result.err).contains("unknown configuration property connector.setting." + wrong + " ", type, right)
                    .doesNotContain(expected);
            assertThat(result.out).isEmpty();
            assertThat(source.connections()).isZero();
            assertThat(core.received()).isEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"connector.cluster-uid", "connector.settings.cluster-uid", "connector.setting", "Connector.setting.cluster-uid",
            "cluster-uid", "delivery.timout", "discovery.time-out", "core.identiy"})
    @DisplayName("A name outside connector.setting. that nothing reads is refused too, by name and without its value")
    void unknownProperty(String name) throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()); FakeSource source = new FakeSource()) {
            Result result = discover(with(documented("kubernetes", core, source.port()), name, "the-value"), secrets());

            assertThat(result.status).as(result.out + result.err).isEqualTo(2);
            assertThat(result.err).contains("unknown configuration property " + name + " ").doesNotContain("the-value");
            assertThat(source.connections()).isZero();
            assertThat(core.received()).isEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"hr-csv", "kubernetes", "postgresql", "active-directory", "keycloak", "midpoint"})
    @DisplayName("Every documented name together is accepted, and the source is asked")
    void documentedNamesAreAccepted(String type) throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()); FakeSource source = new FakeSource()) {
            Map<String, String> config = documented(type, core, source.port());
            assertThat(settings(config)).as("the names of the guide").isEqualTo(guide().get(type));

            Result result = discover(config, secrets());

            // The stand-in source answers nothing useful: the discovery starts and fails, unless it is the HR export.
            assertThat(result.status).as(result.out + result.err).isEqualTo(type.equals("hr-csv") ? 0 : 4);
            assertThat(result.out).startsWith("discover: instance-1 (" + type + " ");
            assertThat(source.connections() > 0).isEqualTo(!type.equals("hr-csv"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"hr-csv", "kubernetes", "postgresql", "active-directory", "keycloak", "midpoint"})
    @DisplayName("Every accepted setting is also read: a value that cannot be right is refused")
    void acceptedSettingsAreRead(String type) throws Exception {
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()); FakeSource source = new FakeSource()) {
            Map<String, String> config = documented(type, core, source.port());
            for (String setting : guide().get(type)) {
                Result result = discover(with(config, "connector.setting." + setting, "not a value!"), secrets());

                assertThat(result.status).as(setting).isEqualTo(2);
                assertThat(result.err).as(setting).contains("setting.").doesNotContain("unknown");
                assertThat(result.event.event()).as(setting).containsEntry("identivyr.connector", type).containsEntry("event.outcome", "failure")
                        .hasEntrySatisfying("event.reason", r -> assertThat((String) r).startsWith("setting."));
            }
            assertThat(source.connections()).isZero();
        }
    }

    // --- Helpers ----------------------------------------------------------------------------------

    /** A source that accepts connections, counts them and closes them. */
    private static final class FakeSource implements AutoCloseable {

        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final AtomicInteger connections = new AtomicInteger();

        FakeSource() throws IOException {
            Thread.ofVirtual().start(() -> {
                while (!socket.isClosed()) {
                    try (Socket ignored = socket.accept()) {
                        connections.incrementAndGet();
                    } catch (IOException e) {
                        // closed, by the test or by the client
                    }
                }
            });
        }

        int port() {
            return socket.getLocalPort();
        }

        int connections() {
            return connections.get();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** A right configuration of the connector type with every property of the guide. */
    private Map<String, String> documented(String type, FakeCore core, int port) throws Exception {
        Map<String, String> c = config(type.equals("hr-csv") ? HrExports.export(work, 5) : work, core);
        c.put("connector.instance", "instance-1");
        c.put("connector.type", type);
        c.put("delivery.completion-timeout", "PT10M");
        c.put("discovery.timeout", "PT1M");
        Path ca = PKI.pki.caCertificate().toAbsolutePath();
        Map<String, String> settings = switch (type) {
            case "hr-csv" -> Map.of("directory", c.get("connector.setting.directory"));
            case "kubernetes" -> Map.of("api-server", "https://localhost:" + port, "ca-file", ca.toString(), "namespaces", "a,b",
                    "cluster-uid", "0b9f7a3e-expected", "page-size", "50", "max-items", "1000", "request-timeout", "PT5S",
                    "workloads", "true");
            case "postgresql" -> Map.of("host", "localhost", "port", Integer.toString(port), "user", "idv_discovery", "ca-file", ca.toString(),
                    "databases", "app", "schemas", "app.public", "system-identifier", "7300000000000000001", "max-objects", "1000",
                    "connect-timeout", "PT5S", "statement-timeout", "PT5S");
            case "active-directory" -> Map.ofEntries(Map.entry("host", "localhost"), Map.entry("port", Integer.toString(port)),
                    Map.entry("user", "idv-discovery@lab.test"), Map.entry("ca-file", ca.toString()), Map.entry("base-dns", "dc=lab,dc=test"),
                    Map.entry("domain-sid", "S-1-5-21-1111-2222-3333"), Map.entry("max-objects", "1000"), Map.entry("page-size", "100"),
                    Map.entry("member-range", "100"), Map.entry("max-lookups", "10"), Map.entry("connect-timeout", "PT5S"),
                    Map.entry("timeout", "PT5S"), Map.entry("collect-account-dates", "false"));
            case "keycloak" -> Map.ofEntries(Map.entry("server", "https://localhost:" + port), Map.entry("realm", "corp"),
                    Map.entry("client-id", "identivyr-reader"), Map.entry("ca-file", ca.toString()), Map.entry("read-trusts", "true"),
                    Map.entry("read-accounts", "true"), Map.entry("read-clients", "true"),
                    Map.entry("realm-identity", "0b9f7a3e:" + "0".repeat(32)), Map.entry("page-size", "50"),
                    Map.entry("max-observations", "1000"), Map.entry("max-requests", "100"), Map.entry("request-timeout", "PT5S"));
            case "midpoint" -> Map.of("server", "https://localhost:" + port, "user", "identivyr-reader", "ca-file", ca.toString(),
                    "directory-resource", "0b9f7a3e-0000-4000-8000-000000000001", "instance-identity", "0b9f7a3e".repeat(8), "page-size", "50",
                    "max-observations", "1000", "max-requests", "100", "request-timeout", "PT5S");
            default -> throw new IllegalArgumentException(type);
        };
        c.remove("connector.setting.directory");
        settings.forEach((name, value) -> c.put("connector.setting." + name, value));
        return c;
    }

    private static Set<String> settings(Map<String, String> config) {
        return config.keySet().stream().filter(k -> k.startsWith("connector.setting."))
                .map(k -> k.substring("connector.setting.".length())).collect(Collectors.toCollection(TreeSet::new));
    }

    /** The settings of each connector type, as the table of docs/configuration.md names them. */
    private static Map<String, Set<String>> guide() throws IOException {
        Map<String, Set<String>> types = new LinkedHashMap<>();
        boolean table = false;
        for (String line : Files.readAllLines(HrExports.REPOSITORY.resolve("docs/configuration.md"))) {
            if (line.startsWith("| Type | Settings, with the prefix `connector.setting.`")) {
                table = true;
            } else if (!line.startsWith("|")) {
                table = false;
            } else if (table && line.startsWith("| `")) {
                String[] cells = line.split("\\|");
                Set<String> names = new TreeSet<>();
                Matcher m = Pattern.compile("`([a-z-]+)`").matcher(cells[2]);
                while (m.find()) {
                    names.add(m.group(1));
                }
                types.put(cells[1].strip().replace("`", ""), names);
            }
        }
        return types;
    }

    /** @param err without the event */
    private record Result(int status, String out, String err, CommandOutput event) {
    }

    private Map<String, String> config(Path hr, FakeCore core) {
        Map<String, String> c = new LinkedHashMap<>();
        c.put("connector.instance", "hr-csv-1");
        c.put("connector.type", "hr-csv");
        c.put("connector.source", "hr");
        c.put("connector.setting.directory", hr.toAbsolutePath().toString());
        c.put("core.endpoint", core.endpoint().toString());
        c.put("core.identity", ReadPlanePki.CORE);
        c.put("tls.keystore", PKI.readPlane.path().toString());
        c.put("tls.truststore", PKI.truststore().path().toString());
        c.put("delivery.batch-size", "40");
        c.put("delivery.timeout", "PT5S");
        return c;
    }

    private static Map<String, String> with(Map<String, String> base, String key, String value) {
        Map<String, String> c = new LinkedHashMap<>(base);
        c.put(key, value);
        return c;
    }

    private Path secrets() throws Exception {
        Path dir = Files.createDirectories(work.resolve("secrets"));
        Files.writeString(dir.resolve("service_keystore_password"), PKI.readPlane.passwordText() + "\n");
        Files.writeString(dir.resolve("service_truststore_password"), PKI.truststore().passwordText() + "\n");
        Files.writeString(dir.resolve("kubernetes_token"), "token-of-the-test\n");
        Files.writeString(dir.resolve("active_directory_password"), "password-of-the-test\n");
        Files.writeString(dir.resolve("keycloak_client_secret"), "client-secret-of-the-test\n");
        Files.writeString(dir.resolve("midpoint_password"), "midpoint-password-of-the-test\n");
        return dir;
    }

    private Result discover(Map<String, String> config, Path secrets) throws Exception {
        Path file = Files.createTempFile(work, "read-plane", ".properties");
        StringBuilder text = new StringBuilder();
        // Properties format: backslashes in Windows paths must be escaped.
        config.forEach((k, v) -> text.append(k).append('=').append(v.replace("\\", "\\\\")).append('\n'));
        Files.writeString(file, text);
        return run(Map.of("IDENTIVYR_READ_PLANE_CONFIG", file.toString()), secrets);
    }

    private static Result run(Map<String, String> environment, Path secrets) {
        Map<String, String> env = new LinkedHashMap<>(environment);
        env.put("IDENTIVYR_READ_PLANE_SECRETS_DIR", secrets.toString());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int status = DiscoverCommand.run(env, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        CommandOutput event = CommandOutput.of(status, err.toString(StandardCharsets.UTF_8));
        assertThat(event.event()).containsEntry("event.action", "discover").containsEntry("service.name", "identivyr-read-plane");
        assertThat(event.line()).doesNotContain(PKI.readPlane.passwordText(), PKI.truststore().passwordText(), "hr-csv-1", "of-the-test", secrets.toString());
        return new Result(status, out.toString(StandardCharsets.UTF_8), event.text(), event);
    }

    private static void assertNoSecrets(Result result) {
        for (String secret : new String[] {PKI.readPlane.passwordText(), PKI.truststore().passwordText()}) {
            assertThat(result.out + result.err).doesNotContain(secret);
        }
    }
}
