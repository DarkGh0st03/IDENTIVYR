package io.identivyr.app.readplane;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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

            Result failed = discover(config(work.resolve("absent"), core), secrets());
            assertThat(failed.status).as(failed.err).isEqualTo(4);
            assertThat(failed.out).contains("problem UNAVAILABLE source.directory-unavailable");
        }
    }

    @Test
    @DisplayName("SR-016: when the core cannot take the run, the command says so and exits 5; nothing is claimed published")
    void deliveryFailure() throws Exception {
        Path hr = HrExports.export(work, 5);
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore()).respondAlways(503)) {
            Result result = discover(config(hr, core), secrets());
            assertThat(result.status).isEqualTo(5);
            assertThat(result.err).contains("delivery failed: delivery.core-unavailable", "nothing is published at the core");
        }
        try (FakeCore impostor = FakeCore.start(PKI.impostor, PKI.truststore())) {
            Result result = discover(config(hr, impostor), secrets());
            assertThat(result.status).isEqualTo(5);
            assertThat(result.err).contains("delivery.tls-handshake-failed");
            assertThat(impostor.received()).isEmpty();
        }
    }

    @Test
    @DisplayName("SR-028: configuration errors exit 2; credentials are never configuration values")
    void configurationErrors() throws Exception {
        Path secrets = secrets();
        Path hr = Files.createDirectories(work.resolve("hr"));
        try (FakeCore core = FakeCore.start(PKI.core, PKI.truststore())) {
            assertThat(run(Map.of(), secrets).status).isEqualTo(2);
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

    // --- Helpers ----------------------------------------------------------------------------------

    private record Result(int status, String out, String err) {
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
        return new Result(status, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static void assertNoSecrets(Result result) {
        for (String secret : new String[] {PKI.readPlane.passwordText(), PKI.truststore().passwordText()}) {
            assertThat(result.out + result.err).doesNotContain(secret);
        }
    }
}
