package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.command.LimitedOutput;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.identity.IdentityReport;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.OneHrRecord;
import io.identivyr.app.core.projection.ProjectionReport;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.CommandStreams;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.ToIntFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.json.JsonMapper;

/** Every report command as an operator runs it, with a standard output that takes the whole report and with one that does not. */
class ReportCommandsIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    /** Of this process, unless its launcher has a class path of its own (tools/mutation/mutate_module.py). */
    private static final String CLASS_PATH = System.getProperty("tests.class.path", System.getProperty("java.class.path"));

    private static final String DECLARATIONS = "IDENTIVYR_GOVERNANCE_DECLARATIONS";

    @TempDir
    static Path shared;

    /** @param err without the event */
    private record Result(int status, byte[] out, String err, CommandOutput event) {
    }

    /** The register of the owners is refused until the core knows the source of the people. */
    @BeforeAll
    static void onePerson() throws Exception {
        OneHrRecord.publish(DB);
        Files.writeString(declarations(), """
                {"schema": "identivyr.governance-declarations/v1", "id": "commands", "version": 1, "people": "hr", "directories": [], "clusters": [],
                 "nonHumanOwners": [], "roleBindings": [], "privilegedGroups": [], "exceptions": []}""");
    }

    private static Path declarations() {
        return shared.resolve("declarations.json");
    }

    @AfterAll
    static void stop() {
        DB.close();
    }

    /** The status is the one of the command on a database that holds one HR record: 3 is a refusal, which is a document too. */
    static Stream<Arguments> commands() {
        String inverse = "--identivyr.inverse-access-report.";
        return Stream.of(
                command("projection-report", ProjectionReport::run, 0),
                command("identity-report", IdentityReport::run, 0),
                command("access-report", AccessReport::run, 3, "--identivyr.access-report.source=k8s", "--identivyr.access-report.user=ann",
                        "--identivyr.access-report.verb=get", "--identivyr.access-report.url=/healthz"),
                command("inverse-access-report", InverseAccessReport::run, 3, inverse + "source=ad", inverse + "action=member",
                        inverse + "resource-type=ad.group", inverse + "resource-id=g"),
                command("owners-report", args -> OwnersReport.run(args, Map.of(DECLARATIONS, declarations().toString())), 0),
                command("privileged-report", args -> PrivilegedReport.run(args, Map.of(DECLARATIONS, declarations().toString())), 0),
                command("trust-report", args -> TrustReport.run(args, Map.of()), 0),
                command("workloads-report", args -> WorkloadsReport.run(args, Map.of(DECLARATIONS, declarations().toString())), 0),
                command("credentials-report", args -> CredentialsReport.run(args, Map.of()), 0),
                command("directory-membership-report", DirectoryMembershipReport::run, 3, "--identivyr.directory-membership-report.source=ad"));
    }

    private static Arguments command(String name, ToIntFunction<String[]> command, int status, String... question) {
        return Arguments.of(name, command, status, List.of(question));
    }

    private static List<String> arguments(List<String> question) {
        String i = "--identivyr.observation-ingest.clients[0].";
        String hr = i + "connector-instances[0].";
        List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                + PlatformTestDatabase.CERTIFICATE.file(), i + "identity=spiffe://test/read-plane", hr + "id=hr-1", hr + "source=hr",
                hr + "connector-type=hr-csv", hr + "modes[0]=FULL", hr + "capabilities[0]=FULL_DISCOVERY", hr + "grants[0].partitions[0]=source",
                hr + "grants[0].object-types[0]=hr.employee", "--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true"));
        args.addAll(question);
        return args;
    }

    private static Result run(ToIntFunction<String[]> command, List<String> question, int space) {
        LimitedOutput o = new LimitedOutput(space);
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        int status = CommandStreams.run(o, e, () -> command.applyAsInt(arguments(question).toArray(String[]::new)));
        CommandOutput output = CommandOutput.of(status, e.toString(StandardCharsets.UTF_8));
        return new Result(status, o.taken(), output.text(), output);
    }

    /** What the event says of the end: command, outcome, exit status, reason, class of the error. */
    private static List<Object> end(Result result) {
        return Arrays.asList(result.event().get("event.action"), result.event().get("event.outcome"), result.event().status(),
                result.event().get("event.reason"), result.event().get("error.type"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("commands")
    @DisplayName("A report that standard output did not take whole ends with 1 and says so")
    void theWholeReportOrAFailure(String name, ToIntFunction<String[]> command, int status, List<String> question) {
        Result whole = run(command, question, Integer.MAX_VALUE);
        assertThat(whole.status()).as(whole.err()).isEqualTo(status);
        assertThat(whole.err()).isEmpty();
        assertThat(end(whole)).containsExactly(name, status == 0 ? "success" : "failure", status, status == 0 ? null : "refused", null);
        assertThat(JsonMapper.builder().build().readTree(whole.out()).isObject()).isTrue();
        assertThat(run(command, question, 10)).satisfies(cut -> {
            assertThat(cut.status()).isEqualTo(1);
            assertThat(cut.err()).isEqualTo(name + " failed: IOException\n");
            assertThat(end(cut)).as("a failure, also when the report holds a refusal")
                    .containsExactly(name, "failure", 1, "command-failed", "java.io.IOException");
            assertThat(cut.out()).as("what a full disk keeps").hasSize(10);
        });
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("commands")
    @DisplayName("Started as a program, each command reads its own variable: the report is in that file and nowhere else")
    void theFileOfTheCommand(String name, ToIntFunction<String[]> command, int status, List<String> question, @TempDir Path directory) throws Exception {
        List<String> line = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-XX:TieredStopAtLevel=1",
                "-cp", CLASS_PATH));
        line.addAll(switch (name) {
            case "inverse-access-report" -> List.of(InverseAccessReport.class.getName());
            case "directory-membership-report" -> List.of(DirectoryMembershipReport.class.getName());
            default -> List.of(CoreApplication.class.getName(), name);
        });
        line.addAll(arguments(question));
        ProcessBuilder builder = new ProcessBuilder(line).redirectOutput(directory.resolve("out").toFile()).redirectError(directory.resolve("err").toFile());
        Path reports = Files.createDirectory(directory.resolve("reports"));
        commands().map(c -> (String) c.get()[0]).forEach(c -> builder.environment()
                .put("IDENTIVYR_" + c.toUpperCase(java.util.Locale.ROOT).replace('-', '_'), reports.resolve(c).toString()));
        builder.environment().put(DECLARATIONS, declarations().toString());
        Process process = builder.start();
        try {
            assertThat(process.waitFor(2, TimeUnit.MINUTES)).isTrue();
        } finally {
            process.destroyForcibly();
        }
        assertThat(process.exitValue()).as(Files.readString(directory.resolve("err"))).isEqualTo(status);
        assertThat(directory.resolve("out")).isEmptyFile();
        assertThat(reports).isDirectoryContaining(f -> f.endsWith(name));
        try (Stream<Path> files = Files.list(reports)) {
            assertThat(files).hasSize(1);
        }
        assertThat(JsonMapper.builder().build().readTree(Files.readAllBytes(reports.resolve(name))).isObject()).isTrue();
    }
}
