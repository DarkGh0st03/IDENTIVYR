package io.identivyr.app.readplane.connector.hr;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.readplane.HrExports;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.Delivery;
import io.identivyr.connector.spi.DiscoveryRunner;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The HR connector against a real export of the synthetic organization and against hand-made
 * malformed, conflicting, missing and changing files (M1.1). Requirement and test identifiers:
 * docs/08-engineering/m1.1-traceability.md
 */
class HrCsvConnectorTest {

    private static final ConnectorInstanceId INSTANCE = new ConnectorInstanceId("hr-csv-1");
    private static final SourceSystemKey SOURCE = new SourceSystemKey("hr");
    private static final String UNITS_HEADER = "org_unit_id,name,parent_org_unit_id,head_employee_number\n";
    private static final String EMPLOYEES_HEADER =
            "employee_number,display_name,org_unit_id,title,manager_employee_number,employment_status,hire_date,termination_date\n";

    @TempDir
    Path work;

    // --- Real export ------------------------------------------------------------------------------

    @Test
    @DisplayName("SPI conformance: the HR connector passes the connector contract checks on a real export")
    void conformsToTheConnectorContract() throws Exception {
        Path hr = HrExports.export(work, 11);
        assertThat(ConnectorConformance.check(new HrCsvConnector(config(hr), Clock.systemUTC()), config(hr))).isEmpty();
    }

    @Test
    @DisplayName("Real HR discovery: org units, employees, status and manager relationships, complete and bracketed")
    void discoversARealExport() throws Exception {
        Path hr = HrExports.export(work, 11);
        Map<Path, String> before = fingerprints(hr);
        List<List<String>> units = rows(hr.resolve("org_units.csv"));
        List<List<String>> employees = rows(hr.resolve("employees.csv"));

        Collected run = discover(hr);

        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.COMPLETE);
        assertThat(run.completion.consistency()).isEqualTo(ConsistencyClass.BRACKETED);
        assertThat(run.completion.problems()).isEmpty();
        assertThat(run.completion.coverage()).allMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(observed(run, HrCsvConnector.ORG_UNIT)).isEqualTo(units.size());
        assertThat(observed(run, HrCsvConnector.EMPLOYEE)).isEqualTo(employees.size());
        assertThat(observed(run, HrCsvConnector.MEMBER_OF)).isEqualTo(employees.size());
        assertThat(observed(run, HrCsvConnector.REPORTS_TO)).isEqualTo(employees.stream().filter(e -> !e.get(4).isEmpty()).count());
        assertThat(observed(run, HrCsvConnector.PART_OF)).isEqualTo(units.stream().filter(u -> !u.get(2).isEmpty()).count());
        assertThat(observed(run, HrCsvConnector.HEADED_BY)).isEqualTo(units.stream().filter(u -> !u.get(3).isEmpty()).count());
        assertThat(run.objects()).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(run.relationships()).allMatch(r -> r.uncertainties().isEmpty());
        assertThat(run.objects().stream().map(o -> o.object().nativeId().value()).collect(Collectors.toSet()))
                .containsAll(employees.stream().map(e -> e.getFirst()).toList());

        // Status and provenance: every employee carries its employment status and its file and line.
        ObjectObservation first = run.objects().stream().filter(o -> o.object().type().equals(HrCsvConnector.EMPLOYEE))
                .filter(o -> o.object().nativeId().value().equals(employees.getFirst().getFirst())).findFirst().orElseThrow();
        assertThat(first.facts().values()).containsEntry("employment_status", employees.getFirst().get(5));
        assertThat(first.locator().value()).isEqualTo("employees.csv#L2");
        assertThat(run.completion.sourceVersion()).hasValue("org_units.csv=sha256:" + sha256(hr.resolve("org_units.csv"))
                + ";employees.csv=sha256:" + sha256(hr.resolve("employees.csv")));

        // Read-only: the files are unchanged and still not writable.
        assertThat(fingerprints(hr)).isEqualTo(before);
        assertThat(Files.isWritable(hr.resolve("employees.csv"))).isFalse();
    }

    @Test
    @DisplayName("Ground-truth isolation: the connector sees only the HR export and emits only its minimal attributes")
    void seesOnlyTheHrExport() throws Exception {
        Path hr = HrExports.export(work, 11);
        try (Stream<Path> files = Files.list(hr)) {
            assertThat(files.map(f -> f.getFileName().toString())).containsExactlyInAnyOrder("org_units.csv", "employees.csv");
        }
        String groundTruth = Files.readString(work.resolve("dataset/ground-truth.json"));
        Set<String> groundTruthIds = java.util.regex.Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                .matcher(groundTruth).results().map(java.util.regex.MatchResult::group).collect(Collectors.toSet());
        assertThat(groundTruthIds).isNotEmpty();

        Collected run = discover(hr);

        Map<io.identivyr.observation.ObjectType, Set<String>> allowed = new HrCsvConnector(config(hr), Clock.systemUTC()).attributes();
        List<String> emitted = new ArrayList<>();
        for (ObjectObservation o : run.objects()) {
            assertThat(allowed.get(o.object().type())).containsAll(o.facts().values().keySet());
            assertThat(o.locator().value()).matches("(org_units|employees)\\.csv#L\\d+");
            emitted.add(o.object().nativeId().value());
            emitted.addAll(o.facts().values().values());
        }
        run.relationships().forEach(r -> emitted.add(r.to().nativeId().value()));
        // No ground-truth or internal identifier, e-mail address or login reaches an observation.
        assertThat(emitted).noneMatch(groundTruthIds::contains).noneMatch(v -> v.contains("@"))
                .allMatch(v -> !v.matches(".*[0-9a-f]{8}-[0-9a-f]{4}-.*"));
    }

    // --- Validation -------------------------------------------------------------------------------

    @Test
    @DisplayName("Malformed, invalid and conflicting records are rejected with classified problems; partial coverage")
    void rejectsMalformedAndConflictingRecords() throws Exception {
        Path hr = files(UNITS_HEADER + """
                ORG-A,Alpha,,E1
                ORG-B,Beta,ORG-A,
                ORG-C,Gamma,ORG-C,
                """, EMPLOYEES_HEADER + """
                E1,Ada,ORG-A,Head,,active,2020-01-01,
                E2,Bob,ORG-B,Dev,E1,active,2021-02-03,
                E2,Bob,ORG-B,Dev,E1,active,2021-02-03,
                E3,Cy,ORG-B,Dev,E1,active,2021-02-03,
                E3,Cy Changed,ORG-B,Dev,E1,active,2021-02-03,
                E4,Dee,ORG-B,Dev,E9,active,2021-02-03,
                E5,Eve,ORG-B,Dev,,retired,2021-02-03,
                E6,Fay,ORG-B,Dev,,terminated,2021-02-03,
                E7,"Gus, ""G\"\"\",ORG-B,Dev,,active,2021-02-03,
                E8,Hal,ORG-B
                E9x,"unclosed,ORG-B,Dev,,active,2021-02-03,
                E10,-----BEGIN PRIVATE KEY-----,ORG-B,Dev,,active,2021-02-03,
                E11,Ivy,ORG-Z,Dev,,leave,2021-02-03,
                E12,Jo,ORG-B,Dev,E12,active,2021-02-03,
                E13,Kim,ORG-B,Dev,,active,2021-13-01,
                """);

        Collected run = discover(hr);

        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.PARTIAL);
        assertThat(coverage(run)).containsExactly(
                "hr.org-unit PARTIAL 2/1", "hr.employee PARTIAL 5/9", "hr.member-of PARTIAL 5/0",
                "hr.reports-to PARTIAL 2/0", "hr.part-of PARTIAL 1/0", "hr.headed-by PARTIAL 1/0");
        assertThat(run.completion.problems().stream().map(p -> p.code() + "@" + p.locator().map(l -> l.value()).orElse("")))
                .containsExactlyInAnyOrder(
                        "hr.invalid-parent@org_units.csv#L4",
                        "hr.duplicate-record@employees.csv#L4",
                        "hr.conflicting-records@employees.csv#L5",
                        "hr.conflicting-records@employees.csv#L6",
                        "hr.invalid-status@employees.csv#L8",
                        "hr.missing-termination-date@employees.csv#L9",
                        "hr.malformed-record@employees.csv#L11",
                        "hr.malformed-record@employees.csv#L12",
                        "hr.invalid-value@employees.csv#L13",
                        "hr.invalid-manager@employees.csv#L15",
                        "hr.invalid-date@employees.csv#L16");
        assertThat(run.completion.problems()).allMatch(p -> p.errorClass() == ErrorClass.INVALID_SOURCE_DATA);
        assertThat(nativeIds(run, HrCsvConnector.EMPLOYEE)).containsExactly("E1", "E2", "E4", "E7", "E11");
        assertThat(run.objects().stream().filter(o -> o.object().nativeId().value().equals("E7")).findFirst().orElseThrow()
                .facts().values()).containsEntry("display_name", "Gus, \"G\"");
        // References to records that were not observed are kept, and marked unresolved.
        assertThat(run.relationships().stream().filter(r -> r.uncertainties().contains(Uncertainty.UNRESOLVED_REFERENCE))
                .map(r -> r.type().value() + ":" + r.from().nativeId().value() + "->" + r.to().nativeId().value()))
                .containsExactlyInAnyOrder("hr.reports-to:E4->E9", "hr.member-of:E11->ORG-Z");
        // Neither the rejected value nor any record content appears in a problem.
        assertThat(run.completion.problems().toString() + run.objects()).doesNotContain("BEGIN PRIVATE KEY", "Cy Changed");
    }

    @Test
    @DisplayName("A missing file fails its types only; the other file's types are still covered")
    void missingFileFailsItsTypesOnly() throws Exception {
        Path hr = files(UNITS_HEADER + "ORG-A,Alpha,,E1\n", null);
        HrCsvConnector connector = new HrCsvConnector(config(hr), Clock.systemUTC());
        assertThat(connector.health().status()).isEqualTo(HealthStatus.DEGRADED);

        Collected run = discover(hr);

        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.PARTIAL);
        assertThat(coverage(run)).containsExactly("hr.org-unit COMPLETE 1/0", "hr.employee FAILED 0/0",
                "hr.member-of FAILED 0/0", "hr.reports-to FAILED 0/0", "hr.part-of COMPLETE 0/0", "hr.headed-by COMPLETE 1/0");
        assertThat(run.completion.problems()).extracting(Problem::code).containsExactly("source.file-missing");
        assertThat(run.relationships().getFirst().uncertainties()).containsExactly(Uncertainty.UNRESOLVED_REFERENCE);
    }

    @Test
    @DisplayName("An unavailable source is a failed run, never evidence that its objects are gone")
    void unavailableSourceIsAFailedRun() throws Exception {
        Path hr = work.resolve("absent");
        assertThat(new HrCsvConnector(config(hr), Clock.systemUTC()).health().status()).isEqualTo(HealthStatus.DOWN);

        Collected run = discover(hr);

        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.FAILED);
        assertThat(run.completion.coverage()).allMatch(c -> c.status() == CoverageStatus.FAILED && c.observed() == 0);
        assertThat(run.completion.problems()).extracting(Problem::errorClass, Problem::code)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(ErrorClass.UNAVAILABLE, "source.directory-unavailable"));
        assertThat(run.batches).isEmpty();
    }

    @Test
    @DisplayName("An unexpected header or invalid UTF-8 fails the file's types")
    void unexpectedHeaderOrEncodingFailsTheFile() throws Exception {
        Path hr = files("id,name\nORG-A,Alpha\n", null);
        Files.write(hr.resolve("employees.csv"), concat(EMPLOYEES_HEADER.getBytes(StandardCharsets.UTF_8),
                new byte[] {'E', '1', ',', (byte) 0xC3, (byte) 0x28, '\n'}));

        Collected run = discover(hr);

        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.FAILED);
        assertThat(run.completion.problems()).extracting(Problem::code)
                .containsExactlyInAnyOrder("hr.unexpected-header", "hr.invalid-encoding");
    }

    @Test
    @DisplayName("Files that change while being read give a fuzzy run whose observations say so")
    void concurrentChangeGivesAFuzzyRun() throws Exception {
        Path hr = files(UNITS_HEADER + "ORG-A,Alpha,,\n", EMPLOYEES_HEADER + "E1,Ada,ORG-A,Head,,active,2020-01-01,\n");
        Runnable change = () -> {
            try {
                Files.writeString(hr.resolve("employees.csv"), "E2,Bob,ORG-A,Dev,E1,active,2021-02-03,\n", StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        };
        HrCsvConnector connector = new HrCsvConnector(config(hr), Clock.systemUTC(), change);

        Collected run = discover(connector);

        assertThat(run.completion.consistency()).isEqualTo(ConsistencyClass.FUZZY);
        assertThat(run.completion.outcome()).isEqualTo(RunOutcome.COMPLETE);
        assertThat(run.completion.problems()).extracting(Problem::code).containsExactly("source.changed-during-read");
        assertThat(run.objects()).isNotEmpty().allMatch(o -> o.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        assertThat(run.relationships()).allMatch(r -> r.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
    }

    @Test
    @DisplayName("Configuration: the directory must be an absolute path; credentials are refused as settings")
    void configurationIsValidated() {
        assertThatThrownBy(() -> new HrCsvConnector(new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("directory", "relative/hr")),
                Clock.systemUTC())).isInstanceOf(ConnectorException.class);
        assertThatThrownBy(() -> new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("directory", "/hr", "password", "x")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // --- Helpers ----------------------------------------------------------------------------------

    private record Collected(RunStart start, List<ObservationBatch> batches, RunCompletion completion) {
        List<ObjectObservation> objects() {
            return batches.stream().flatMap(b -> b.objects().stream()).toList();
        }

        List<RelationshipObservation> relationships() {
            return batches.stream().flatMap(b -> b.relationships().stream()).toList();
        }
    }

    private static ConnectorConfiguration config(Path directory) {
        return new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("directory", directory.toAbsolutePath().toString()));
    }

    private Collected discover(Path directory) throws Exception {
        return discover(new HrCsvConnector(config(directory), Clock.systemUTC()));
    }

    private static Collected discover(HrCsvConnector connector) throws Exception {
        List<RunStart> starts = new ArrayList<>();
        List<ObservationBatch> batches = new ArrayList<>();
        List<RunCompletion> completions = new ArrayList<>();
        Delivery delivery = new Delivery() {
            @Override
            public void start(RunStart start) {
                starts.add(start);
            }

            @Override
            public void batch(ObservationBatch batch) {
                batches.add(batch);
            }

            @Override
            public void complete(RunCompletion completion) {
                completions.add(completion);
            }
        };
        RunCompletion completion = new DiscoveryRunner(Clock.systemUTC(), 50, Duration.ofMinutes(1))
                .runFull(connector, INSTANCE, SOURCE, delivery);
        assertThat(completions).containsExactly(completion);
        return new Collected(starts.getFirst(), batches, completion);
    }

    private Path files(String units, String employees) throws IOException {
        Path hr = Files.createDirectories(work.resolve("hr"));
        if (units != null) {
            Files.writeString(hr.resolve("org_units.csv"), units);
        }
        if (employees != null) {
            Files.writeString(hr.resolve("employees.csv"), employees);
        }
        return hr;
    }

    private static long observed(Collected run, ObservedType type) {
        return run.completion.coverage().stream().filter(c -> c.type().equals(type)).mapToLong(Coverage::observed).sum();
    }

    private static List<String> coverage(Collected run) {
        return run.completion.coverage().stream()
                .map(c -> c.type().value() + " " + c.status() + " " + c.observed() + "/" + c.rejected()).toList();
    }

    private static List<String> nativeIds(Collected run, io.identivyr.observation.ObjectType type) {
        return run.objects().stream().filter(o -> o.object().type().equals(type)).map(o -> o.object().nativeId().value()).toList();
    }

    /** Data rows (header dropped); the generator's fixtures contain no quoted fields. */
    private static List<List<String>> rows(Path file) throws IOException {
        return Files.readAllLines(file).stream().skip(1).map(l -> List.of(l.split(",", -1))).toList();
    }

    private static Map<Path, String> fingerprints(Path directory) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            return files.collect(Collectors.toMap(Function.identity(), f -> {
                try {
                    FileTime modified = Files.getLastModifiedTime(f);
                    return sha256(f) + "@" + modified;
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }));
        }
    }

    private static String sha256(Path file) throws IOException {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
