package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.identity.IdentityReport;
import io.identivyr.app.core.persistence.PlatformDatabaseMigration;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionReport;
import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.testsupport.CommandOutput;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.IntSupplier;
import java.util.function.ToIntFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** NFR-021: the event of the reports and of the migration of the core, on a real database, with each exit status. */
class CommandEventsIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    /** A source that nobody has: it stands for what a person may type or a source may hold. */
    private static final String SENTINEL = "sentinel-value";

    static Stream<Arguments> reports() {
        return Stream.of(
                Arguments.of("projection-report", (ToIntFunction<String[]>) ProjectionReport::run, List.of(), 0),
                Arguments.of("identity-report", (ToIntFunction<String[]>) IdentityReport::run, List.of(), 0),
                Arguments.of("directory-membership-report", (ToIntFunction<String[]>) DirectoryMembershipReport::run,
                        List.of("--identivyr.directory-membership-report.source=" + SENTINEL), 3),
                Arguments.of("inverse-access-report", (ToIntFunction<String[]>) InverseAccessReport::run,
                        Stream.of("source", "action", "resource-type", "resource-id")
                                .map(name -> "--identivyr.inverse-access-report." + name + "=" + SENTINEL).toList(), 3));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("reports")
    @DisplayName("A report: the answer or the refusal, then a database that does not answer")
    void report(String name, ToIntFunction<String[]> command, List<String> question, int status) {
        CommandOutput answered = run(name, () -> command.applyAsInt(arguments(DB.jdbcUrl(), question)));
        assertThat(answered.status()).as(answered.text()).isEqualTo(status);
        assertThat(answered.get("event.reason")).isEqualTo(status == 0 ? null : "refused");
        CommandOutput failed = run(name, () -> command.applyAsInt(arguments("jdbc:postgresql://127.0.0.1:1/none", question)));
        assertThat(failed.status()).isOne();
        assertThat(failed.event()).containsEntry("event.reason", "command-failed").containsKey("error.type");
    }

    @Test
    @DisplayName("owners-report: 3 with the code of the refusal, 1 with a database that does not answer")
    void ownersReport(@TempDir Path directory) throws IOException {
        String[] arguments = arguments("jdbc:postgresql://127.0.0.1:1/none",
                List.of("--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true"));
        CommandOutput refused = run("owners-report", () -> OwnersReport.run(arguments, Map.of()));
        assertThat(refused.status()).isEqualTo(3);
        assertThat(refused.event()).containsEntry("event.reason", "declarations-file-not-configured");
        Path file = Files.writeString(directory.resolve("declarations.json"), "{\"" + SENTINEL + "\": 1}");
        Map<String, String> environment = Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", file.toString());
        CommandOutput invalid = run("owners-report", () -> OwnersReport.run(arguments, environment));
        assertThat(invalid.status()).isEqualTo(3);
        assertThat(invalid.event()).containsEntry("event.reason", "declarations-invalid");
        Files.writeString(file, """
                {"schema": "identivyr.governance-declarations/v1", "id": "it", "version": 1, "people": "hr", "directories": [], "clusters": [],
                 "nonHumanOwners": [], "roleBindings": [], "privilegedGroups": [], "exceptions": []}""");
        CommandOutput failed = run("owners-report", () -> OwnersReport.run(arguments, environment));
        assertThat(failed.status()).as(failed.text()).isOne();
        assertThat(failed.event()).containsEntry("event.reason", "command-failed").containsKey("error.type");
    }

    @Test
    @DisplayName("migrate: 0 with the number of migrations, 1 not applied, 2 without the credential")
    void migrate(@TempDir Path secrets) throws IOException {
        Map<String, String> environment = Map.of("IDENTIVYR_PLATFORM_DB_URL", DB.jdbcUrl(), "IDENTIVYR_MIGRATION_SECRETS_DIR", secrets.toString());
        Path password = secrets.resolve("identivyr_migrator_db_password");
        assertThat(migration(environment, 2)).containsEntry("event.reason", "credential-missing");
        Files.writeString(password, "");
        assertThat(migration(environment, 2)).containsEntry("event.reason", "credential-missing");
        Files.writeString(secrets.resolve(DatabaseChannel.CERTIFICATE_FILE), PlatformTestDatabase.CERTIFICATE.certificate());
        Files.writeString(password, SENTINEL);
        assertThat(migration(environment, 1)).containsEntry("event.reason", "migration-failed").containsKey("error.type");
        Files.writeString(password, DB.migratorPassword());
        assertThat(migration(environment, 0)).containsEntry("identivyr.counts.migrations", 0).doesNotContainKey("event.reason");
    }

    private static Map<String, Object> migration(Map<String, String> environment, int status) {
        CommandOutput output = run("migrate", () -> PlatformDatabaseMigration.run(environment));
        assertThat(output.status()).as(output.text()).isEqualTo(status);
        return output.event();
    }

    private static CommandOutput run(String name, IntSupplier command) {
        CommandOutput output = CommandOutput.capture(command);
        assertThat(output.event()).containsEntry("event.action", name).containsEntry("service.name", "identivyr-core");
        assertThat(output.line()).doesNotContain(SENTINEL, "127.0.0.1", "jdbc:").doesNotContain(DB.secrets());
        return output;
    }

    private static String[] arguments(String url, List<String> question) {
        List<String> all = new ArrayList<>(List.of("--spring.datasource.url=" + url, "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(),
                "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file()));
        all.addAll(question);
        return all.toArray(String[]::new);
    }
}
