package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceEvaluate;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.CommandStreams;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/** The {@code governance-evaluate} command on a database of the tests, with one HR source. */
final class GovernanceCommand {

    /** A valid document; {@code %s} is the source of the people. */
    static final String DECLARATIONS = """
            {"schema": "identivyr.governance-declarations/v1", "id": "cmd", "version": 1, "people": "%s", "directories": [], "clusters": [],
             "nonHumanOwners": [], "roleBindings": [], "privilegedGroups": [], "exceptions": []}""";

    /** A correlation rule about a directory that is not configured: the correlation refuses it. */
    static final String[] RULE_WITHOUT_SOURCE = Stream.of("id=r", "enabled=true", "source=ad-not-configured", "principal-type=ad.user", "attributes=employee_id",
            "authoritative-source=hr").map(p -> "--identivyr.identity.rules[0]." + p).toArray(String[]::new);

    /** @param err without the event */
    record Result(int status, String out, String err, CommandOutput event) {

        void is(int status, String out, String err, String... fields) {
            assertThat(this).isEqualTo(new Result(status, out, err, event));
            for (int i = 0; i < fields.length; i += 2) {
                assertThat(event.get(fields[i])).as(fields[i]).hasToString(fields[i + 1]);
            }
            assertThat(event.line()).doesNotContain("secret-name", "e1", "wrong");
        }
    }

    private GovernanceCommand() {
    }

    static Map<String, String> environment(Path declarations) {
        return Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", declarations.toString());
    }

    static List<String> arguments(PlatformTestDatabase db) {
        String i = "--identivyr.observation-ingest.clients[0].";
        String hr = i + "connector-instances[0].";
        return List.of("--spring.datasource.url=" + db.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + db.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                + PlatformTestDatabase.CERTIFICATE.file(), i + "identity=" + ProjectionLab.PEER, hr + "id=hr-1", hr + "source=hr",
                hr + "connector-type=hr-csv", hr + "modes[0]=FULL", hr + "capabilities[0]=FULL_DISCOVERY", hr + "grants[0].partitions[0]=source",
                hr + "grants[0].object-types[0]=hr.employee", "--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true");
    }

    /** @param more arguments, which win over the usual ones */
    static Result run(PlatformTestDatabase db, Map<String, String> environment, String... more) {
        List<String> args = new ArrayList<>(arguments(db));
        args.addAll(List.of(more));
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        int status = CommandStreams.run(o, e, () -> GovernanceEvaluate.run(args.toArray(String[]::new), environment));
        CommandOutput event = CommandOutput.of(status, e.toString(StandardCharsets.UTF_8));
        assertThat(event.event()).containsEntry("event.action", "governance-evaluate").containsEntry("service.name", "identivyr-core");
        return new Result(status, o.toString(StandardCharsets.UTF_8), event.text(), event);
    }
}
