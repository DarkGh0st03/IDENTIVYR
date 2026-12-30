package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.BOUNDS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.divergent;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.governance.OwnersReport.Report;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Privileged;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.CommandStreams;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

/** FR-028: the {@code owners-report} command, on evidence that went through the real store and projection. */
class OwnersReportIT {

    private static final String CLUSTER = "cluster";

    private static void server(ProjectionLab lab, String pg, Map<String, String> roles) {
        lab.configure(pg, "pg-1", "postgresql", "sys-1", grant(CLUSTER, List.of("pg.role"), List.of()));
        Run run = lab.run(pg);
        roles.forEach((oid, name) -> run.observed(CLUSTER, "pg.role", oid,
                Map.of("name", name, "can_login", Boolean.toString(!name.startsWith("group")), "predefined", "false")));
        run.publish();
    }

    private static GovernanceEvaluator evaluator(Enterprise x) {
        return new GovernanceEvaluator(x.lab.projection(), x.identity(), BOUNDS);
    }

    private static Map<String, Object> document(Enterprise x, String person) {
        return OwnersReport.document(OwnersReport.report(evaluator(x), x.declarations(), Optional.ofNullable(person)));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> document, String key) {
        return (List<Map<String, Object>>) document.get(key);
    }

    private static Map<String, Object> row(Map<String, Object> document, String id) {
        return rows(document, "identities").stream().filter(r -> r.get("id").equals(id)).findFirst().orElseThrow();
    }

    /** What the evaluation says about the objects of G02, in the words of the report. */
    private static Set<List<Object>> answers(Evaluation e) {
        Map<Object, Finding> findings = new HashMap<>();
        e.findings().forEach(f -> findings.put(f.key(), f));
        Set<List<Object>> out = new HashSet<>();
        for (Assessment a : e.assessments()) {
            if (a.rule() == Rule.G02) {
                Finding f = findings.get(a.key());
                out.add(List.of(a.object().source(), a.object().type(), a.object().nativeId(), a.outcome().name().toLowerCase().replace('_', '-'),
                        a.reasons().stream().map(r -> r.detail().isEmpty() ? r.code() : r.code() + " " + r.detail()).toList(),
                        f == null ? "" : problem(f), f == null ? "" : named(f)));
            }
        }
        return out;
    }

    private static String problem(Finding f) {
        return f.detail() instanceof Finding.PersonalRoleWithoutPerson p ? "of a person: " + p.problem().name()
                : ((Finding.NoValidOwner) f.detail()).problem().name();
    }

    /** Whom the finding names: the owner, or the person the role is declared to be of. */
    private static String named(Finding f) {
        return f.detail() instanceof Finding.PersonalRoleWithoutPerson p ? p.declaredPerson().nativeId()
                : ((Finding.NoValidOwner) f.detail()).declaredOwner().map(o -> o.nativeId()).orElse("");
    }

    private static Set<List<Object>> answers(Map<String, Object> document) {
        Set<List<Object>> out = new HashSet<>();
        for (Map<String, Object> r : rows(document, "identities")) {
            Object problem = r.get("problem");
            Object person = r.get("declared_person");
            Object named = person == null ? r.get("declared_owner") : person;
            out.add(List.of(r.get("source"), r.get("type"), r.get("id"), r.get("outcome"), r.get("reasons"),
                    problem == null ? "" : person == null ? problem : "of a person: " + problem, problem == null || named == null ? "" : named));
        }
        return out;
    }

    @Test
    @DisplayName("One row for every object of the rule, with its answer, its declared owner and the age of its evidence")
    void whatTheReportSays() {
        Enterprise x = divergent();
        String pg = ProjectionLab.key("pg");
        x.user("svc-maybe", "-", "has_service_principal_name", "-");
        x.owner(x.ad, "ad.user", "", "login-u-active", "E1").owner(x.k8s, "k8s.service-account", "nowhere", "sa-ok", "E1");
        x.discover();
        server(x.lab, pg, Map.of("1", "app", "2", "ann", "3", "group"));
        x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of("ann", "left")));
        x.owner(pg, "pg.role", "", "app", "E3");
        Map<String, Object> d = document(x, null);
        assertThat(answers(d)).isEqualTo(answers(x.evaluate()));
        assertThat(d.get("evaluated_at")).isEqualTo(x.lab.now.toString());
        assertThat(d.get("declarations")).isEqualTo(Map.of("id", "it", "version", 7, "digest", x.declarations().digest()));
        assertThat(row(d, "sa-left")).containsAllEntriesOf(Map.of("source", x.k8s, "type", "k8s.service-account", "namespace", "a", "name", "sa-left",
                "nature", "non-human", "outcome", "violation", "problem", "OWNER_TERMINATED", "declared_owner", "E2", "observation", "current"))
                .containsAllEntriesOf(Map.of("last_observed",
                        x.lab.object(x.k8s, "k8s.service-account", "sa-left").latestObservation().runReceivedAt().toString(), "age", "fresh"));
        assertThat(row(d, "sa-none")).containsEntry("declared_owner", null).containsEntry("problem", "NOT_DECLARED").containsEntry("accepted_until", null);
        assertThat(row(d, "svc")).containsEntry("nature", "service-indicated").containsEntry("reasons", List.of("owner-employed"));
        assertThat(row(d, "svc-maybe")).containsEntry("nature", "service-not-known").containsEntry("outcome", "not-evaluable")
                .containsEntry("reasons", List.of("fact-not-observed has_service_principal_name", "observation-not-current"));
        assertThat(row(d, "1")).containsEntry("nature", "not-known").containsEntry("declared_owner", "E3");
        assertThat(rows(d, "identities")).extracting(r -> r.get("id")).doesNotContain("u-active");
        assertThat(d.get("counts")).isEqualTo(Map.of("ad.computer", Map.of("not-applicable", 1, "violation", 1),
                "ad.user", Map.of("compliant", 1, "violation", 1, "not-evaluable", 1), "k8s.service-account", Map.of("compliant", 1, "violation", 2),
                "pg.role", Map.of("compliant", 3)));
        assertThat(rows(d, "declarations_without_identity")).extracting(r -> r.get("name") + " " + r.get("declared_as") + " " + r.get("reason"))
                .containsExactlyInAnyOrder("login-u-active owned account-without-service-indication", "sa-ok owned not-in-the-perimeter-read",
                        "left personal not-in-the-perimeter-read");
        assertThat(rows(d, "sources")).extracting(r -> r.get("source")).containsExactlyInAnyOrder(x.hr, x.ad, x.k8s, pg);
        assertThat(rows(d, "sources_not_declared")).extracting(r -> r.get("source")).doesNotContain(x.hr, x.ad, x.k8s, pg);
        assertThat(rows(d, "sources")).allSatisfy(r -> assertThat(r).containsEntry("reading", "complete").containsEntry("run_not_published_yet", null));
        assertThat(d.get("limits").toString()).contains("nobody verified it").contains("no trace").doesNotContain("without saying whose it is");
        assertThat(d.toString()).as("a person has a number here, and no name").doesNotContain("Employee");

        Map<String, Object> one = document(x, "E1");
        assertThat(one.get("person")).isEqualTo("E1");
        assertThat(rows(one, "identities")).extracting(r -> r.get("id")).containsExactly("svc");
        assertThat(rows(one, "declarations_without_identity")).extracting(r -> r.get("name")).containsExactlyInAnyOrder("login-u-active", "sa-ok");
        assertThat(one.get("counts")).as("of everything").isEqualTo(d.get("counts"));
        assertThat(one.get("sources")).isEqualTo(d.get("sources"));
        assertThat(one.get("limits").toString()).contains("without saying whose it is");
        refused("person-not-found", x, "E-nobody");

        // The server is taken off the document: its roles go, and the report says that it exists.
        x.databaseServers = null;
        x.owners.removeLast();
        d = document(x, null);
        assertThat(rows(d, "sources_not_declared")).contains(Map.of("source", pg, "connector_type", "postgresql"));
        assertThat(rows(d, "identities")).extracting(r -> r.get("source")).doesNotContain(pg);
    }

    @Test
    @DisplayName("A personal role is shown with its person, also while its finding is open, and a question about the person finds it")
    void personalRolesWithTheirPerson() {
        Enterprise x = divergent().discover();
        String pg = ProjectionLab.key("pg");
        server(x.lab, pg, Map.of("1", "ann", "2", "bob", "3", "carl", "4", "dan"));
        x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of(Map.of("name", "ann", "person", "E1"),
                Map.of("name", "bob", "person", "E2"), Map.of("name", "carl", "person", "E-nobody"), "dan", Map.of("name", "erin", "person", "E1"))));
        Map<String, Object> d = document(x, null);
        assertThat(answers(d)).isEqualTo(answers(x.evaluate()));
        assertThat(row(d, "1")).containsEntry("declared_person", "E1").containsEntry("declared_owner", null).containsEntry("problem", null)
                .containsEntry("reasons", List.of("declared-person-employed"));
        assertThat(row(d, "2")).containsEntry("declared_person", "E2").containsEntry("outcome", "violation").containsEntry("problem", "PERSON_TERMINATED");
        assertThat(row(d, "3")).containsEntry("declared_person", "E-nobody").containsEntry("problem", "UNKNOWN_PERSON");
        assertThat(row(d, "4")).containsEntry("declared_person", null).containsEntry("reasons", List.of("declared-personal"));
        assertThat(rows(d, "declarations_without_identity")).filteredOn(r -> r.get("name").equals("erin")).singleElement()
                .satisfies(r -> assertThat(r).containsEntry("declared_person", "E1").containsEntry("declared_as", "personal"));

        Map<String, Object> one = document(x, "E1");
        assertThat(rows(one, "identities")).extracting(r -> r.get("id")).contains("1").doesNotContain("2", "3", "4");
        assertThat(rows(one, "declarations_without_identity")).extracting(r -> r.get("name")).contains("erin");
        assertThat(rows(document(x, "E2"), "identities")).extracting(r -> r.get("id")).contains("2").doesNotContain("1", "3", "4");
        assertThat(rows(document(x, "E-nobody"), "identities")).as("HR does not know them, and the document names them")
                .extracting(r -> r.get("id")).containsExactly("3");
        assertThat(d.toString()).as("no name of a person").doesNotContain("Employee");
    }

    private static void refused(String code, Enterprise x, String person) {
        assertThatThrownBy(() -> document(x, person)).isInstanceOfSatisfying(RefusedException.class, r -> assertThat(r.code()).isEqualTo(code));
    }

    @Test
    @DisplayName("A source that was not read, or only in part, is said before the list")
    void theStateOfTheSources() {
        Enterprise x = divergent();
        Map<String, Object> d = document(x, null);
        assertThat(rows(d, "sources")).hasSize(3).allSatisfy(r -> assertThat(r).containsEntry("reading", "never-read"));
        assertThat(rows(d, "identities")).isEmpty();
        assertThat(rows(d, "declarations_without_identity")).isNotEmpty().allSatisfy(r -> assertThat(r).containsEntry("reason", "source-not-completely-read"));
        refused("person-not-found-and-hr-not-completely-read", x, "E-nobody");

        x.discover();
        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.service-account", CoverageStatus.PARTIAL).publish();
        Run received = x.adRun().delivered();
        received.receive();
        d = document(x, null);
        Evaluation evaluation = x.evaluate();
        // The database is shared, and no other test may find a run that waits.
        assertThat(received.complete().status()).isEqualTo("PUBLISHED");
        assertThat(answers(d)).isEqualTo(answers(evaluation));
        Map<Object, Object> readings = new HashMap<>();
        Map<Object, Object> waiting = new HashMap<>();
        rows(d, "sources").forEach(r -> {
            readings.put(r.get("source"), r.get("reading"));
            waiting.put(r.get("source"), r.get("run_not_published_yet"));
        });
        assertThat(readings).isEqualTo(Map.of(x.hr, "complete", x.ad, "complete", x.k8s, "not-complete"));
        assertThat(waiting).containsEntry(x.ad, "completing").containsEntry(x.hr, null);

        x.lab.advance(Duration.ofDays(400));
        d = document(x, null);
        assertThat(answers(d)).isEqualTo(answers(x.evaluate()));
        assertThat(rows(d, "identities")).isNotEmpty().allSatisfy(r -> assertThat(r).containsEntry("outcome", "not-evaluable").containsEntry("age", "stale"));
    }

    @Test
    @DisplayName("With the rule disabled the identities stay, without an answer, and those that are gone say so")
    void withTheRuleDisabled() {
        Enterprise x = divergent().discover();
        x.serviceAccounts.remove("sa-none");
        x.k8sRun().publish();
        x.rules.add(Map.of("rule", "G02", "enabled", false, "reason", "test", "approvedBy", "E1"));
        Map<String, Object> d = document(x, null);
        assertThat(answers(x.evaluate())).isEmpty();
        assertThat(rows(d, "identities")).isNotEmpty().allSatisfy(r -> assertThat(r).containsEntry("outcome", null)
                .containsEntry("reasons", List.of("rule-disabled")).containsEntry("problem", null));
        assertThat(row(d, "sa-none")).containsEntry("observation", "not-observed");
        assertThat(row(d, "sa-left")).containsEntry("observation", "current").containsEntry("declared_owner", "E2");
        assertThat(d.get("counts")).isEqualTo(Map.of("ad.computer", Map.of("not-judged", 2), "ad.user", Map.of("not-judged", 2),
                "k8s.service-account", Map.of("not-judged", 3)));
    }

    @Test
    @DisplayName("Generated enterprises: the same objects, outcomes, reasons and problems as the evaluation at the same instant")
    void theSameAnswersAsTheEvaluation() {
        int violations = 0;
        for (int seed = 0; seed < 25; seed++) {
            Random r = new Random(seed);
            Enterprise x = new Enterprise();
            String pg = ProjectionLab.key("pg");
            String[] people = {"E1", "E2", "E3", "E4", "E5"};
            Map<String, String> roles = new HashMap<>();
            for (int i = 0; i < 8; i++) {
                x.serviceAccount("s" + i, "name", r.nextInt(6) == 0 ? "-" : "s" + r.nextInt(6));
                x.user("u" + i, "-", "has_service_principal_name", List.of("true", "true", "false", "-").get(r.nextInt(4)));
                x.computer("c" + i, "managed_service_account", List.of("true", "false", "-").get(r.nextInt(3)));
                roles.put("" + i, List.of("app", "group", "ann").get(r.nextInt(3)) + i);
            }
            for (int i = 0; i < 6; i++) {
                x.owner(x.k8s, "k8s.service-account", "a", "s" + i, people[r.nextInt(5)]).owner(x.ad, "ad.user", "", "LOGIN-u" + i, people[r.nextInt(5)])
                        .owner(x.ad, "ad.computer", "", "c" + i + "$", people[r.nextInt(5)]).owner(pg, "pg.role", "", "app" + i, people[r.nextInt(5)]);
            }
            x.discover();
            server(x.lab, pg, roles);
            x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of("ann1", Map.of("name", "ann2", "person", people[r.nextInt(5)]),
                    Map.of("name", "ann3", "person", people[r.nextInt(5)]), Map.of("name", "ann4", "person", people[r.nextInt(5)]))));
            x.serviceAccounts.remove("s" + r.nextInt(8));
            x.users.remove("u" + r.nextInt(8));
            Run k8s = x.k8sRun();
            (r.nextBoolean() ? k8s : k8s.status(GovernanceEvaluatorIT.NS, "k8s.service-account", CoverageStatus.PARTIAL)).publish();
            Run ad = x.adRun();
            (r.nextBoolean() ? ad : ad.status(GovernanceEvaluatorIT.OU, r.nextBoolean() ? "ad.user" : "ad.computer", CoverageStatus.PARTIAL)).publish();
            Evaluation e = x.evaluate();
            assertThat(answers(document(x, null))).as("seed " + seed).isNotEmpty().isEqualTo(answers(e));
            violations += (int) e.findings().stream().filter(f -> f.rule() == Rule.G02).count();
        }
        assertThat(violations).isGreaterThan(100);
    }

    @Test
    @DisplayName("The bounds of the load refuse; a question about memberships that is too long is no matter of this report")
    void theBounds() {
        Enterprise x = divergent().discover();
        assertThatThrownBy(() -> OwnersReport.report(new GovernanceEvaluator(x.lab.projection(), x.identity(), new Bounds(10, 5, 1000, 500, Duration.ofMinutes(1))),
                x.declarations(), Optional.empty())).isInstanceOfSatisfying(RefusedException.class, r -> assertThat(r.code()).isEqualTo("bound:too-many-items"));
        Privileged p = new Privileged();
        p.run("0.2.0").publish();
        p.evaluate();
        GovernanceEvaluator small = new GovernanceEvaluator(p.x.lab.projection(), p.x.identity(), BOUNDS, 2);
        assertThat(small.evaluate(p.x.declarations()).overBound()).isNotEmpty();
        Report report = OwnersReport.report(small, p.x.declarations(), Optional.empty());
        assertThat(answers(OwnersReport.document(report))).isEqualTo(answers(p.evaluate()));
    }

    // --- The command ----------------------------------------------------------------------------------------

    /** As an operator runs it: configuration, options, exit status and output. */
    @Nested
    class Command {

        private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

        @TempDir
        private Path directory;

        /** @param err without the event */
        private record Result(int status, String out, String err) {
        }

        @AfterAll
        static void stop() {
            DB.close();
        }

        private Result run(Map<String, String> environment, String... options) {
            return run(new ByteArrayOutputStream(), environment, options);
        }

        private Result run(OutputStream o, Map<String, String> environment, String... options) {
            String i = "--identivyr.observation-ingest.clients[0].";
            List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                    "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                    + PlatformTestDatabase.CERTIFICATE.file(), i + "identity=" + ProjectionLab.PEER,
                    "--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true"));
            args.addAll(instance(i + "connector-instances[0].", "hr", "hr-csv", "source", "hr.employee"));
            args.addAll(instance(i + "connector-instances[1].", "pg", "postgresql", CLUSTER, "pg.role"));
            args.add(i + "connector-instances[1].source-identity=sys-1");
            args.addAll(List.of(options));
            ByteArrayOutputStream e = new ByteArrayOutputStream();
            int status = CommandStreams.run(o, e, () -> OwnersReport.run(args.toArray(String[]::new), environment));
            return new Result(status, o instanceof ByteArrayOutputStream b ? b.toString(StandardCharsets.UTF_8) : "", said(status, e.toString(StandardCharsets.UTF_8)));
        }

        /** NFR-021: whatever the end, the one event says the same as the line for a person, and no more. */
        private static String said(int status, String printed) {
            CommandOutput output = CommandOutput.of(status, printed);
            assertThat(output.event()).containsEntry("event.action", "owners-report").containsEntry("service.name", "identivyr-core");
            assertThat(output.line()).doesNotContain("secret-name", "Anna", "E1", "E7", "billing", "wrong", "absent");
            String reason = output.text().strip().replace("owners-report refused: ", "").replaceFirst("^declarations .*", "declarations-invalid")
                    .replaceFirst("^correlation ", "");
            assertThat(output.get("event.reason")).isEqualTo(status == 0 ? null : status == 1 ? "command-failed" : reason);
            assertThat(output.event().containsKey("error.type")).isEqualTo(status == 1);
            return output.text();
        }

        private static List<String> instance(String at, String source, String type, String partition, String object) {
            return List.of(at + "id=" + source + "-1", at + "source=" + source, at + "connector-type=" + type, at + "modes[0]=FULL",
                    at + "capabilities[0]=FULL_DISCOVERY", at + "grants[0].partitions[0]=" + partition, at + "grants[0].object-types[0]=" + object);
        }

        private Map<String, String> declared(String text) throws Exception {
            Path file = directory.resolve("declarations.json");
            Files.writeString(file, text);
            return Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", file.toString());
        }

        private static Result refusal(String code) {
            return new Result(3, "", "owners-report refused: " + code + "\n");
        }

        /** Every row of every table. */
        private static String stored() {
            return DB.superuser("SELECT md5(schema_to_xml('identivyr', true, false, '')::text)");
        }

        @Test
        @DisplayName("0 written, 3 refused, 1 failed; the text cannot be forged by a name, and nothing is written in the database")
        void asAnOperatorRunsIt() throws Exception {
            String evil = "app  k8s  k8s.service-account  a/fake  uid  E1  owner-employed\u202eevil\u2028\u00a0\\ \"x\" (y)";
            ProjectionLab lab = new ProjectionLab(DB).configure("hr", "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
            lab.now = Instant.now().minusSeconds(120);
            lab.run("hr").observed("source", "hr.employee", "E1", Map.of("employment_status", "active", "display_name", "Anna Secret")).publish();
            Map<String, String> roles = new HashMap<>(Map.of("1", evil, "2", "billing", "3", "group", "4", "ann"));
            server(lab, "pg", roles);
            String valid = JsonMapper.builder().build().writeValueAsString(Map.of("schema", "identivyr.governance-declarations/v1", "id", "cmd", "version", 1,
                    "people", "hr", "directories", List.of(), "clusters", List.of(), "databaseServers", List.of(Map.of("source", "pg", "personalRoles", List.of("ann"))),
                    "nonHumanOwners", List.of(Map.of("source", "pg", "type", "pg.role", "namespace", "", "name", "billing", "owner", "E1"),
                            Map.of("source", "pg", "type", "pg.role", "namespace", "", "name", "group", "owner", "E1")),
                    "roleBindings", List.of()));
            valid = valid.substring(0, valid.length() - 1) + ", \"privilegedGroups\": [], \"exceptions\": []}";
            Map<String, String> environment = declared(valid);
            String before = stored();

            Result json = run(environment);
            assertThat(json.err()).isEmpty();
            assertThat(json.status()).isZero();
            assertThat(json.out()).as("only printable ASCII").matches("[ -~\\n]*").doesNotContain("Anna");
            Map<?, ?> d = JsonMapper.builder().build().readValue(json.out(), Map.class);
            assertThat(d.get("report")).isEqualTo("owners-report/1");
            assertThat((List<?>) d.get("identities")).hasSize(4).anySatisfy(r -> assertThat(((Map<?, ?>) r).get("name")).isEqualTo(evil));
            assertThat(run(environment, "--identivyr.owners-report.format=json").status()).isZero();

            Result text = run(environment, "--identivyr.owners-report.format=text");
            assertThat(text.status()).isZero();
            assertThat(text.out()).doesNotContain("Anna", "\u202e", "\u2028", "\u00a0")
                    .contains("\"app  k8s  k8s.service-account  a/fake  uid  E1  owner-employed\\u{202e}evil\\u{2028}\\u{a0}\\\\ \\\"x\\\" (y)\"")
                    .contains("the JSON format lists them all\n- 1 PostgreSQL roles that cannot log in (login-not-allowed)\n")
                    .contains("\nIDENTITIES: 3\n").contains("nobody verified it");
            assertThat(text.out().lines().filter(l -> l.startsWith("k8s"))).as("a forged row").isEmpty();
            assertThat(text.out().lines().filter(l -> l.startsWith("pg ") && l.contains("billing"))).singleElement().asString()
                    .contains("E1").contains("owner-employed").contains("current").contains("fresh");
            assertThat(text.out()).contains("NO VALID OWNER: NOT_DECLARED").contains("declared-personal");

            Result person = run(environment, "--identivyr.owners-report.person=E1", "--identivyr.owners-report.format=text");
            assertThat(person.out()).contains("Only what E1 is declared to answer for").contains("\nIDENTITIES: 2\n").contains("login-not-allowed").contains("compliant 3, violation 1")
                    .contains("without saying whose it is").doesNotContain("COUNTED AND NOT LISTED");

            Path target = directory.resolve("report.json");
            Map<String, String> toFile = new HashMap<>(environment);
            toFile.put("IDENTIVYR_OWNERS_REPORT", target.toString());
            assertThat(run(toFile)).isEqualTo(new Result(0, "", ""));
            assertThat(Files.readString(target)).startsWith("{").contains("owners-report/1");

            // PrintStream swallows the error of a full disk: whoever reads part of a register has to know.
            OutputStream full = new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    throw new IOException("no space left");
                }
            };
            assertThat(run(full, environment)).isEqualTo(new Result(1, "", "owners-report failed: IOException\n"));

            for (String wrong : List.of("--identivyr.owners-report.persn=E1", "--identivyr.owners-report.person=", "--identivyr.owners-report.person",
                    "--identivyr.owners-report.format=xml", "--identivyr.owner-report.person=E1", "--Identivyr.owners-report.person=E1", "--identivyr.ownersReport.person=E1",
                    "--identivir.owners-report.person=E1", "--identivyr.OWNERS_REPORT.person=E1", "--person=E1", "E1")) {
                assertThat(run(environment, wrong)).as(wrong).isEqualTo(refusal("option-not-valid"));
            }
            assertThat(run(environment, "--identivyr.owners-report.person=E1", "--identivyr.owners-report.person=E2")).isEqualTo(refusal("option-not-valid"));
            assertThat(run(environment, "--identivyr.owners-report.person=E7")).isEqualTo(refusal("person-not-found"));
            assertThat(run(Map.of())).isEqualTo(refusal("declarations-file-not-configured"));
            assertThat(run(environment, "--identivyr.identity.bounds.max-evaluation-time=1ns")).isEqualTo(refusal("correlation bound:max-evaluation-time"));
            assertThat(run(declared("{\"id\": \"secret-name\", \"id\": 1}"))).isEqualTo(refusal("declarations not-json-or-repeated-key at $"));
            assertThat(run(declared(valid.replace("\"hr\"", "\"secret-name\"")))).isEqualTo(refusal("people-source-is-not-the-authoritative-source"));
            assertThat(run(declared(valid.replace("\"clusters\":[]", "\"clusters\":[\"secret-name\"]")))).isEqualTo(refusal("declared-source-unknown"));
            assertThat(run(declared(valid.replace("\"directories\":[]", "\"directories\":[\"pg\"]").replace("\"databaseServers\"", "\"x\""))).status()).isEqualTo(3);
            Consumer<Result> failed = f -> {
                assertThat(f.status()).isEqualTo(1);
                assertThat(f.out()).isEmpty();
                assertThat(f.err()).startsWith("owners-report failed: ").doesNotContain("wrong", "password");
            };
            failed.accept(run(declared(valid), "--spring.datasource.password=wrong"));
            failed.accept(run(Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", directory.resolve("absent").toString())));
            assertThat(stored()).as("nothing was written").isEqualTo(before);
        }
    }
}
