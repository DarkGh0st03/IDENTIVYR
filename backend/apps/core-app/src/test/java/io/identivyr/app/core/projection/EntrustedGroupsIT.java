package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.BOUNDS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.guid;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.governance.OneLoad;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** G09 (ADR-051 point 23) through the real store, projection and history: a group of the directory, and what a midPoint decided. */
class EntrustedGroupsIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String OU = GovernanceEvaluatorIT.OU;
    private static final String AT = "source";
    private static final List<String> OBJECTS = List.of("midpoint.person", "midpoint.role", "midpoint.assignment", "midpoint.account",
            "midpoint.directory-group");
    private static final List<String> LINKS = List.of("midpoint.has-assignment", "midpoint.gives", "midpoint.has-role", "midpoint.has-account",
            "midpoint.projects-to");
    private static final String ROLE = guid("role sales");
    private static final Instant LONG_AGO = Instant.parse("2026-10-01T08:00:00Z");

    /** The directory and the midPoint that is entrusted with its group Sales. Ann has the role and is a member, bob neither. */
    static final class Company {

        final Enterprise x;
        final String mp = ProjectionLab.key("mp");
        final Map<String, Boolean> accounts = new LinkedHashMap<>();
        /** Of an account, whose it is in the HR data, if not of somebody active. */
        final Map<String, String> employees = new LinkedHashMap<>();
        final TreeSet<String> members = new TreeSet<>();
        /** Of a person of midPoint: whether active, when changed, and by role where it comes from. */
        final Map<String, Boolean> people = new LinkedHashMap<>();
        final Map<String, Instant> changed = new LinkedHashMap<>();
        final Map<String, String> origins = new TreeMap<>();
        final TreeSet<String> withoutAccount = new TreeSet<>();
        /** Facts of a person, or of an account ("mp ann"), instead of the usual ones. */
        final Map<String, Map<String, String>> said = new LinkedHashMap<>();

        Company(Enterprise x) {
            this.x = x;
            x.lab.configure(x.ad, "ad-1", "active-directory", "dom-1",
                    ProjectionLab.grant(OU, List.of("ad.user", "ad.computer", "ad.group"), List.of("ad.member-of", "ad.primary-group")));
            x.lab.configure(mp, "mp-1", "midpoint", "2026-01-01T00:00:00Z", ProjectionLab.grant(AT, OBJECTS, LINKS));
            List.of("ann", "bob", "carl", "dan", "eve", "fay", "gus").forEach(p -> x.employees.put("N-" + p, "active"));
            x.hrRun().publish();
            for (String p : List.of("ann", "bob")) {
                accounts.put(p, true);
                people.put(p, true);
                changed.put(p, LONG_AGO);
            }
            members.add("ann");
            origins.put("ann", "given");
            x.midpointGroups = List.of(Map.of("group", Map.of("source", x.ad, "name", "sales"), "midpoint", mp, "role", ROLE,
                    "reason", "r", "approvedBy", "a"));
        }

        Run directory() {
            Run run = x.lab.run(x.ad).connectorVersion("0.2.0");
            run.observed(OU, "ad.group", guid("sales"), Map.of("sam_account_name", "Sales"));
            accounts.forEach((a, on) -> {
                run.observed(OU, "ad.user", guid(a), Map.of("sam_account_name", a, "account_disabled", "" + !on,
                        "has_service_principal_name", "false", "employee_id", employees.getOrDefault(a, "N-" + a)));
                run.relationship(OU, "ad.primary-group", "ad.user", guid(a), "ad.group", guid("everybody"));
            });
            members.forEach(m -> run.relationship(OU, "ad.member-of", "ad.user", guid(m), "ad.group", guid("sales")));
            return run;
        }

        Run midpoint() {
            Run run = x.lab.run(mp);
            run.observed(AT, "midpoint.role", ROLE, Map.of("created_at", LONG_AGO.toString()));
            run.observed(AT, "midpoint.directory-group", guid("mp sales"), Map.of("directory_object_guid", guid("sales"), "exists", "true"));
            run.relationship(AT, "midpoint.projects-to", "midpoint.role", ROLE, "midpoint.directory-group", guid("mp sales"));
            people.forEach((p, on) -> {
                String person = guid("person " + p);
                run.observed(AT, "midpoint.person", person, facts(p, Map.of("effective_status", on ? "enabled" : "disabled",
                        "created_at", LONG_AGO.toString(), "modified_at", changed.get(p).toString())));
                if (!withoutAccount.contains(p)) {
                    run.observed(AT, "midpoint.account", guid("mp " + p), facts("mp " + p, Map.of("directory_object_guid", guid(p), "exists", "true",
                            "administrative_status", on ? "enabled" : "disabled")));
                    run.relationship(AT, "midpoint.has-account", "midpoint.person", person, "midpoint.account", guid("mp " + p));
                }
            });
            origins.forEach((p, origin) -> {
                String person = guid("person " + p);
                String assignment = person + "/1";
                run.observed(AT, "midpoint.assignment", assignment, Map.of("origin", origin, "to_role", "true"));
                run.relationship(AT, "midpoint.has-assignment", "midpoint.person", person, "midpoint.assignment", assignment);
                run.relationship(AT, "midpoint.gives", "midpoint.assignment", assignment, "midpoint.role", ROLE);
                run.relationship(AT, "midpoint.has-role", "midpoint.person", person, "midpoint.role", ROLE);
            });
            return run;
        }

        private Map<String, String> facts(String of, Map<String, String> usual) {
            Map<String, String> facts = new TreeMap<>(usual);
            facts.putAll(said.getOrDefault(of, Map.of()));
            return facts;
        }

        /** The directory, and a minute later midPoint, as it has to be. */
        Company read() {
            directory().publish();
            x.lab.advance(Duration.ofMinutes(1));
            midpoint().publish();
            x.lab.advance(Duration.ofMinutes(5));
            return this;
        }

        void changedNow(String person) {
            changed.put(person, x.lab.now);
        }

        /** What G09 says that is not that all is well. */
        List<String> answers() {
            return x.evaluate().assessments().stream().filter(a -> a.rule() == Rule.G09 && a.outcome() != Outcome.COMPLIANT)
                    .map(a -> a.outcome() + " " + who(a.object().nativeId()) + " " + a.reasons().stream().map(r -> r.code()).distinct().sorted().toList())
                    .sorted().toList();
        }
    }

    private static String who(String id) {
        for (String n : List.of("ann", "bob", "eve", "sales")) {
            if (id.equals(guid(n)) || id.equals(guid("person " + n))) {
                return (id.equals(guid(n)) ? "" : "person ") + n;
            }
        }
        return id;
    }

    private Company c;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void aCompany() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation");
        c = new Company(new Enterprise(DB).discover());
    }

    private void evaluate() throws SQLException {
        new GovernanceHistory(c.x.lab.dataSource).record(() -> c.x.evaluated(c.x.declarations(), BOUNDS));
        c.x.lab.advance(Duration.ofMinutes(1));
    }

    private void readAndEvaluate() throws SQLException {
        c.read();
        evaluate();
    }

    /** The last event of every finding of G09, as {@code object change severity problem}. */
    private static List<String> findings() {
        return JSON.readTree(DB.superuser("SELECT coalesce(json_agg(json_build_array(object_id, change, severity, document::json #>> '{detail,problem}')), '[]') "
                + "FROM identivyr.governance_finding WHERE rule = 'G09'")).valueStream().map(f -> who(f.get(0).asString()) + " " + f.get(1).asString() + " "
                + f.get(2).asString() + (f.get(3).isNull() ? "" : " " + f.get(3).asString())).sorted().toList();
    }

    private static JsonNode detail(String object) {
        return JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_finding WHERE rule = 'G09' AND object_id = '" + object + "'")).get("detail");
    }

    @Test
    @DisplayName("Who midPoint gave the role is a member, who it did not is not: nothing to say, and both controls answer")
    void asDecided() {
        c.read();
        Evaluation e = c.x.evaluate();
        assertThat(e.findings()).isEmpty();
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G09).map(Assessment::outcome)).as("two accounts and one person, two states")
                .hasSize(5).containsOnly(Outcome.COMPLIANT);
        for (String source : List.of(c.x.ad, c.mp)) {
            assertThat(c.x.assessment(e, Rule.G05, source, "governance.control", "G09").outcome()).isEqualTo(Outcome.COMPLIANT);
        }
        Assessment ann = c.x.assessment(e, Rule.G09, c.x.ad, "ad.user", guid("ann"));
        var stored = c.x.lab.object(c.mp, "midpoint.person", guid("person ann")).latestObservation();
        assertThat(ann.evidence()).anySatisfy(p -> assertThat(p.observed().observationId()).isEqualTo(stored.observationId()));
        assertThat(e.epochs()).containsKey(c.mp);
    }

    @Test
    @DisplayName("A member whom midPoint did not give the role is one finding until midPoint gives it, or takes them out of the group")
    void aMemberTooMany() throws SQLException {
        c.members.add("bob");
        readAndEvaluate();
        assertThat(findings()).containsExactly("bob OPENED HIGH NOT_GIVEN_BY_MIDPOINT");
        JsonNode d = detail(guid("bob"));
        assertThat(d.get("kind").asString()).isEqualTo("entrusted-membership");
        assertThat(d.get("group").toString()).contains(guid("sales"));
        assertThat(d.get("role").toString()).contains(ROLE);
        assertThat(d.get("person").toString()).contains(guid("person bob"));
        assertThat(d.get("answerDigest").asString()).isNotBlank();
        GovernanceReader reader = new GovernanceReader(c.x.lab.dataSource, Clock.systemUTC());
        assertThat(reader.findings(new Filter(Optional.of("G09"), Optional.empty(), State.OPEN, Optional.empty()), Optional.empty(), 200).findings()).hasSize(1);

        c.origins.put("bob", "from-directory");
        c.changedNow("bob");
        c.x.lab.advance(Duration.ofMinutes(10));
        readAndEvaluate();
        assertThat(findings()).as("midPoint only took over what it found").containsExactly("bob CHANGED HIGH COPIED_FROM_DIRECTORY");
        c.origins.put("bob", "by-rule");
        c.changedNow("bob");
        c.x.lab.advance(Duration.ofMinutes(10));
        readAndEvaluate();
        assertThat(findings()).containsExactly("bob CLOSED_COMPLIANT HIGH");
        c.origins.remove("bob");
        c.changedNow("bob");
        c.x.lab.advance(Duration.ofMinutes(10));
        readAndEvaluate();
        assertThat(findings()).containsExactly("bob OPENED HIGH NOT_GIVEN_BY_MIDPOINT");
        c.members.remove("bob");
        readAndEvaluate();
        assertThat(findings()).containsExactly("bob CLOSED_COMPLIANT HIGH");
    }

    @Test
    @DisplayName("Who has the role and is not a member, with an account and without one")
    void aMemberTooFew() throws SQLException {
        c.members.remove("ann");
        c.people.put("eve", true);
        c.changed.put("eve", LONG_AGO);
        c.withoutAccount.add("eve");
        c.origins.put("eve", "by-rule");
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann OPENED MEDIUM GIVEN_BUT_MISSING", "person eve OPENED MEDIUM GIVEN_BUT_MISSING");
        assertThat(detail(guid("person eve")).get("account").isNull()).isTrue();
        assertThat(detail(guid("person eve")).get("answerDigest").isNull()).isTrue();
        // midPoint makes her account, and puts both in the group. A moment later nothing can be said of her yet.
        c.members.add("ann");
        c.withoutAccount.remove("eve");
        c.accounts.put("eve", true);
        c.members.add("eve");
        c.changedNow("eve");
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann CLOSED_COMPLIANT MEDIUM", "person eve NOT_VERIFIABLE MEDIUM");
        c.x.lab.advance(Duration.ofMinutes(10));
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann CLOSED_COMPLIANT MEDIUM", "person eve CLOSED_COMPLIANT MEDIUM");
    }

    @Test
    @DisplayName("An account that somebody else enabled or disabled")
    void theStateOfAnAccount() throws SQLException {
        c.people.put("ann", false);
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann OPENED HIGH ENABLED_AGAINST_MIDPOINT");
        assertThat(detail(guid("ann")).toString()).startsWith("{\"kind\":\"entrusted-account\"").contains(guid("mp ann"), guid("person ann"));
        c.people.put("ann", true);
        c.accounts.put("ann", false);
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann CHANGED MEDIUM DISABLED_AGAINST_MIDPOINT");
        c.accounts.put("ann", true);
        readAndEvaluate();
        assertThat(findings()).containsExactly("ann CLOSED_COMPLIANT MEDIUM");
    }

    @Test
    @DisplayName("midPoint read before the directory, or changed meanwhile, decides nothing")
    void theOrderOfTheReadings() {
        c.members.add("bob");
        c.midpoint().publish();
        c.x.lab.advance(Duration.ofMinutes(1));
        c.directory().publish();
        c.x.lab.advance(Duration.ofMinutes(1));
        assertThat(c.answers()).hasSize(5).allMatch(a -> a.startsWith("NOT_EVALUABLE") && a.contains("midpoint-read-before-directory"));
        c.midpoint().publish();
        assertThat(c.answers()).containsExactly("VIOLATION bob []");
        c.changedNow("bob");
        c.read();
        assertThat(c.answers()).hasSize(2).allMatch(a -> a.equals("NOT_EVALUABLE bob [midpoint-changed-since-directory-was-read]"));
    }

    @Test
    @DisplayName("An origin that nobody knows is not that somebody gave it")
    void anUnknownOrigin() {
        for (String origin : List.of("unknown", "initial", "something new")) {
            c.origins.put("ann", origin);
            c.read();
            assertThat(c.answers()).as(origin).containsExactly("NOT_EVALUABLE ann [midpoint-origin-not-known]");
        }
    }

    @Test
    @DisplayName("An account that midPoint takes for deleted, or has yet to make, and that is in the directory")
    void anAccountThatMidpointDoesNotSee() {
        for (Map<String, String> how : List.of(Map.of("dead", "true"), Map.of("exists", "false"))) {
            c.said.put("mp ann", how);
            c.read();
            assertThat(c.answers()).as(how.toString()).containsExactly("NOT_EVALUABLE ann [midpoint-account-not-there]",
                    "NOT_EVALUABLE ann [midpoint-account-not-there]", "NOT_EVALUABLE person ann [midpoint-account-not-there]");
        }
        // Gone from the directory too: then she has no account at all, and is not in the group.
        c.accounts.remove("ann");
        c.members.remove("ann");
        c.read();
        assertThat(c.answers()).containsExactly("ABSENT ann [not-in-complete-reading]", "ABSENT ann [not-in-complete-reading]", "VIOLATION person ann []");
    }

    @Test
    @DisplayName("Somebody archived need not be a member, whatever an administrator set for them")
    void archived() {
        c.members.remove("ann");
        c.said.put("ann", Map.of("effective_status", "archived", "administrative_status", "enabled"));
        c.read();
        assertThat(c.answers()).isEmpty();
        c.said.put("ann", Map.of("effective_status", "enabled", "administrative_status", "disabled"));
        c.read();
        assertThat(c.answers()).containsExactly("VIOLATION ann []");
    }

    @Test
    @DisplayName("Somebody whom midPoint deleted, and who is still a member")
    void deletedInMidpoint() {
        c.members.add("bob");
        c.read();
        c.people.remove("bob");
        c.x.lab.advance(Duration.ofMinutes(10));
        c.directory().publish();
        c.x.lab.advance(Duration.ofMinutes(1));
        c.midpoint().publish();
        assertThat(c.x.evaluate().findings()).singleElement().satisfies(f -> {
            assertThat(f.rule()).isEqualTo(Rule.G09);
            assertThat(f.object().nativeId()).isEqualTo(guid("bob"));
            assertThat(f.qualifications()).extracting(r -> r.code()).containsExactly("no-longer-in-midpoint");
        });
    }

    @Test
    @DisplayName("A partial, failed, old, narrowed or missing reading of either opens nothing and closes nothing, and the control says so")
    void weakReadings() throws SQLException {
        assertThat(c.x.evaluate().findings()).as("never read").allMatch(f -> f.rule() == Rule.G05).filteredOn(f -> f.object().nativeId().equals("G09")).hasSize(2);
        for (String how : List.of("partial people", "partial links", "failed", "old", "narrowed", "partial directory")) {
            aCompany();
            c.members.add("bob");
            readAndEvaluate();
            assertThat(findings()).as(how).containsExactly("bob OPENED HIGH NOT_GIVEN_BY_MIDPOINT");
            // By now he is out of the group and ann has lost the role, but no reading can say so.
            c.members.remove("bob");
            c.origins.clear();
            if (how.equals("partial directory")) {
                c.directory().status(OU, "ad.member-of", CoverageStatus.PARTIAL).publish();
                c.x.lab.advance(Duration.ofMinutes(1));
                c.midpoint().publish();
            } else {
                c.directory().publish();
                c.x.lab.advance(Duration.ofMinutes(1));
                switch (how) {
                    case "partial people" -> c.midpoint().status(AT, "midpoint.person", CoverageStatus.PARTIAL).publish();
                    case "partial links" -> c.midpoint().status(AT, "midpoint.gives", CoverageStatus.PARTIAL).publish();
                    case "failed" -> c.midpoint().fail();
                    case "old" -> c.x.lab.advance(Duration.ofDays(30));
                    default -> {
                        c.x.lab.configure(c.mp, "mp-1", "midpoint", "2026-01-01T00:00:00Z", ProjectionLab.grant(AT, OBJECTS, LINKS.subList(0, 4)));
                        c.x.lab.advance(Duration.ofMinutes(5));
                    }
                }
            }
            evaluate();
            assertThat(findings()).as(how).containsExactly("bob NOT_VERIFIABLE HIGH");
            assertThat(DB.superuser("SELECT count(*) FROM identivyr.governance_finding WHERE rule = 'G05' AND object_id = 'G09' AND change = 'OPENED'"))
                    .as(how).isNotEqualTo("0");
        }
    }

    @Test
    @DisplayName("Findings end as withdrawn when no group is entrusted any more, and wait if the declarations do not speak of it")
    void withdrawn() throws SQLException {
        c.members.add("bob");
        readAndEvaluate();
        c.x.midpointGroups = null;
        evaluate();
        assertThat(findings()).containsExactly("bob NOT_VERIFIABLE HIGH");
        c.x.midpointGroups = List.of();
        evaluate();
        assertThat(findings()).containsExactly("bob CLOSED_ABSENT HIGH");
        assertThat(DB.superuser("SELECT document FROM identivyr.governance_finding WHERE rule = 'G09'"))
                .isEqualTo("{\"reasons\":[{\"code\":\"entrustment-withdrawn\",\"detail\":\"\"}],\"evidence\":[],\"coverage\":[]}");
        assertThat(c.x.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G09 || a.object().nativeId().equals("G09"));
    }

    @Test
    @DisplayName("People who cannot be judged are one entry for each reason, with their number")
    void notEvaluableIsGrouped() throws SQLException {
        for (int i = 0; i < 40; i++) {
            c.accounts.put("u" + i, true);
            c.people.put("u" + i, true);
            c.changed.put("u" + i, LONG_AGO);
        }
        c.directory().publish();
        c.x.lab.advance(Duration.ofMinutes(1));
        c.midpoint().status(AT, "midpoint.person", CoverageStatus.PARTIAL).publish();
        evaluate();
        JsonNode document = JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1"));
        List<JsonNode> entries = document.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G09")).toList();
        int count = document.get("assessments").valueStream().filter(a -> a.get("rule").asString().equals("G09") && a.get("outcome").asString().equals("NOT_EVALUABLE"))
                .mapToInt(a -> a.get("count").asInt()).sum();
        assertThat(count).isGreaterThanOrEqualTo(84);
        assertThat(entries).hasSizeLessThanOrEqualTo(4);
        assertThat(entries.stream().mapToInt(n -> n.has("count") ? n.get("count").asInt() : 1).sum()).isEqualTo(count);
    }

    /** One role, one group and their link; two people, two accounts and two links; one assignment with three links. */
    @Test
    @DisplayName("The midPoints have their own bound: exactly at it they are read, one above they are left out and the others are judged")
    void bounds() {
        c.read();
        int items = 3 + 6 + 4;
        assertThat(with(items, 1).evaluate(c.x.declarations()).evaluation().findings()).isEmpty();
        assertThat(with(items, 500).evaluate(c.x.declarations()).evaluation().findings()).isEmpty();
        Evaluated without = with(items - 1, 500).evaluate(c.x.declarations());
        assertThat(without.overBound()).isEqualTo(Map.of(c.mp, Set.of("midpoints-too-many-items")));
        assertThat(without.evaluation().findings()).isNotEmpty().allSatisfy(f -> {
            assertThat(f.rule()).isEqualTo(Rule.G05);
            assertThat(((Finding.ControlNotEvaluable) f.detail()).control()).isEqualTo(Rule.G09);
        }).anySatisfy(f -> assertThat(((Finding.ControlNotEvaluable) f.detail()).coverageProblems())
                .contains(new Reason("source-over-bound", "midpoints-too-many-items")));
        assertThat(without.evaluation().assessments().stream().filter(a -> a.rule() == Rule.G09)).isNotEmpty()
                .allMatch(a -> a.outcome() == Outcome.NOT_EVALUABLE);
        // The report of the owners does not read them.
        assertThat(OwnersReport.report(with(1, 500), c.x.declarations(), Optional.empty()).whole()).isNotNull();
    }

    @Test
    @DisplayName("The answers are those of one load of everything, the midPoint included")
    void asWithOneLoad() {
        c.members.add("bob");
        c.read();
        Evaluation e = with(1000, 500).evaluate(c.x.declarations()).evaluation();
        assertThat(e.findings()).extracting(Finding::rule).containsExactly(Rule.G09);
        assertThat(e).isEqualTo(OneLoad.evaluate(with(1000, 500), c.x.declarations()));
    }

    @Test
    @DisplayName("A midPoint above its bound closes no finding of G09 and opens none; the first evaluation that reads it goes on")
    void leftOutNothingCloses() throws SQLException {
        c.members.add("bob");
        readAndEvaluate();
        c.members.remove("bob");
        c.members.remove("ann");
        c.read();
        new GovernanceHistory(c.x.lab.dataSource).record(() -> with(5, 500).evaluate(c.x.declarations()));
        assertThat(findings()).containsExactly("bob NOT_VERIFIABLE HIGH");
        c.x.lab.advance(Duration.ofMinutes(1));
        evaluate();
        assertThat(findings()).containsExactly("ann OPENED MEDIUM GIVEN_BUT_MISSING", "bob CLOSED_COMPLIANT HIGH");
    }

    private GovernanceEvaluator with(int items, int page) {
        return new GovernanceEvaluator(c.x.lab.projection(), c.x.identity(), BOUNDS, BOUNDS, new Bounds(10, items, 1000, page, Duration.ofMinutes(1)),
                DirectoryMembershipEvaluator.DEFAULT_MAX_STEPS);
    }

    @Test
    @DisplayName("A source that is not a midPoint is refused, and one never configured is told apart")
    void anotherKindOfSource() {
        c.read();
        Map<String, Object> entry = new LinkedHashMap<>(Map.of("group", Map.of("source", c.x.ad, "name", "sales"), "role", ROLE, "reason", "r", "approvedBy", "a"));
        // A cluster that the declarations do not name: otherwise they would be refused for giving a source two roles.
        String cluster = new Enterprise(c.x.lab).k8s;
        Map.of(cluster, "declared-source-of-another-kind", "nowhere", "declared-source-unknown").forEach((other, code) -> {
            entry.put("midpoint", other);
            c.x.midpointGroups = List.of(entry);
            assertThatThrownBy(() -> c.x.evaluate()).as(other).isInstanceOfSatisfying(RefusedException.class, e -> assertThat(e.code()).isEqualTo(code));
        });
    }
}
