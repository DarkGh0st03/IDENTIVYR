package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.DirectoryMembershipReport;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Uncertainty;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M2-8 over the real projection, as the unmodified runtime role: what the store makes of a run decides the answers. */
class DirectoryMembershipReportIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String CORP = "subtree:ou=corp";
    static final String IT = "subtree:ou=it";
    static final List<String> OBJECTS = List.of("ad.user", "ad.computer", "ad.group", "ad.organizational-unit");
    static final List<String> LINKS = List.of("ad.member-of", "ad.primary-group");

    private static ProjectionLab lab(String source) {
        return new ProjectionLab(DB).configure(source, "ad-1", "active-directory", "S-1-5-21-1-2-3", grant(CORP, OBJECTS, LINKS),
                grant(IT, OBJECTS, LINKS));
    }

    private static String id(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    /** ann in team, team in division; bob in nothing but the group of everybody, which is outside the subtrees. */
    private static Run run(ProjectionLab lab, String source, ConsistencyClass consistency) {
        Uncertainty[] marks = consistency == ConsistencyClass.FUZZY ? new Uncertainty[] {Uncertainty.CONCURRENT_CHANGE_POSSIBLE} : new Uncertainty[0];
        Run run = lab.run(source).connectorVersion("0.2.0");
        for (String p : List.of(CORP, IT)) {
            OBJECTS.forEach(t -> run.consistency(p, t, consistency));
            LINKS.forEach(t -> run.consistency(p, t, consistency));
        }
        for (String u : List.of("ann", "bob")) {
            run.object(CORP, "ad.user", id(u), Set.of(marks), "account_disabled", String.valueOf(u.equals("ann")));
            run.relationship(CORP, "ad.primary-group", "ad.user", id(u), "ad.group", id("everybody"), marks);
        }
        run.object(CORP, "ad.group", id("team"), Set.of(marks), "group_scope", "global", "security_enabled", "true");
        run.object(IT, "ad.group", id("division"), Set.of(marks), "group_scope", "universal", "security_enabled", "true");
        run.relationship(CORP, "ad.member-of", "ad.user", id("ann"), "ad.group", id("team"), marks);
        run.relationship(IT, "ad.member-of", "ad.group", id("team"), "ad.group", id("division"), marks);
        return run;
    }

    private static Map<String, Object> report(ProjectionLab lab, String source, int maxQuestions) {
        return DirectoryMembershipReport.report(new SourceLoader(lab.projection(), new Bounds(1, 1000, 100, 500, Duration.ofMinutes(1))), source,
                maxQuestions);
    }

    @SuppressWarnings("unchecked")
    private static String answer(Map<String, Object> report, String principal, String group) {
        return ((List<Map<String, Object>>) report.get("answers")).stream().filter(a -> a.get("id").equals(id(principal)))
                .flatMap(a -> ((Map<String, List<String>>) a.get("groups")).entrySet().stream()).filter(e -> e.getValue().contains(id(group)))
                .map(Map.Entry::getKey).reduce((a, b) -> a + "," + b).orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Integer> reasons(Map<String, Object> report) {
        return (Map<String, Integer>) report.get("unknown_answers_by_reason");
    }

    @Test
    @DisplayName("A complete bracketed run decides every question, although the group of everybody was not observed")
    void complete() {
        String s = ProjectionLab.key("ad-members");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.BRACKETED).publish();
        Map<String, Object> r = report(lab, s, 8);
        assertThat(answer(r, "ann", "team")).isEqualTo("CONFIRMED");
        assertThat(answer(r, "ann", "division")).isEqualTo("CONFIRMED");
        assertThat(answer(r, "team", "division")).isEqualTo("CONFIRMED");
        assertThat(answer(r, "bob", "division")).isEqualTo("DENIED");
        assertThat(answer(r, "division", "team")).isEqualTo("DENIED");
        assertThat(r.get("counts")).isEqualTo(Map.of("CONFIRMED", 3, "DENIED", 5));
        assertThat(r.get("answers").toString()).contains("account_disabled=true");
    }

    @Test
    @DisplayName("One partial member list takes every DENIED of the run away, and no CONFIRMED")
    void partial() {
        String s = ProjectionLab.key("ad-partial");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.BRACKETED).status(IT, "ad.member-of", CoverageStatus.PARTIAL).publish();
        Map<String, Object> r = report(lab, s, 8);
        assertThat(answer(r, "ann", "team")).isEqualTo("CONFIRMED");
        assertThat(answer(r, "ann", "division")).as("what a partial entry holds is uncertain").isEqualTo("CONFIRMED_UNCERTAIN");
        assertThat(answer(r, "bob", "division")).isEqualTo("UNKNOWN");
        // Its own list was read whole, but the store accepts an absence only from a run that is complete as a whole.
        assertThat(answer(r, "bob", "team")).isEqualTo("UNKNOWN");
        assertThat(r.get("counts")).isEqualTo(Map.of("CONFIRMED", 1, "CONFIRMED_UNCERTAIN", 2, "UNKNOWN", 5));
        assertThat(reasons(r).keySet()).anyMatch(k -> k.startsWith("coverage-partial") && k.contains(IT))
                .anyMatch(k -> k.startsWith("coverage-complete-not-eligible") && k.contains(CORP));
    }

    @Test
    @DisplayName("A fuzzy run confirms with uncertainty and denies nothing")
    void fuzzy() {
        String s = ProjectionLab.key("ad-fuzzy");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.FUZZY).publish();
        assertThat(report(lab, s, 8).get("counts")).isEqualTo(Map.of("CONFIRMED_UNCERTAIN", 3, "UNKNOWN", 5));
    }

    @Test
    @DisplayName("A membership that a later complete run did not find is no longer one")
    void removed() {
        String s = ProjectionLab.key("ad-removed");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.BRACKETED).publish();
        lab.advance(Duration.ofMinutes(5));
        Run second = run(lab, s, ConsistencyClass.BRACKETED);
        second.relationships.removeIf(x -> x.from().nativeId().value().equals(id("team")));
        second.publish();
        Map<String, Object> r = report(lab, s, 8);
        assertThat(answer(r, "ann", "team")).isEqualTo("CONFIRMED");
        assertThat(answer(r, "ann", "division")).isEqualTo("DENIED");
    }

    @Test
    @DisplayName("After a failed run the older evidence still confirms, and says what it is")
    void failedAfterwards() {
        String s = ProjectionLab.key("ad-failed");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.BRACKETED).publish();
        lab.advance(Duration.ofMinutes(5));
        run(lab, s, ConsistencyClass.BRACKETED).fail();
        Map<String, Object> r = report(lab, s, 8);
        assertThat(r.get("counts").toString()).doesNotContain("DENIED");
        assertThat(answer(r, "ann", "division")).startsWith("CONFIRMED");
    }

    @Test
    @DisplayName("What a connector before 0.2.0 read decides nothing, until a later one has completed a discovery")
    void supersededConnector() {
        String s = ProjectionLab.key("ad-superseded");
        ProjectionLab lab = lab(s);
        run(lab, s, ConsistencyClass.BRACKETED).connectorVersion("0.1.0").publish();
        Map<String, Object> old = report(lab, s, 8);
        assertThat(old.get("counts")).isEqualTo(Map.of("UNKNOWN", 8));
        assertThat(reasons(old)).containsEntry("evidence-from-superseded-connector", 8);
        // The new version is installed, and its first discovery fails: nothing is better known.
        lab.advance(Duration.ofMinutes(5));
        run(lab, s, ConsistencyClass.BRACKETED).fail();
        assertThat(report(lab, s, 8).get("counts")).isEqualTo(Map.of("UNKNOWN", 8));
        // One that read some lists: what it saw is confirmed, and the rest stays open.
        lab.advance(Duration.ofMinutes(5));
        run(lab, s, ConsistencyClass.BRACKETED).status(IT, "ad.member-of", CoverageStatus.PARTIAL).publish();
        assertThat(report(lab, s, 8).get("counts")).isEqualTo(Map.of("CONFIRMED", 1, "CONFIRMED_UNCERTAIN", 2, "UNKNOWN", 5));
        lab.advance(Duration.ofMinutes(5));
        run(lab, s, ConsistencyClass.BRACKETED).publish();
        Map<String, Object> now = report(lab, s, 8);
        assertThat(now.get("counts")).isEqualTo(Map.of("CONFIRMED", 3, "DENIED", 5));
        // An older connector started again by mistake takes everything back.
        lab.advance(Duration.ofMinutes(5));
        run(lab, s, ConsistencyClass.BRACKETED).connectorVersion("0.1.9").publish();
        assertThat(report(lab, s, 8).get("counts")).isEqualTo(Map.of("UNKNOWN", 8));
    }

    @Test
    @DisplayName("Refused, never UNKNOWN: an unknown source, another kind of source, one question above the bound")
    void refused() {
        String s = ProjectionLab.key("ad-refused");
        ProjectionLab lab = lab(s).configure(s + "-k", "k8s-1", "kubernetes", "uid", grant("namespace:a", List.of("k8s.role"), List.of()));
        run(lab, s, ConsistencyClass.BRACKETED).publish();
        lab.run(s + "-k").object("namespace:a", "k8s.role", "r").publish();
        assertThat(report(lab, s, 8)).doesNotContainKey("refused");
        assertThat(report(lab, s, 7)).doesNotContainKey("answers").extractingByKey("refused").asString().contains("too-many-questions");
        assertThat(report(lab, s + "-k", 8).get("refused")).asString().contains("not-an-active-directory-source");
        assertThat(report(lab, s + "-none", 8).get("refused")).asString().contains("unknown-source");
    }
}
