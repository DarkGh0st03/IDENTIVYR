package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.InverseData.guid;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.InverseAccessReport;
import io.identivyr.app.core.access.InverseAccessReport.Question;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M2-9 over the real projection, as the unmodified runtime role: one question for each kind of source. */
class InverseAccessReportIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final Bounds BOUNDS = new Bounds(1, 5_000, 1_000, 500, Duration.ofMinutes(1));

    private static Map<String, Object> report(ProjectionLab lab, Question q, int maxCandidates) {
        return InverseAccessReport.report(new SourceLoader(lab.projection(), BOUNDS), q, maxCandidates, InverseEvaluator.MAX_WORK);
    }

    private static Question members(String source, String group) {
        return new Question(source, "member", "ad.group", guid(group));
    }

    @SuppressWarnings("unchecked")
    private static List<String> ids(Map<String, Object> report, String group) {
        return ((List<Map<String, Object>>) report.get(group)).stream().map(l -> l.get("type") + " " + l.get("id")).toList();
    }

    @Test
    @DisplayName("Active Directory: the members of a group, and the notice that accounts nobody read may be members too")
    void directory() {
        String s = ProjectionLab.key("inverse-ad");
        ProjectionLab lab = InverseData.directory(new ProjectionLab(DB), s);
        InverseData.directory(lab, s, 6, 5, 1).publish();
        // g1 holds g4, the primary group of everybody; g3 is in g0 only.
        Map<String, Object> all = report(lab, members(s, "g1"), 11);
        assertThat(ids(all, "confirmed")).hasSize(7).contains("ad.group " + guid("g4"), "ad.user " + guid("u0"), "ad.user " + guid("u5"));
        assertThat(all.get("counts")).isEqualTo(Map.of("subjects", 11, "CONFIRMED", 7, "POTENTIAL", 0, "UNKNOWN", 0, "DENIED", 4, "NOT_EVALUATED", 0));
        assertThat(all.get("subject_set").toString()).contains("subject-set-not-enumerable", "primary-group-not-observed");
        assertThat(report(lab, members(s, "g1"), 10)).doesNotContainKeys("confirmed", "unknown", "counts").extractingByKey("refused").asString()
                .contains("inverse-max-candidates");
    }

    @Test
    @DisplayName("Active Directory: after a partial run a subject that was denied is listed as UNKNOWN")
    void partial() {
        String s = ProjectionLab.key("inverse-partial");
        ProjectionLab lab = InverseData.directory(new ProjectionLab(DB), s);
        InverseData.directory(lab, s, 6, 5, 1).status(InverseData.CORP, "ad.member-of", CoverageStatus.PARTIAL).publish();
        Map<String, Object> r = report(lab, members(s, "g1"), 1_000);
        assertThat(r.get("counts")).isEqualTo(Map.of("subjects", 11, "CONFIRMED", 7, "POTENTIAL", 0, "UNKNOWN", 4, "DENIED", 0, "NOT_EVALUATED", 0));
        assertThat(r.get("subject_set").toString()).contains("coverage-partial");
    }

    @Test
    @DisplayName("Kubernetes: accounts, users and groups; the set of the users is never complete")
    void kubernetes() {
        String s = ProjectionLab.key("inverse-k8s");
        ProjectionLab lab = InverseData.cluster(new ProjectionLab(DB), s, 2);
        InverseData.cluster(lab, s, 2, 10, 3, 24).publish();
        Map<String, Object> r = report(lab, new Question(s, "get", "k8s.resource-request", "[\"\",\"secrets\",\"\",\"ns0\",\"x\"]"), 1_000);
        // Bindings 0 and 12 are of the cluster, 6 and 18 of ns0; each gives role0, which reads secrets.
        assertThat(ids(r, "confirmed")).containsExactly("k8s.user external0", "k8s.user system:serviceaccount:ns0:sa2", "k8s.user system:serviceaccount:ns0:sa4",
                "k8s.user system:serviceaccount:ns0:sa6");
        assertThat(ids(r, "unknown")).as("a user is never denied, a group is").containsExactly("k8s.user external20");
        assertThat(((List<?>) r.get("unknown")).getFirst().toString()).as("in which group they would have to be").contains("open_conditions=[");
        assertThat(r.get("counts")).isEqualTo(Map.of("subjects", 13, "CONFIRMED", 4, "POTENTIAL", 0, "UNKNOWN", 1, "DENIED", 8, "NOT_EVALUATED", 0));
        assertThat(r.get("subject_set").toString()).contains("subject-set-not-enumerable", "user-groups-not-observed").doesNotContain("coverage-");
    }

    @Test
    @DisplayName("PostgreSQL: roles and PUBLIC, and a set of subjects that is complete")
    void postgresql() {
        String s = ProjectionLab.key("inverse-pg");
        ProjectionLab lab = InverseData.database(new ProjectionLab(DB), s);
        InverseData.database(lab, s, 6, 2, 1).publish();
        Map<String, Object> r = report(lab, new Question(s, "SELECT", "pg.relation", "schema:app.s/5.40000"), 1_000);
        // Granted to 20000, of which every other role is a member.
        assertThat(ids(r, "confirmed")).containsExactly("pg.role 10", "pg.role 20000", "pg.role 20001", "pg.role 20002", "pg.role 20003", "pg.role 20004",
                "pg.role 20005", "pg.role 6181");
        assertThat(r.get("counts")).isEqualTo(Map.of("subjects", 22, "CONFIRMED", 8, "POTENTIAL", 0, "UNKNOWN", 0, "DENIED", 14, "NOT_EVALUATED", 0));
        assertThat(r.get("subject_set")).isEqualTo(Map.of("enumerable", true));
        assertThat(r).doesNotContainKey("not_evaluated");
        assertThat(r.get("denied_answers_by_reason").toString()).contains("indirect-paths-not-modelled=14");
        // With little work the rest is named, never denied, and the set is not complete any more.
        Map<String, Object> some = InverseAccessReport.report(new SourceLoader(lab.projection(), BOUNDS),
                new Question(s, "SELECT", "pg.relation", "schema:app.s/5.40000"), 1_000, 20);
        Map<?, ?> counts = (Map<?, ?>) some.get("counts");
        assertThat(ids(some, "not_evaluated")).isNotEmpty().hasSize((int) counts.get("NOT_EVALUATED")).doesNotContainAnyElementsOf(ids(some, "confirmed"));
        assertThat(counts.get("subjects")).isEqualTo(22);
        assertThat(some.get("subject_set").toString()).contains("subject-set-not-enumerable", "work-limit-reached");
        Map<String, Object> connect = report(lab, new Question(s, "CONNECT", "pg.database", "5"), 1_000);
        assertThat(ids(connect, "confirmed")).contains("pg.public PUBLIC").hasSize(22);
    }

    @Test
    @DisplayName("One question opens one session of the projection, and reads the source once, whatever the number of subjects")
    void oneLoad() {
        String s = ProjectionLab.key("inverse-load");
        ProjectionLab lab = InverseData.directory(new ProjectionLab(DB), s);
        InverseData.directory(lab, s, 60, 5, 1).publish();
        CurrentStateProjection real = lab.projection();
        AtomicInteger sessions = new AtomicInteger();
        CurrentStateProjection counted = (CurrentStateProjection) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {CurrentStateProjection.class},
                (self, method, args) -> {
                    sessions.incrementAndGet();
                    return method.invoke(real, args);
                });
        Map<String, Object> r = InverseAccessReport.report(new SourceLoader(counted, BOUNDS), members(s, "g1"), 1_000, InverseEvaluator.MAX_WORK);
        assertThat(r.get("counts").toString()).contains("subjects=65");
        assertThat(sessions).hasValue(1);
    }

    @Test
    @DisplayName("Refused, never an empty list: an unknown source, a source without an evaluator, a question that is none")
    void refused() {
        String s = ProjectionLab.key("inverse-refused");
        ProjectionLab lab = InverseData.directory(new ProjectionLab(DB), s).configure(s + "-hr", "hr-1", "hr-csv", "hr", grant("cluster", List.of("hr.employee"),
                List.of()));
        InverseData.directory(lab, s, 2, 3, 1).publish();
        lab.run(s + "-hr").object("cluster", "hr.employee", "1").publish();
        assertThat(report(lab, members(s + "-none", "g1"), 9).get("refused")).asString().contains("unknown-source");
        assertThat(report(lab, members(s + "-hr", "g1"), 9).get("refused")).asString().contains("no-evaluator-for-this-source");
        for (Question q : List.of(new Question(s, "read", "ad.group", guid("g1")), new Question(s, "member", "ad.user", guid("u1")),
                new Question(s, "member", "ad.group", "CN=g1"), new Question(s, " ", "ad.group", guid("g1")))) {
            assertThat(report(lab, q, 9).get("refused")).as("%s", q).asString().contains("not-a-question-of-this-source");
        }
    }
}
