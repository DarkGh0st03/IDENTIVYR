package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ExpectedResults.Runs;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Uncertainty;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The current-state projection against real PostgreSQL (M1.4b): every scenario of the independent
 * expected-results matrix is built through the observation store, on a controlled clock, and every row
 * of the matrix is checked. The matrix is the reference; see {@code projection/expected-results.csv}.
 */
class CurrentStateProjectionIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();

    static final String EMP = "hr.employee";
    static final String DEPT = "hr.department";
    static final String ROLE = "k8s.role";
    static final String BINDING = "k8s.role-binding";
    static final String SA = "k8s.service-account";
    static final String BINDS = "k8s.binds-role";
    static final String SUBJECT = "k8s.subject-service-account";

    private static final Set<String> VERIFIED = new TreeSet<>();
    private static int rows;

    @AfterAll
    static void everyScenarioOfTheMatrixWasChecked() {
        assertThat(VERIFIED).containsExactlyInAnyOrderElementsOf(ExpectedResults.scenarios());
        System.out.println("[projection matrix] " + VERIFIED.size() + " scenarios, " + rows + " rows checked");
    }

    private static void verify(String scenario, ProjectionLab lab, String source, Runs runs) {
        rows += ExpectedResults.verify(scenario, lab, source, runs);
        VERIFIED.add(scenario);
        List<RelationshipState> alone = lab.relationships(source);
        assertThat(lab.<List<RelationshipState>>read(s -> {
            s.objects(source, Optional.empty(), 1000);
            return s.relationships(source, Optional.empty(), 1000);
        })).as("%s: the objects read before change nothing", scenario).isEqualTo(alone);
        assertThat(lab.<List<RelationshipState>>read(s -> {
            s.objects(source, Optional.empty(), 1);
            return s.relationships(source, Optional.empty(), 1000);
        })).as("%s: nor does a part of them", scenario).isEqualTo(alone);
    }

    // --- Lab sources -------------------------------------------------------------------------------

    private static ProjectionLab hr(String source) {
        return new ProjectionLab(DB).configure(source, "hr-1", "hr-csv", null, grant("source", List.of(EMP, DEPT), List.of()));
    }

    private static ProjectionLab kubernetes(String source, String... namespaces) {
        ProjectionLab lab = new ProjectionLab(DB);
        return lab.configure(source, "k8s-1", "kubernetes", "uid-a", namespaceGrants(namespaces));
    }

    private static ProjectionLab.Run k8sRun(ProjectionLab lab, String source) {
        Run run = lab.run(source);
        run.boundary.forEach((p, types) -> {
            run.consistency(p, BINDS, ConsistencyClass.FUZZY);
            run.consistency(p, SUBJECT, ConsistencyClass.FUZZY);
        });
        return run;
    }

    private static io.identivyr.app.core.observation.ObservationIngestProperties.Grant[] namespaceGrants(String... namespaces) {
        return java.util.Arrays.stream(namespaces)
                .map(n -> grant("namespace:" + n, List.of(ROLE, BINDING, SA), List.of(BINDS, SUBJECT)))
                .toArray(io.identivyr.app.core.observation.ObservationIngestProperties.Grant[]::new);
    }

    private static ProjectionLab.Run publish(ProjectionLab lab, Runs runs, Run run) {
        runs.add(run);
        run.publish();
        lab.advance(Duration.ofMinutes(5));
        return run;
    }

    // --- Source lifecycle ----------------------------------------------------------------------------

    @Test
    void neverObservedSources() {
        String hr = ProjectionLab.key("hr");
        verify("S01", hr(hr), hr, new Runs());
        String k8s = ProjectionLab.key("k8s");
        verify("S01K", kubernetes(k8s, "alpha"), k8s, new Runs());
    }

    @Test
    void completeRepeatedAndNegative() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("source", EMP, "e1", "title", "engineer"));
        verify("S02", lab, s, runs);

        String s3 = ProjectionLab.key("hr");
        ProjectionLab lab3 = hr(s3);
        Runs runs3 = new Runs();
        publish(lab3, runs3, lab3.run(s3).object("source", EMP, "e1", "title", "engineer"));
        publish(lab3, runs3, lab3.run(s3).object("source", EMP, "e1", "title", "engineer"));
        verify("S03", lab3, s3, runs3);

        String s9 = ProjectionLab.key("hr");
        ProjectionLab lab9 = hr(s9);
        Runs runs9 = new Runs();
        publish(lab9, runs9, lab9.run(s9).object("source", EMP, "e1").object("source", EMP, "e2"));
        publish(lab9, runs9, lab9.run(s9).object("source", EMP, "e1"));
        verify("S09", lab9, s9, runs9);
        publish(lab9, runs9, lab9.run(s9).object("source", EMP, "e1").object("source", EMP, "e2"));
        verify("S09R", lab9, s9, runs9);
    }

    @Test
    void laterFailedPartialAndUnsupported() {
        String s4 = ProjectionLab.key("hr");
        ProjectionLab lab4 = hr(s4);
        Runs runs4 = new Runs();
        publish(lab4, runs4, lab4.run(s4).object("source", EMP, "e1"));
        Run failed = lab4.run(s4);
        runs4.add(failed);
        assertThat(failed.fail()).isEqualTo("FAILED");
        verify("S04", lab4, s4, runs4);

        String s5 = ProjectionLab.key("hr");
        ProjectionLab lab5 = hr(s5);
        Runs runs5 = new Runs();
        publish(lab5, runs5, lab5.run(s5).object("source", EMP, "e1").object("source", EMP, "e2"));
        publish(lab5, runs5, lab5.run(s5).object("source", EMP, "e1").status("source", EMP, CoverageStatus.PARTIAL));
        verify("S05", lab5, s5, runs5);

        String s6 = ProjectionLab.key("hr");
        ProjectionLab lab6 = hr(s6);
        Runs runs6 = new Runs();
        publish(lab6, runs6, lab6.run(s6).object("source", EMP, "e1").object("source", EMP, "e2").object("source", DEPT, "d1"));
        publish(lab6, runs6, lab6.run(s6).object("source", EMP, "e1").status("source", DEPT, CoverageStatus.FAILED));
        verify("S06", lab6, s6, runs6);

        String s8 = ProjectionLab.key("hr");
        ProjectionLab lab8 = hr(s8);
        Runs runs8 = new Runs();
        publish(lab8, runs8, lab8.run(s8).object("source", EMP, "e1").status("source", DEPT, CoverageStatus.UNSUPPORTED));
        verify("S08", lab8, s8, runs8);
    }

    @Test
    void staleEvidence() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("source", EMP, "e1"));
        lab.advance(Duration.ofHours(25));
        verify("S07", lab, s, runs);
    }

    // --- Source identity -----------------------------------------------------------------------------

    @Test
    void identityMismatchMissingAndRecovery() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha");
        Runs runs = new Runs();
        publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1"));
        Run mismatch = k8sRun(lab, s).reports("uid-b").object("namespace:alpha", ROLE, "uid-r1");
        runs.add(mismatch);
        assertThat(mismatch.publish()).isEqualTo("REJECTED");
        lab.advance(Duration.ofMinutes(5));
        verify("S10", lab, s, runs);
        publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1"));
        verify("S13", lab, s, runs);

        String s12 = ProjectionLab.key("k8s");
        ProjectionLab lab12 = kubernetes(s12, "alpha");
        Runs runs12 = new Runs();
        publish(lab12, runs12, k8sRun(lab12, s12).object("namespace:alpha", ROLE, "uid-r1"));
        Run absent = k8sRun(lab12, s12).reports(null).object("namespace:alpha", ROLE, "uid-r1");
        runs12.add(absent);
        assertThat(absent.publish()).isEqualTo("REJECTED");
        verify("S12", lab12, s12, runs12);
    }

    @Test
    void identityChangedFromBindingAndConfigurationConflict() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).reports("hr-x").object("source", EMP, "e1"));
        Run changed = lab.run(s).reports("hr-y").object("source", EMP, "e1");
        runs.add(changed);
        assertThat(changed.publish()).isEqualTo("REJECTED");
        verify("S11", lab, s, runs);

        String k = ProjectionLab.key("k8s");
        ProjectionLab labK = kubernetes(k, "alpha");
        Runs runsK = new Runs();
        publish(labK, runsK, k8sRun(labK, k).object("namespace:alpha", ROLE, "uid-r1"));
        labK.configure(k, "k8s-1", "kubernetes", "uid-b", namespaceGrants("alpha"));
        verify("S11C", labK, k, runsK);
    }

    // --- Open and abandoned runs ---------------------------------------------------------------------

    @Test
    void openAndStalledRuns() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("source", EMP, "e1"));
        Run open = lab.run(s);
        runs.add(open);
        open.open();
        lab.advance(Duration.ofMinutes(1));
        verify("S14", lab, s, runs);
        lab.advance(Duration.ofMinutes(20));
        verify("S14S", lab, s, runs);
    }

    @Test
    void abandonedRuns() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("source", EMP, "e1"));
        Run stale = lab.run(s);
        runs.add(stale);
        stale.open();
        lab.advance(Duration.ofMinutes(16));
        Run next = lab.run(s);
        runs.add(next);
        next.open();
        lab.advance(Duration.ofMinutes(1));
        verify("S15", lab, s, runs);

        String e = ProjectionLab.key("hr");
        ProjectionLab labE = hr(e);
        Runs runsE = new Runs();
        publish(labE, runsE, labE.run(e).object("source", EMP, "e1"));
        Run explicit = labE.run(e);
        runsE.add(explicit);
        explicit.open();
        labE.abandonExplicitly(explicit.id);
        verify("S16E", labE, e, runsE);

        String l = ProjectionLab.key("hr");
        ProjectionLab labL = hr(l);
        Runs runsL = new Runs();
        publish(labL, runsL, labL.run(l).object("source", EMP, "e1"));
        Run legacy = labL.run(l);
        runsL.add(legacy);
        legacy.open();
        labL.abandonPreV6(legacy.id);
        verify("S16L", labL, l, runsL);
    }

    // --- Scope and history ---------------------------------------------------------------------------

    @Test
    void scopeExpansionReductionAndNarrowerRun() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "k8s-1", "kubernetes", "uid-a",
                grant("namespace:alpha", List.of(ROLE), List.of()));
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("namespace:alpha", ROLE, "uid-r1"));
        lab.configure(s, "k8s-1", "kubernetes", "uid-a", grant("namespace:alpha", List.of(ROLE), List.of()),
                grant("namespace:beta", List.of(ROLE), List.of()));
        verify("S18", lab, s, runs);
        publish(lab, runs, lab.run(s).object("namespace:alpha", ROLE, "uid-r1").object("namespace:beta", ROLE, "uid-r2"));
        verify("S18B", lab, s, runs);
        lab.configure(s, "k8s-1", "kubernetes", "uid-a", grant("namespace:alpha", List.of(ROLE), List.of()));
        verify("S19", lab, s, runs);
        lab.configure(s, "k8s-1", "kubernetes", "uid-a", grant("namespace:alpha", List.of(ROLE), List.of()),
                grant("namespace:beta", List.of(ROLE), List.of()));
        publish(lab, runs, lab.run(s).boundary("namespace:alpha " + ROLE).object("namespace:alpha", ROLE, "uid-r1"));
        verify("S19N", lab, s, runs);
    }

    @Test
    void legacyHistoryAndConfigurationChanges() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        Runs runs = new Runs();
        Run r1 = publish(lab, runs, lab.run(s).object("source", EMP, "e1"));
        lab.makePreV3(r1.id);
        verify("S20", lab, s, runs);

        String i = ProjectionLab.key("hr");
        ProjectionLab labI = hr(i);
        Runs runsI = new Runs();
        publish(labI, runsI, labI.run(i).object("source", EMP, "e1"));
        labI.configure(i, "hr-2", "hr-csv", null, grant("source", List.of(EMP, DEPT), List.of()));
        verify("S21", labI, i, runsI);
        labI.unconfigure(i);
        verify("S21U", labI, i, runsI);
    }

    @Test
    @DisplayName("Two sources with the same ids, read in one session: each relationship has the ends of its own source")
    void sameIdsInTwoSources() {
        String ns = "namespace:alpha";
        String one = ProjectionLab.key("k8s");
        String two = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(one, "alpha").configure(two, "k8s-1", "kubernetes", "uid-a", namespaceGrants("alpha"));
        k8sRun(lab, one).object(ns, ROLE, "uid-r").object(ns, BINDING, "uid-b").relationship(ns, BINDS, BINDING, "uid-b", ROLE, "uid-r").publish();
        k8sRun(lab, two).object(ns, BINDING, "uid-b").relationship(ns, BINDS, BINDING, "uid-b", ROLE, "uid-r", Uncertainty.UNRESOLVED_REFERENCE).publish();
        List<RelationshipState> ofOne = lab.relationships(one);
        List<RelationshipState> ofTwo = lab.relationships(two);
        assertThat(ofOne).singleElement().satisfies(r -> assertThat(r.to().resolved()).isTrue());
        assertThat(ofTwo).singleElement().satisfies(r -> assertThat(r.to().resolved()).isFalse());
        lab.read(s -> {
            s.objects(one, Optional.empty(), 1000);
            s.objects(two, Optional.empty(), 1000);
            assertThat(s.relationships(one, Optional.empty(), 1000)).isEqualTo(ofOne);
            assertThat(s.relationships(two, Optional.empty(), 1000)).isEqualTo(ofTwo);
            assertThat(s.relationships(one, Optional.empty(), 1000)).isEqualTo(ofOne);
            return null;
        });
    }

    // --- Target-specific rules -----------------------------------------------------------------------

    @Test
    void kubernetesSameNameRecreationAndUnresolvedEndpoints() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha");
        Runs runs = new Runs();
        String ns = "namespace:alpha";
        publish(lab, runs, k8sRun(lab, s).object(ns, ROLE, "uid-r1", "name", "reader").object(ns, BINDING, "uid-b1")
                .object(ns, SA, "uid-s1", "name", "deployer")
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-r1")
                .relationship(ns, SUBJECT, BINDING, "uid-b1", SA, "uid-s1"));
        publish(lab, runs, k8sRun(lab, s).object(ns, ROLE, "uid-r2", "name", "reader").object(ns, BINDING, "uid-b1")
                .object(ns, SA, "uid-s2", "name", "deployer")
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-r2")
                .relationship(ns, SUBJECT, BINDING, "uid-b1", SA, "uid-s2"));
        verify("S22", lab, s, runs);

        String u = ProjectionLab.key("k8s");
        ProjectionLab labU = kubernetes(u, "alpha");
        Runs runsU = new Runs();
        publish(labU, runsU, k8sRun(labU, u).object(ns, ROLE, "uid-r9").object(ns, BINDING, "uid-b1")
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-r9")
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-missing", Uncertainty.UNRESOLVED_REFERENCE));
        publish(labU, runsU, k8sRun(labU, u).object(ns, BINDING, "uid-b1")
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-r9", Uncertainty.UNRESOLVED_REFERENCE)
                .relationship(ns, BINDS, BINDING, "uid-b1", ROLE, "uid-missing", Uncertainty.UNRESOLVED_REFERENCE));
        verify("S24", labU, u, runsU);
    }

    @Test
    void postgresqlPerDatabaseSnapshots() {
        String s = ProjectionLab.key("pg");
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "pg-1", "postgresql", "pg-sys-1",
                grant("cluster", List.of("pg.role"), List.of()),
                grant("database:app1", List.of("pg.schema"), List.of("pg.contains", "pg.owns", "pg.uses")),
                grant("schema:app1.s1", List.of("pg.table"), List.of()),
                grant("database:app2", List.of("pg.schema"), List.of()));
        Runs runs = new Runs();
        publish(lab, runs, pgRun(lab, s));
        verify("S25", lab, s, runs);
        Run r2 = pgRun(lab, s).status("database:app2", "pg.schema", CoverageStatus.FAILED);
        r2.objects.removeIf(o -> o.partition().value().equals("database:app2"));
        publish(lab, runs, r2);
        verify("S25F", lab, s, runs);
    }

    private static Run pgRun(ProjectionLab lab, String s) {
        return lab.run(s).object("cluster", "pg.role", "ro1").object("database:app1", "pg.schema", "app1.s1")
                .object("schema:app1.s1", "pg.table", "app1.s1.t1").object("database:app2", "pg.schema", "app2.s2")
                .relationship("database:app1", "pg.owns", "pg.role", "ro1", "pg.schema", "app1.s1")
                .relationship("database:app1", "pg.contains", "pg.schema", "app1.s1", "pg.table", "app1.s1.t1")
                .relationship("database:app1", "pg.uses", "pg.schema", "app1.s1", "pg.schema", "app2.s2");
    }

    @Test
    void activeDirectoryBracketedAndFuzzy() {
        String s = ProjectionLab.key("ad");
        String p = "subtree:ou=staff,dc=lab";
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "ad-1", "active-directory", "S-1-5-21-1-2-3",
                grant(p, List.of("ad.user", "ad.group"), List.of("ad.member-of")));
        Runs runs = new Runs();
        publish(lab, runs, bracketed(lab.run(s), p).object(p, "ad.user", "u1").object(p, "ad.user", "u2")
                .object(p, "ad.group", "g1").relationship(p, "ad.member-of", "ad.user", "u1", "ad.group", "g1"));
        verify("S26", lab, s, runs);
        publish(lab, runs, bracketed(lab.run(s), p).consistency(p, "ad.user", ConsistencyClass.FUZZY)
                .object(p, "ad.user", "u1").object(p, "ad.group", "g1")
                .relationship(p, "ad.member-of", "ad.user", "u1", "ad.group", "g1"));
        verify("S26F", lab, s, runs);
    }

    private static Run bracketed(Run run, String partition) {
        for (String t : List.of("ad.user", "ad.group", "ad.member-of")) {
            run.consistency(partition, t, ConsistencyClass.BRACKETED);
        }
        return run;
    }

    // --- Time --------------------------------------------------------------------------------------------

    @Test
    void freshnessBoundariesAndDelayedPublication() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha");
        Runs runs = new Runs();
        Instant t = lab.now;
        Run r1 = k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1");
        runs.add(r1);
        r1.publish();
        lab.now = t.plus(Duration.ofHours(1));
        verify("S28A", lab, s, runs);
        lab.now = t.plus(Duration.ofHours(1)).plusSeconds(1);
        verify("S28B", lab, s, runs);
        lab.now = t.minusSeconds(1);
        verify("S28C", lab, s, runs);

        String d = ProjectionLab.key("k8s");
        ProjectionLab labD = kubernetes(d, "alpha");
        Runs runsD = new Runs();
        Run delayed = k8sRun(labD, d).object("namespace:alpha", ROLE, "uid-r1");
        runsD.add(delayed);
        assertThat(delayed.publishAfter(Duration.ofHours(2))).isEqualTo("PUBLISHED");
        verify("S31", labD, d, runsD);
    }
    // --- M1.4b review R01: the item's own evidence ------------------------------------------------------

    @Test
    void itemEvidenceAgainstLaterFuzzyOrPartialCoverage() {
        for (String scenario : List.of("S40", "S41")) {
            String s = ProjectionLab.key("k8s");
            ProjectionLab lab = kubernetes(s, "alpha");
            Runs runs = new Runs();
            publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1").object("namespace:alpha", ROLE, "uid-r2"));
            lab.advance(Duration.ofHours(3));
            Run later = k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1");
            if (scenario.equals("S40")) {
                later.consistency("namespace:alpha", ROLE, ConsistencyClass.FUZZY);
            } else {
                later.status("namespace:alpha", ROLE, CoverageStatus.PARTIAL);
            }
            publish(lab, runs, later);
            verify(scenario, lab, s, runs);
        }
    }

    @Test
    void relationshipEvidenceAgainstLaterFuzzyCoverage() {
        String s = ProjectionLab.key("ad");
        String p = "subtree:ou=staff,dc=lab";
        ProjectionLab lab = activeDirectory(s, p);
        Runs runs = new Runs();
        publish(lab, runs, bracketed(lab.run(s), p).object(p, "ad.user", "u1").object(p, "ad.group", "g1")
                .relationship(p, "ad.member-of", "ad.user", "u1", "ad.group", "g1"));
        lab.advance(Duration.ofHours(7));
        publish(lab, runs, bracketed(lab.run(s), p).consistency(p, "ad.member-of", ConsistencyClass.FUZZY)
                .object(p, "ad.user", "u1").object(p, "ad.group", "g1"));
        verify("S42", lab, s, runs);
    }

    @Test
    void relationshipEvidenceAgainstLaterPartialCoverage() {
        String s = ProjectionLab.key("ad");
        String p = "subtree:ou=staff,dc=lab";
        ProjectionLab lab = activeDirectory(s, p);
        Runs runs = new Runs();
        publish(lab, runs, bracketed(lab.run(s), p).object(p, "ad.user", "u1").object(p, "ad.group", "g1")
                .relationship(p, "ad.member-of", "ad.user", "u1", "ad.group", "g1"));
        lab.advance(Duration.ofHours(7));
        publish(lab, runs, bracketed(lab.run(s), p).status(p, "ad.member-of", CoverageStatus.PARTIAL)
                .object(p, "ad.user", "u1").object(p, "ad.group", "g1"));
        verify("S50", lab, s, runs);
    }

    @Test
    void historicalNegativeObservations() {
        for (String scenario : List.of("S43", "S43E")) {
            String s = ProjectionLab.key("hr");
            ProjectionLab lab = hr(s);
            Runs runs = new Runs();
            publish(lab, runs, lab.run(s).object("source", EMP, "e1").object("source", EMP, "e2"));
            lab.advance(Duration.ofHours(1));
            publish(lab, runs, lab.run(s).object("source", EMP, "e1"));
            lab.advance(Duration.ofDays(2));
            Run later = lab.run(s).object("source", EMP, "e1");
            if (scenario.equals("S43")) {
                later.status("source", EMP, CoverageStatus.PARTIAL);
            }
            publish(lab, runs, later);
            verify(scenario, lab, s, runs);
        }

        String a = ProjectionLab.key("ad");
        String p = "subtree:ou=staff,dc=lab";
        ProjectionLab labA = activeDirectory(a, p);
        Runs runsA = new Runs();
        publish(labA, runsA, bracketed(labA.run(a), p).object(p, "ad.user", "u1").object(p, "ad.group", "g1")
                .relationship(p, "ad.member-of", "ad.user", "u1", "ad.group", "g1"));
        labA.advance(Duration.ofHours(1));
        publish(labA, runsA, bracketed(labA.run(a), p).object(p, "ad.user", "u1").object(p, "ad.group", "g1"));
        labA.advance(Duration.ofHours(7));
        publish(labA, runsA, bracketed(labA.run(a), p).consistency(p, "ad.member-of", ConsistencyClass.FUZZY)
                .object(p, "ad.user", "u1").object(p, "ad.group", "g1"));
        verify("S44", labA, a, runsA);
    }

    private static ProjectionLab activeDirectory(String source, String partition) {
        return new ProjectionLab(DB).configure(source, "ad-1", "active-directory", "S-1-5-21-1-2-3",
                grant(partition, List.of("ad.user", "ad.group"), List.of("ad.member-of")));
    }

    // --- M1.4b review R02: a small history bound never changes a conclusion ------------------------------

    @Test
    void identityConflictBeyondTheListedRuns() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha").history(2);
        Runs runs = new Runs();
        publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1"));
        Run mismatch = k8sRun(lab, s).reports("uid-b").object("namespace:alpha", ROLE, "uid-r1");
        runs.add(mismatch);
        assertThat(mismatch.publish()).isEqualTo("REJECTED");
        lab.advance(Duration.ofMinutes(5));
        for (int i = 0; i < 3; i++) {
            Run abandoned = k8sRun(lab, s);
            runs.add(abandoned);
            abandoned.open();
            lab.abandonExplicitly(abandoned.id);
            lab.advance(Duration.ofMinutes(5));
        }
        verify("S45", lab, s, runs);
        assertSameItemsWithWholeHistory(lab, s);
    }

    @Test
    void abandonedAttemptOnAnEntryNotRequestedRecently() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s).history(2);
        Runs runs = new Runs();
        publish(lab, runs, lab.run(s).object("source", EMP, "e1").object("source", DEPT, "d1"));
        Run abandoned = lab.run(s);
        runs.add(abandoned);
        abandoned.open();
        lab.abandonExplicitly(abandoned.id);
        lab.advance(Duration.ofMinutes(5));
        publish(lab, runs, lab.run(s).boundary("source " + EMP).object("source", EMP, "e1"));
        publish(lab, runs, lab.run(s).boundary("source " + EMP).object("source", EMP, "e1"));
        verify("S46", lab, s, runs);
        assertSameItemsWithWholeHistory(lab, s);
    }

    @Test
    void failedRunConfirmsIdentityWithoutRefreshing() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha").history(2);
        Runs runs = new Runs();
        publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1"));
        lab.advance(Duration.ofHours(2));
        Run failed = k8sRun(lab, s);
        runs.add(failed);
        assertThat(failed.fail()).isEqualTo("FAILED");
        lab.advance(Duration.ofMinutes(5));
        verify("S47", lab, s, runs);
    }

    @Test
    void runsAtTheSameInstant() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s).history(2);
        Runs runs = new Runs();
        Run published = lab.run(s).object("source", EMP, "e1");
        runs.add(published);
        assertThat(published.publish()).isEqualTo("PUBLISHED");
        Run failed = lab.run(s);
        runs.add(failed);
        assertThat(failed.fail()).isEqualTo("FAILED"); // received and closed at the same instant as the publication
        lab.advance(Duration.ofMinutes(5));
        verify("S48", lab, s, runs);
    }

    @Test
    void publicationsAtTheSameInstant() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha");
        Runs runs = new Runs();
        Run first = k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1").object("namespace:alpha", ROLE, "uid-r2");
        runs.add(first);
        assertThat(first.publish()).isEqualTo("PUBLISHED");
        Run tied = k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r2"); // received and closed at the same instant
        tied.consistency("namespace:alpha", ROLE, ConsistencyClass.FUZZY);
        runs.add(tied);
        assertThat(tied.publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(5));
        verify("S49", lab, s, runs);
    }

    @Test
    @DisplayName("A later FUZZY coverage is no proof of absence, and does not hide the earlier one that is")
    void laterFuzzyCoverageIsNoProofOfAbsence() {
        String s = ProjectionLab.key("k8s");
        ProjectionLab lab = kubernetes(s, "alpha");
        Runs runs = new Runs();
        Run proof = publish(lab, runs, k8sRun(lab, s).object("namespace:alpha", ROLE, "uid-r1"));
        Run fuzzy = publish(lab, runs, k8sRun(lab, s).consistency("namespace:alpha", ROLE, ConsistencyClass.FUZZY));
        var entry = lab.entry(s, "namespace:alpha", ROLE);
        assertThat(entry.latestCoverage().run().runId()).isEqualTo(fuzzy.id.value());
        assertThat(entry.latestEligibleForAbsence()).as("the proof of absence").isNotNull();
        assertThat(entry.latestEligibleForAbsence().run().runId()).isEqualTo(proof.id.value());
    }

    @Test
    @DisplayName("Coverage of before V3 has no partition: two runs of one instant make none of it ambiguous")
    void coverageWithoutPartitionIsNotAmbiguous() {
        String s = ProjectionLab.key("hr");
        ProjectionLab lab = hr(s);
        List<Run> tied = List.of(lab.run(s).object("source", EMP, "e1"), lab.run(s).object("source", EMP, "e1"));
        for (Run run : tied) { // received and closed at the same instant
            assertThat(run.publish()).isEqualTo("PUBLISHED");
        }
        assertThat(ambiguous(lab, s)).as("with their partition they are ambiguous").isNotEmpty();
        tied.forEach(run -> lab.makePreV3(run.id));
        lab.advance(Duration.ofMinutes(5));
        assertThat(lab.coverage(s)).as("the coverage without partition is there").anyMatch(e -> e.entry().legacy() && e.latestCoverage() != null);
        assertThat(ambiguous(lab, s)).isEmpty();
    }

    private static List<CoverageEntryState> ambiguous(ProjectionLab lab, String source) {
        return lab.coverage(source).stream().filter(e -> e.findings().stream().anyMatch(f -> f.reason() == Reason.RUN_ORDER_AMBIGUOUS)).toList();
    }

    /** The items with a history bound of 2 equal those with the whole history listed (1000): the bound only lists. */
    private static void assertSameItemsWithWholeHistory(ProjectionLab lab, String source) {
        var small = lab.read(session -> List.of(session.objects(source, java.util.Optional.empty(), 1000),
                session.relationships(source, java.util.Optional.empty(), 1000), session.coverage(source)));
        ProjectionProperties bounded = lab.properties;
        lab.history(1000);
        var whole = lab.read(session -> List.of(session.objects(source, java.util.Optional.empty(), 1000),
                session.relationships(source, java.util.Optional.empty(), 1000), session.coverage(source)));
        lab.properties = bounded;
        assertThat(small).isEqualTo(whole);
    }
}
