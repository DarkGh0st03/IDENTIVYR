package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.IdentityId;
import io.identivyr.identity.IdentityReason;
import io.identivyr.identity.Results;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.identity.Vocabulary.Ownership;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Uncertainty;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

/**
 * The identity derivation (M1.4c) against real PostgreSQL: every {@code it} scenario of the independent
 * expected-results matrix ({@code identity/correlation-expected-results.csv}, written before the rules) is
 * built through the observation store on a controlled clock, read through the real
 * {@link JdbcCurrentStateProjection}, evaluated by {@link IdentityCorrelation}, and every row is checked.
 * In this package only to reuse {@link ProjectionLab}; it tests the identity module through the projection.
 */
class CorrelationExpectedResultsIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String OU_A = "subtree:ou=a,dc=lab";
    static final String OU_B = "subtree:ou=b,dc=lab";
    static final String APPROVAL = "TC authorization M1.4c, synthetic laboratory only (R02)";
    static final List<String> AD_TYPES = List.of("ad.user", "ad.computer", "ad.group");
    static final List<String> K8S_TYPES = List.of("k8s.role-binding", "k8s.service-account", "k8s.binding-subject");
    static final List<String> K8S_RELS = List.of("k8s.has-subject", "k8s.subject-service-account");

    record Row(String scenario, String subject, String outcome, String currency, String reasons, String identity,
            String definitive, String operator, String layer) {
    }

    static final List<Row> ROWS = load();
    private static final Set<String> VERIFIED = new TreeSet<>();
    private static int checked;

    static List<Row> load() {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(Objects.requireNonNull(
                CorrelationExpectedResultsIT.class.getResourceAsStream("/identity/correlation-expected-results.csv")),
                StandardCharsets.UTF_8))) {
            List<Row> rows = new ArrayList<>();
            boolean header = true;
            for (String line = r.readLine(); line != null; line = r.readLine()) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                if (header) {
                    header = false;
                    continue;
                }
                String[] c = line.split(",", -1);
                rows.add(new Row(c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8]));
            }
            return rows;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @AfterAll
    static void everyIntegrationRowOfTheMatrixWasChecked() {
        Set<String> expected = ROWS.stream().filter(r -> r.layer().equals("it")).map(r -> r.scenario() + " " + r.subject())
                .collect(Collectors.toCollection(TreeSet::new));
        assertThat(VERIFIED).containsExactlyInAnyOrderElementsOf(expected);
        System.out.println("[identity matrix] " + VERIFIED.size() + " rows checked, " + checked + " assertions groups");
    }

    // --- The lab ---------------------------------------------------------------------------------------

    /** One scenario's own sources: an authoritative HR source and an AD domain, and optionally others. */
    static final class Scenario {
        final ProjectionLab lab = new ProjectionLab(DB);
        final String hr = ProjectionLab.key("hr");
        final String ad = ProjectionLab.key("ad");

        Scenario() {
            lab.configure(hr, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
            lab.configure(ad, "ad-1", "active-directory", "dom-1", grant(OU_A, AD_TYPES, List.of()));
        }

        Scenario adPartitions(String... partitions) {
            lab.configure(ad, "ad-1", "active-directory", "dom-1",
                    Arrays.stream(partitions).map(p -> grant(p, AD_TYPES, List.of()))
                            .toArray(io.identivyr.app.core.observation.ObservationIngestProperties.Grant[]::new));
            return this;
        }

        /** Publishes an HR run with these employees (number, then extra facts after {@code :}). */
        Scenario hr(String... employees) {
            ProjectionLab.Run run = lab.run(hr);
            for (String e : employees) {
                String[] parts = e.split(":");
                List<String> facts = new ArrayList<>(List.of("employment_status", "active", "hire_date", "2020-01-01",
                        "display_name", "Employee " + parts[0]));
                for (int i = 1; i + 1 < parts.length; i += 2) {
                    facts.add(parts[i]);
                    facts.add(parts[i + 1]);
                }
                run.object("source", "hr.employee", parts[0], facts.toArray(String[]::new));
            }
            run.publish();
            lab.advance(Duration.ofMinutes(5));
            return this;
        }

        ProjectionLab.Run adRun() {
            return lab.run(ad);
        }

        Scenario publish(ProjectionLab.Run run) {
            run.publish();
            lab.advance(Duration.ofMinutes(5));
            return this;
        }

        CorrelationRule trusted(String id, String source, String... attributes) {
            return new CorrelationRule(id, true, true, source, "ad.user", List.of(attributes), hr, APPROVAL,
                    IdentityConfiguration.APPROVAL_SCOPE);
        }

        CorrelationRule candidate(String id, String... attributes) {
            return new CorrelationRule(id, true, false, ad, "ad.user", List.of(attributes), hr, null, null);
        }

        IdentityConfiguration config(CorrelationRule... rules) {
            return new IdentityConfiguration(Optional.of(hr), true, List.of(rules), EvaluationBounds.laboratory());
        }

        IdentityConfiguration standard() {
            return config(trusted("ad-employee-identifier", ad, "employee_id", "employee_number"));
        }

        CorrelationResult evaluate(IdentityConfiguration config) {
            return lab.read(session -> IdentityCorrelation.evaluate(session, config));
        }

        CorrelationResult evaluate() {
            return evaluate(standard());
        }

        String identity(String employee) {
            return IdentityId.of(hr, "hr.employee", employee);
        }
    }

    static PrincipalResult principal(CorrelationResult r, String nativeId) {
        return Stream.concat(r.principals().stream(), r.references().stream()).filter(p -> p.ref().nativeId().equals(nativeId))
                .findFirst().orElseThrow(() -> new AssertionError("no principal " + nativeId));
    }

    /** Checks every row of the scenario that is not a {@code result:} row. */
    static void check(String scenario, Scenario s, CorrelationResult r) {
        List<Row> rows = ROWS.stream().filter(x -> x.scenario().equals(scenario)).toList();
        assertThat(rows).as(scenario).isNotEmpty();
        for (Row row : rows) {
            if (row.subject().startsWith("result:")) {
                continue;
            }
            if (row.subject().startsWith("identity:")) {
                checkIdentity(row, s, r);
            } else {
                checkPrincipal(row, s, r);
            }
            VERIFIED.add(row.scenario() + " " + row.subject());
            checked++;
        }
    }

    static void result(String scenario, String check) {
        assertThat(ROWS).as("matrix row " + scenario + " result:" + check)
                .anyMatch(r -> r.scenario().equals(scenario) && r.subject().equals("result:" + check));
        VERIFIED.add(scenario + " result:" + check);
        checked++;
    }

    static void checkPrincipal(Row row, Scenario s, CorrelationResult r) {
        String as = row.scenario() + " " + row.subject();
        PrincipalResult p = principal(r, row.subject());
        Association a = p.association();
        assertThat(a.outcome().name()).as(as + " outcome").isEqualTo(row.outcome());
        assertThat(a.currency().name()).as(as + " currency").isEqualTo(row.currency());
        if (!row.reasons().equals("-")) {
            Set<String> codes = new TreeSet<>();
            a.reasons().forEach(x -> codes.add(x.code()));
            a.qualifications().forEach(x -> codes.add(x.code()));
            assertThat(codes).as(as + " reasons").containsAll(List.of(row.reasons().split(";")));
        }
        if (row.identity().equals("-")) {
            assertThat(a.identityId()).as(as + " identity").isNull();
        } else if (a.outcome() == CorrelationOutcome.AMBIGUOUS) {
            assertThat(a.identityId()).as(as + " no identity when ambiguous").isNull();
            assertThat(a.candidates()).as(as + " candidates").extracting(c -> c.anchor().nativeId())
                    .containsExactlyInAnyOrder(row.identity().split("\\|"));
        } else {
            assertThat(a.identityId()).as(as + " identity").isEqualTo(s.identity(row.identity()));
        }
        assertThat(a.definitiveCurrent()).as(as + " definitive").isEqualTo(Boolean.parseBoolean(row.definitive()));
        if (!row.operator().equals("-")) {
            assertThat(p.classification().operator().name()).as(as + " operator").isEqualTo(row.operator());
        }
        assertThat(p.ownership()).as(as + " ownership").isEqualTo(Ownership.UNDETERMINED);
    }

    static void checkIdentity(Row row, Scenario s, CorrelationResult r) {
        String anchor = row.subject().substring("identity:".length());
        String as = row.scenario() + " " + row.subject();
        IdentityResult i = r.identities().stream().filter(x -> x.identityId().equals(s.identity(anchor))).findFirst()
                .orElseThrow(() -> new AssertionError("no identity " + as));
        Set<String> findings = i.findings().stream().map(IdentityReason::code).collect(Collectors.toSet());
        switch (row.reasons()) {
            case "-" -> { }
            case "employment-status=terminated" ->
                    assertThat(i.employment()).as(as).containsEntry("employment_status", "terminated");
            case "no-anchor-redefined-finding" -> {
                // R05: the evaluator cannot detect the reuse of an employee number, and claims nothing of the kind.
                java.util.function.Predicate<String> reuse = f -> f.startsWith("anchor-redefined") || f.contains("reuse");
                assertThat(findings).as(as).noneMatch(reuse);
                assertThat(Arrays.stream(IdentityReason.values()).map(IdentityReason::code))
                        .as("no reuse-detection reason exists (R05)").noneMatch(reuse);
            }
            default -> assertThat(findings).as(as).containsAll(List.of(row.reasons().split(";")));
        }
    }

    // --- Authoritative correlation -------------------------------------------------------------------

    static Scenario confirmed() {
        Scenario s = new Scenario().hr("e1001");
        return s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001", "employee_number", "e1001",
                "sam_account_name", "jdoe"));
    }

    @Test
    void c01AuthoritativeCorrelationAndItsQualifications() {
        Scenario s = confirmed();
        check("C-01", s, s.evaluate());
        check("C-59", s, s.evaluate());
    }

    @Test
    void c02CandidateRuleAndC03NoRuleEnabled() {
        Scenario s = confirmed();
        check("C-02", s, s.evaluate(s.config(s.candidate("candidate", "employee_id"))));
        CorrelationRule disabled = new CorrelationRule("off", false, true, s.ad, "ad.user", List.of("employee_id"), s.hr,
                APPROVAL, IdentityConfiguration.APPROVAL_SCOPE);
        check("C-03", s, s.evaluate(s.config(disabled)));
    }

    @Test
    void c06SingleAttributeC11NamesakeC12LoginCollision() {
        Scenario s = new Scenario().hr("e1001:display_name:Alex Rivera", "e1006", "e1009", "e1010:display_name:Alex Rivera");
        s.publish(s.adRun()
                .object(OU_A, "ad.user", "u-one-attribute", "employee_id", "e1006")
                .object(OU_A, "ad.user", "u-namesake", "employee_id", "e1010", "display_name", "Alex Rivera")
                .object(OU_A, "ad.user", "u-login-collision", "employee_id", "e1009", "sam_account_name", "e1001"));
        CorrelationResult r = s.evaluate();
        check("C-06", s, r);
        check("C-11", s, r);
        check("C-12", s, r);
    }

    @Test
    void c33LeaverIsAssociatedAndItsEmploymentStatusReportedVerbatim() {
        Scenario s = new Scenario().hr("e1011:employment_status:terminated:termination_date:2026-10-31");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-leaver", "employee_id", "e1011"));
        check("C-33", s, s.evaluate());
    }

    @Test
    void c60SameIdentityInTwoDomains() {
        Scenario s = new Scenario().hr("e1001");
        String ad2 = ProjectionLab.key("ad");
        s.lab.configure(ad2, "ad-2", "active-directory", "dom-2", grant(OU_A, AD_TYPES, List.of()));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-domain-a", "employee_id", "e1001"));
        s.publish(s.lab.run(ad2).object(OU_A, "ad.user", "u-domain-b", "employee_id", "e1001"));
        check("C-60", s, s.evaluate(s.config(s.trusted("domain-a", s.ad, "employee_id"), s.trusted("domain-b", ad2, "employee_id"))));
    }

    // --- Shared identifiers (R01) ----------------------------------------------------------------------

    static CorrelationResult shared(Scenario s, String employee, String first, String second) {
        s.hr(employee);
        s.publish(s.adRun()
                .object(OU_A, "ad.user", first, "employee_id", employee)
                .object(OU_A, "ad.user", second, "employee_id", employee));
        return s.evaluate();
    }

    @Test
    void c04TwoLegitimateAccountsC04bAFraudulentDuplicateC45Indistinguishable() {
        Scenario legitimate = new Scenario();
        CorrelationResult a = shared(legitimate, "e1002", "u-ordinary", "u-admin");
        check("C-04", legitimate, a);
        Scenario fraudulent = new Scenario();
        CorrelationResult b = shared(fraudulent, "e1003", "u-legit", "u-fraud");
        check("C-04B", fraudulent, b);
        // The evidence of the two cases is the same; so is everything derived from it but the names.
        record Shape(String outcome, String currency, Set<IdentityReason> reasons, int candidates, int others,
                String operator) {
        }
        java.util.function.Function<CorrelationResult, List<Shape>> shape = r -> r.principals().stream()
                .map(p -> new Shape(p.association().outcome().name(), p.association().currency().name(),
                        p.association().reasons(), p.association().candidates().size(), p.association().claimantGroups().size(),
                        p.classification().operator().name())).toList();
        assertThat(shape.apply(a)).isEqualTo(shape.apply(b));
        assertThat(a.identities().getFirst().findings()).isEqualTo(b.identities().getFirst().findings());
        result("C-45", "legitimate-and-fraudulent-indistinguishable");
    }

    @Test
    void c41ThreeClaimants() {
        Scenario s = new Scenario().hr("e1002");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-a", "employee_id", "e1002")
                .object(OU_A, "ad.user", "u-b", "employee_id", "e1002").object(OU_A, "ad.user", "u-c", "employee_id", "e1002"));
        check("C-41", s, s.evaluate());
    }

    @Test
    void c23RecreatedAccountAndC42TwoRetiredClaimants() {
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-old", "employee_id", "e1001"));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-new", "employee_id", "e1001"));
        check("C-23", s, s.evaluate());

        Scenario t = new Scenario().hr("e1001");
        t.publish(t.adRun().object(OU_A, "ad.user", "u-retired-1", "employee_id", "e1001")
                .object(OU_A, "ad.user", "u-retired-2", "employee_id", "e1001"));
        t.publish(t.adRun().object(OU_A, "ad.user", "u-current", "employee_id", "e1001"));
        check("C-42", t, t.evaluate());
    }

    @Test
    void c43UncertainClaimantStillBlocks() {
        Scenario s = new Scenario().hr("e1002");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-clear", "employee_id", "e1002")
                .object(OU_A, "ad.user", "u-fuzzy", Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE), "employee_id", "e1002"));
        check("C-43", s, s.evaluate());
    }

    @Test
    void c44NarrowedScopeDoesNotConcealAClaimant() {
        Scenario s = new Scenario().adPartitions(OU_A, OU_B).hr("e1002");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-in-scope", "employee_id", "e1002")
                .object(OU_B, "ad.user", "u-out-of-scope", "employee_id", "e1002"));
        s.adPartitions(OU_A);
        check("C-44", s, s.evaluate());
    }

    @Test
    void c44bClaimantNotRequestedByTheLatestAttemptStillBlocks() {
        Scenario s = new Scenario().adPartitions(OU_A, OU_B).hr("e1002");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-requested", "employee_id", "e1002")
                .object(OU_B, "ad.user", "u-not-requested", "employee_id", "e1002"));
        s.publish(s.adRun().boundary("subtree:ou=a,dc=lab ad.user", "subtree:ou=a,dc=lab ad.computer", "subtree:ou=a,dc=lab ad.group")
                .object(OU_A, "ad.user", "u-requested", "employee_id", "e1002"));
        check("C-44B", s, s.evaluate());
    }

    // --- Contradicting identifiers and overlapping rules (R02) --------------------------------------------

    @Test
    void c05C48ContradictingIdentifiersAndC10C46C47OverlappingRules() {
        Scenario s = new Scenario().hr("e1004", "e1005");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-disagree", "employee_id", "e1004", "employee_number", "e1005"));
        check("C-05", s, s.evaluate());

        Scenario t = new Scenario().hr("e1004");
        t.publish(t.adRun().object(OU_A, "ad.user", "u-one-resolves", "employee_id", "e1004", "employee_number", "e9998"));
        check("C-48", t, t.evaluate());

        Scenario u = new Scenario().hr("e1007", "e1008");
        u.publish(u.adRun().object(OU_A, "ad.user", "u-rules-disagree", "employee_id", "e1007", "employee_number", "e1008"));
        IdentityConfiguration overlapping = u.config(u.trusted("a-trusted", u.ad, "employee_id"),
                u.candidate("b-candidate", "employee_number"));
        check("C-10", u, u.evaluate(overlapping));

        Scenario v = new Scenario().hr("e1001");
        v.publish(v.adRun().object(OU_A, "ad.user", "u-rules-agree", "employee_id", "e1001", "employee_number", "e1001"));
        check("C-46", v, v.evaluate(v.config(v.trusted("a-trusted", v.ad, "employee_id"), v.candidate("b-candidate", "employee_number"))));

        Scenario w = new Scenario().hr("e1001");
        w.publish(w.adRun().object(OU_A, "ad.user", "u-trusted-missing", "employee_number", "e1001"));
        check("C-47", w, w.evaluate(w.config(w.trusted("a-trusted", w.ad, "employee_id"), w.candidate("b-candidate", "employee_number"))));
    }

    // --- Missing and unknown -----------------------------------------------------------------------------

    @Test
    void c07NoIdentifierAndC08UnknownEmployee() {
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-no-identifier", "sam_account_name", "svc-x")
                .object(OU_A, "ad.user", "u-unknown-employee", "employee_id", "e9999"));
        CorrelationResult r = s.evaluate();
        check("C-07", s, r);
        check("C-08", s, r);
        assertThat(principal(r, "u-unknown-employee").association().reasons())
                .doesNotContain(IdentityReason.AUTHORITATIVE_SOURCE_INCOMPLETE);
    }

    @Test
    void c09UnknownEmployeeWhileTheAuthoritativeSourceIsFailing() {
        Scenario s = new Scenario().hr("e1001");
        s.lab.run(s.hr).fail();
        s.lab.advance(Duration.ofMinutes(5));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-unknown-employee", "employee_id", "e9999"));
        CorrelationResult r = s.evaluate();
        check("C-09", s, r);
        assertThat(r.authoritativeSource().incomplete()).isTrue();
    }

    @Test
    void c50AuthoritativeSourceNeverSucceeded() {
        Scenario s = new Scenario();
        s.lab.run(s.hr).fail();
        s.lab.advance(Duration.ofMinutes(5));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        CorrelationResult r = s.evaluate();
        check("C-50", s, r);
        assertThat(r.identities()).isEmpty();
    }

    @Test
    void c49ClassificationOnlyWithoutAnAuthoritativeSource() {
        Scenario s = confirmed();
        CorrelationResult r = s.evaluate(IdentityConfiguration.classificationOnly());
        check("C-49", s, r);
        assertThat(r.identities()).isEmpty();
        assertThat(r.authoritativeSource().configured()).isFalse();
        result("C-49", "no-identities-authoritative-not-configured");
    }

    // --- Classification (R03) ------------------------------------------------------------------------------

    @Test
    void classificationOfEveryNativeKindC13ToC21C40C53() {
        Scenario s = new Scenario().hr("e1001");
        String pg = ProjectionLab.key("pg");
        String k8s = ProjectionLab.key("k8s");
        s.lab.configure(pg, "pg-1", "postgresql", "pg-system-1", grant("cluster", List.of("pg.role"), List.of()));
        s.lab.configure(k8s, "k8s-1", "kubernetes", "uid-a", grant("namespace:team", K8S_TYPES, K8S_RELS));
        s.publish(s.adRun()
                .object(OU_A, "ad.user", "u-spn-only", "has_service_principal_name", "true", "sam_account_name", "jdoe")
                .object(OU_A, "ad.user", "u-spn-confirmed", "has_service_principal_name", "true", "employee_id", "e1001")
                .object(OU_A, "ad.computer", "ad-computer", "managed_service_account", "false")
                .object(OU_A, "ad.computer", "ad-gmsa", "managed_service_account", "true")
                .object(OU_A, "ad.group", "ad-group"));
        s.publish(s.lab.run(pg)
                .object("cluster", "pg.role", "pg-namesake", "can_login", "true", "name", "jdoe")
                .object("cluster", "pg.role", "pg-login", "can_login", "true")
                .object("cluster", "pg.role", "pg-owner", "can_login", "true", "owns_objects", "true")
                .object("cluster", "pg.role", "pg-group", "can_login", "false"));
        ProjectionLab.Run kr = s.lab.run(k8s)
                .object("namespace:team", "k8s.role-binding", "rb-1")
                .object("namespace:team", "k8s.role-binding", "rb-2")
                .object("namespace:team", "k8s.service-account", "k8s-sa", "name", "batch")
                .object("namespace:team", "k8s.binding-subject", "k8s-user-ref", "kind", "User", "name", "jdoe")
                .object("namespace:team", "k8s.binding-subject", "k8s-group-ref", "kind", "Group", "name", "admins")
                .object("namespace:team", "k8s.binding-subject", "k8s-ref-1", "kind", "User", "name", "alice")
                .object("namespace:team", "k8s.binding-subject", "k8s-ref-2", "kind", "User", "name", "alice")
                .relationship("namespace:team", "k8s.has-subject", "k8s.role-binding", "rb-1", "k8s.binding-subject", "k8s-ref-1")
                .relationship("namespace:team", "k8s.has-subject", "k8s.role-binding", "rb-2", "k8s.binding-subject", "k8s-ref-2");
        kr.boundary.forEach((p, types) -> K8S_RELS.forEach(t -> kr.consistency(p, t, ConsistencyClass.FUZZY)));
        s.publish(kr);
        CorrelationResult r = s.evaluate();
        for (String c : List.of("C-13", "C-14", "C-15", "C-16", "C-17", "C-18", "C-19", "C-20", "C-21", "C-53")) {
            check(c, s, r);
        }
        // identivyr.projection.max-page-size makes the pages shorter than the correlation asks for: nothing is left out.
        s.lab.properties = new ProjectionProperties(null, 1, null);
        assertThat(s.evaluate().contentDigest()).isEqualTo(r.contentDigest());
        // C-53: same native name, two binding occurrences: two references, never merged, each with its provenance.
        PrincipalResult ref1 = principal(r, "k8s-ref-1");
        PrincipalResult ref2 = principal(r, "k8s-ref-2");
        assertThat(ref1.reference().name()).isEqualTo(ref2.reference().name()).isEqualTo("alice");
        assertThat(ref1.reference().bindings()).extracting(b -> b.binding().nativeId()).containsExactly("rb-1");
        assertThat(ref2.reference().bindings()).extracting(b -> b.binding().nativeId()).containsExactly("rb-2");
        assertThat(r.references()).extracting(p -> p.ref().nativeId())
                .containsExactly("k8s-group-ref", "k8s-ref-1", "k8s-ref-2", "k8s-user-ref");
        result("C-53", "references-not-merged-with-binding-provenance");
        // C-21: catalog ownership is no accountable ownership; C-40: nothing has an ownership determination.
        assertThat(Stream.concat(r.principals().stream(), r.references().stream())).allSatisfy(p -> {
            assertThat(p.ownership()).isEqualTo(Ownership.UNDETERMINED);
            assertThat(p.ownershipReasons()).containsExactly(IdentityReason.NO_OWNERSHIP_EVIDENCE_SOURCE);
        });
        result("C-40", "ownership-undetermined");
        check("C-40", s, r);
        assertThat(principal(r, "pg-login").classification().reasons()).contains(IdentityReason.ROLE_MAY_ALSO_ACT_AS_GROUP);
        assertThat(principal(r, "u-spn-confirmed").classification().reasons()).contains(IdentityReason.SERVICE_INDICATOR_PRESENT);
    }

    // --- Evidence (R04) ------------------------------------------------------------------------------------

    @Test
    void c22RenameKeepsTheAssociation() {
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-renamed", "employee_id", "e1001", "sam_account_name", "old"));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-renamed", "employee_id", "e1001", "sam_account_name", "new"));
        check("C-22", s, s.evaluate());
    }

    @Test
    void c24PrincipalSourceIdentityConflict() {
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        s.publish(s.adRun().reports("dom-other").object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        check("C-24", s, s.evaluate());
    }

    @Test
    void c25AuthoritativeSourceIdentityConflict() {
        Scenario s = new Scenario();
        s.lab.configure(s.hr, "hr-1", "hr-csv", "hr-file-1", grant("source", List.of("hr.employee"), List.of()));
        s.hr("e1001");
        s.publish(s.lab.run(s.hr).reports("hr-file-other").object("source", "hr.employee", "e1001",
                "employment_status", "active"));
        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        CorrelationResult r = s.evaluate();
        check("C-25", s, r);
        assertThat(r.authoritativeSource().incomplete()).isTrue();
    }

    @Test
    void c61AUniqueSpoofIsConfirmedUnderTheLaboratoryTrustModel() {
        // An account claims an existing, active person's number, and no other principal claims it. The evaluator
        // has the same evidence as for the person's own account: under the trusted binding it is CONFIRMED.
        // Only an independent ground truth can tell; the lab's comparison reports it as a false definitive
        // association (infra/active-directory-lab/identity_adversarial.py). Nothing here weakens the trust model.
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-spoof", "employee_id", "e1001"));
        CorrelationResult r = s.evaluate();
        check("C-61", s, r);
        assertThat(principal(r, "u-spoof").association().claimantGroups()).isEmpty();
    }

    @Test
    void c64ARecreatedServiceAccountKeepsEveryLinkOfAPersistentReference() {
        // A binding subject (ServiceAccount team/batch) whose ServiceAccount is deleted and recreated under the
        // same namespace and name with a new UID: the persistent reference has two links, each with its own
        // provenance, through the real store and projection; none is selected, none establishes a principal.
        Scenario s = new Scenario().hr("e1001");
        String k8s = ProjectionLab.key("k8s-recreated");
        s.lab.configure(k8s, "k8s-1", "kubernetes", "uid-a", grant("namespace:team", K8S_TYPES, K8S_RELS));
        ProjectionLab.Run first = s.lab.run(k8s)
                .object("namespace:team", "k8s.role-binding", "rb-1")
                .object("namespace:team", "k8s.service-account", "sa-uid-1", "name", "batch", "namespace", "team")
                .object("namespace:team", "k8s.binding-subject", "rb-1:0", "kind", "ServiceAccount", "name", "batch",
                        "namespace", "team")
                .relationship("namespace:team", "k8s.has-subject", "k8s.role-binding", "rb-1", "k8s.binding-subject", "rb-1:0")
                .relationship("namespace:team", "k8s.subject-service-account", "k8s.binding-subject", "rb-1:0",
                        "k8s.service-account", "sa-uid-1");
        first.boundary.forEach((p, types) -> K8S_RELS.forEach(t -> first.consistency(p, t, ConsistencyClass.FUZZY)));
        s.publish(first);
        ProjectionLab.Run second = s.lab.run(k8s)
                .object("namespace:team", "k8s.role-binding", "rb-1")
                .object("namespace:team", "k8s.service-account", "sa-uid-2", "name", "batch", "namespace", "team")
                .object("namespace:team", "k8s.binding-subject", "rb-1:0", "kind", "ServiceAccount", "name", "batch",
                        "namespace", "team")
                .relationship("namespace:team", "k8s.has-subject", "k8s.role-binding", "rb-1", "k8s.binding-subject", "rb-1:0")
                .relationship("namespace:team", "k8s.subject-service-account", "k8s.binding-subject", "rb-1:0",
                        "k8s.service-account", "sa-uid-2");
        second.boundary.forEach((p, types) -> K8S_RELS.forEach(t -> second.consistency(p, t, ConsistencyClass.FUZZY)));
        s.publish(second);
        CorrelationResult r = s.evaluate();
        PrincipalResult ref = principal(r, "rb-1:0");
        var links = ref.reference().serviceAccounts();
        assertThat(links).extracting(l -> l.serviceAccount().nativeId()).containsExactly("sa-uid-1", "sa-uid-2");
        var gone = links.get(0);
        var current = links.get(1);
        assertThat(gone.endpointResolved()).isTrue();
        assertThat(gone.endpointApplicability()).isEqualTo(principal(r, "sa-uid-1").evidence().applicability());
        assertThat(gone.state()).isNotEqualTo(Results.LinkState.CURRENT);
        assertThat(current.endpointApplicability()).isEqualTo(principal(r, "sa-uid-2").evidence().applicability());
        assertThat(current.state()).isIn(Results.LinkState.CURRENT, Results.LinkState.UNCERTAIN);
        assertThat(gone.applicability()).isNotEqualTo(current.applicability());
        assertThat(ref.association().identityId()).isNull();
        assertThat(ref.entityKind()).isEqualTo(io.identivyr.identity.Vocabulary.EntityKind.PRINCIPAL_REFERENCE);
        // Deterministic: the same evaluation, the same links and digests.
        CorrelationResult again = s.evaluate();
        assertThat(principal(again, "rb-1:0").reference()).isEqualTo(ref.reference());
        assertThat(again.semanticDigest()).isEqualTo(r.semanticDigest());
        result("C-64", "recreated-service-account-links-preserved");
    }

    @Test
    void c26ToC29UncertainEvidenceAndC52TheClassificationKeepsItsCurrency() {
        // C-26 partial entry; C-27 fuzzy entry; C-28 object read during a possible concurrent change;
        // C-29 a later attempt of the source failed.
        Scenario partial = new Scenario().hr("e1001");
        partial.publish(partial.adRun().status(OU_A, "ad.user", CoverageStatus.PARTIAL)
                .object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        CorrelationResult r26 = partial.evaluate();
        check("C-26", partial, r26);

        Scenario fuzzy = new Scenario().hr("e1001");
        fuzzy.publish(fuzzy.adRun().consistency(OU_A, "ad.user", ConsistencyClass.FUZZY)
                .object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        check("C-27", fuzzy, fuzzy.evaluate());

        Scenario concurrent = new Scenario().hr("e1001");
        concurrent.publish(concurrent.adRun().object(OU_A, "ad.user", "u-confirmed",
                Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE), "employee_id", "e1001"));
        check("C-28", concurrent, concurrent.evaluate());

        Scenario failed = new Scenario().hr("e1001");
        failed.publish(failed.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        failed.adRun().fail();
        failed.lab.advance(Duration.ofMinutes(5));
        check("C-29", failed, failed.evaluate());

        PrincipalResult p = principal(r26, "u-confirmed");
        assertThat(p.classification().operator().name()).isEqualTo("HUMAN_ASSOCIATED");
        assertThat(p.classification().currency().name()).isEqualTo("UNCERTAIN");
        assertThat(p.association().definitiveCurrent()).isFalse();
        result("C-52", "human-associated-keeps-currency");
    }

    @Test
    void c30OutOfScopeC31GoneC32AnchorGone() {
        Scenario s = new Scenario().adPartitions(OU_A, OU_B).hr("e1001");
        s.publish(s.adRun().object(OU_B, "ad.user", "u-out-of-scope", "employee_id", "e1001"));
        s.adPartitions(OU_A);
        check("C-30", s, s.evaluate());

        Scenario t = new Scenario().hr("e1001");
        t.publish(t.adRun().object(OU_A, "ad.user", "u-gone", "employee_id", "e1001"));
        t.publish(t.adRun());
        check("C-31", t, t.evaluate());

        Scenario u = new Scenario().hr("e1001");
        u.publish(u.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        u.hr("e1002");
        check("C-32", u, u.evaluate());
    }

    @Test
    void c34ChangedAnchorFactsAreNotReportedAsReuse() {
        Scenario s = new Scenario().hr("e1001:display_name:First Person");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        String before = s.identity("e1001");
        s.hr("e1001:display_name:Second Person:hire_date:2026-11-01");
        CorrelationResult r = s.evaluate();
        check("C-34", s, r);
        assertThat(principal(r, "u-confirmed").association().identityId()).isEqualTo(before);
    }

    @Test
    void c51CompleteEntryOfAPartialRunStaysContemporary() {
        Scenario s = new Scenario().adPartitions(OU_A, OU_B).hr("e1001");
        s.publish(s.adRun().status(OU_B, "ad.user", CoverageStatus.PARTIAL)
                .object(OU_A, "ad.user", "u-complete-entry", "employee_id", "e1001"));
        check("C-51", s, s.evaluate());
    }

    // --- Reproducibility (R05) ------------------------------------------------------------------------------

    @Test
    void c35C56SemanticEqualityAcrossAnUnchangedRediscoveryAndC57ExactReproducibility() {
        Scenario s = new Scenario().hr("e1001", "e1002");
        ProjectionLab.Run run = s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001")
                .object(OU_A, "ad.user", "u-other", "employee_id", "e1002");
        s.publish(run);
        CorrelationResult first = s.evaluate();
        CorrelationResult again = s.evaluate();
        assertThat(again.contentDigest()).isEqualTo(first.contentDigest());
        assertThat(again.context().evaluationContextDigest()).isEqualTo(first.context().evaluationContextDigest());
        assertThat(again).isEqualTo(first);
        result("C-57", "exact-reproducibility");

        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001")
                .object(OU_A, "ad.user", "u-other", "employee_id", "e1002"));
        CorrelationResult later = s.evaluate();
        assertThat(later.context().evaluationContextDigest()).isNotEqualTo(first.context().evaluationContextDigest());
        assertThat(later.semanticDigest()).isEqualTo(first.semanticDigest());
        result("C-35", "semantic-equal-context-differs");
        result("C-56", "semantic-equal-context-differs");
    }

    @Test
    void c36OneEvaluationReadsOneSnapshot() {
        Scenario s = new Scenario().hr("e1001");
        s.publish(s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001"));
        IdentityConfiguration config = s.standard();
        CorrelationResult during = s.lab.read(session -> {
            session.context(); // the snapshot is taken by the first statement
            s.adRun().object(OU_A, "ad.user", "u-confirmed", "employee_id", "e1001")
                    .object(OU_A, "ad.user", "u-arrived", "employee_id", "e1001").publish();
            return IdentityCorrelation.evaluate(session, config);
        });
        assertThat(during.principals()).extracting(p -> p.ref().nativeId()).containsExactly("u-confirmed");
        assertThat(during.principals().getFirst().association().outcome()).isEqualTo(CorrelationOutcome.CONFIRMED);
        CorrelationResult after = s.evaluate(config);
        assertThat(after.principals()).extracting(p -> p.ref().nativeId()).containsExactly("u-arrived", "u-confirmed");
        assertThat(after.principals()).allSatisfy(p -> assertThat(p.association().outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS));
        result("C-36", "snapshot-isolated");
    }
}
