package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.ParameterizedTest;

/** M3-B: the governance rules on evidence that went through the real store, projection and correlation. */
class GovernanceEvaluatorIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String OU = "subtree:ou=x,dc=lab";
    static final String NS = "namespace:a";
    static final Bounds BOUNDS = new Bounds(10, 10_000, 1000, 500, Duration.ofMinutes(1));

    /** HR with E1 and E6 active, E2 and E5 terminated and E3 on leave; a directory; a cluster. Everything as declared. */
    static final class Enterprise {

        final ProjectionLab lab;
        final String hr;
        final String ad;
        final String k8s;
        final Map<String, String> employees = new LinkedHashMap<>(Map.of("E1", "active", "E2", "terminated", "E3", "leave",
                "E5", "terminated", "E6", "active"));
        /** Native id to facts; {@code -} as a value leaves the fact out. */
        final Map<String, Map<String, String>> users = new LinkedHashMap<>();
        final Map<String, Map<String, String>> computers = new LinkedHashMap<>();
        final Map<String, Map<String, String>> serviceAccounts = new LinkedHashMap<>();
        final Map<String, Map<String, String>> bindings = new LinkedHashMap<>();
        final Map<String, List<Map<String, String>>> subjects = new LinkedHashMap<>();
        final List<Object> owners = new ArrayList<>();
        final List<Object> approved = new ArrayList<>();
        final List<Object> privileged = new ArrayList<>();
        final List<Object> exceptions = new ArrayList<>();
        final List<Object> rules = new ArrayList<>();
        /** Written only if not null: the document then lists the PostgreSQL servers to judge. */
        List<Object> databaseServers;
        /** Written only if not null: the memberships and privileges of these servers are then judged too. */
        List<Object> desiredDatabaseServers;
        /** Written only if not null: these groups are then compared with a midPoint. */
        List<Object> midpointGroups;
        /** ClusterRoleBindings, read and declared only after {@link #wholeCluster}. */
        final Map<String, Map<String, String>> clusterBindings = new LinkedHashMap<>();
        List<Object> desiredClusters;
        /** Written only if not null: the documents of before G06 and G07 have neither. */
        List<Object> accountsWithoutPerson;
        List<Object> incompatibleGroups;
        /** Written only if not null: the credential policies that turn G10 on, for a source and account type. */
        List<Object> credentialPolicy;
        boolean ruleEnabled = true;
        boolean ruleTrusted = true;

        Enterprise() {
            this(DB);
        }

        Enterprise(PlatformTestDatabase db) {
            this(new ProjectionLab(db));
        }

        Enterprise(ProjectionLab lab) {
            this(lab, ProjectionLab.key("hr"), ProjectionLab.key("ad"), ProjectionLab.key("k8s"));
        }

        Enterprise(ProjectionLab lab, String hr, String ad, String k8s) {
            this.lab = lab;
            this.hr = hr;
            this.ad = ad;
            this.k8s = k8s;
            lab.configure(hr, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
            lab.configure(ad, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user", "ad.computer", "ad.group"), List.of()));
            lab.configure(k8s, "k8s-1", "kubernetes", "uid-a", grant(NS,
                    List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"), List.of("k8s.has-subject")));
        }

        static Map<String, String> with(Map<String, String> base, String... facts) {
            Map<String, String> out = new HashMap<>(base);
            for (int i = 0; i < facts.length; i += 2) {
                if (facts[i + 1].equals("-")) {
                    out.remove(facts[i]);
                } else {
                    out.put(facts[i], facts[i + 1]);
                }
            }
            return out;
        }

        Enterprise user(String id, String employee, String... facts) {
            users.put(id, with(with(Map.of("sam_account_name", "login-" + id, "account_disabled", "false",
                    "has_service_principal_name", "false"), "employee_id", employee), facts));
            return this;
        }

        Enterprise computer(String id, String... facts) {
            computers.put(id, with(Map.of("sam_account_name", id + "$", "managed_service_account", "false"), facts));
            return this;
        }

        Enterprise serviceAccount(String id, String... facts) {
            serviceAccounts.put(id, with(Map.of("namespace", "a", "name", id), facts));
            return this;
        }

        Enterprise binding(String id, List<Map<String, String>> of, String... facts) {
            bindings.put(id, with(Map.of("namespace", "a", "name", id, "role_ref_kind", "Role", "role_ref_name", "view",
                    "role_ref_api_group", "rbac.authorization.k8s.io", "subject_count", Integer.toString(of.size())), facts));
            subjects.put(id, of);
            return this;
        }

        /** Reads the ClusterRoleBindings too, and declares that these are all there should be. */
        Enterprise wholeCluster(Map<?, ?>... approvedBindings) {
            lab.configure(k8s, "k8s-1", "kubernetes", "uid-a", grant(NS, List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"),
                    List.of("k8s.has-subject")), grant("cluster", List.of("k8s.cluster-role-binding", "k8s.binding-subject"), List.of("k8s.has-subject")));
            return desired(approvedBindings);
        }

        Enterprise desired(Map<?, ?>... approvedBindings) {
            desiredClusters = List.of(Map.of("source", k8s, "clusterRoleBindings", List.of(approvedBindings)));
            return this;
        }

        static Map<String, Object> clusterApproval(String name, String role, String... serviceAccounts) {
            return Map.of("name", name, "roleRef", Map.of("kind", "ClusterRole", "name", role), "subjects", java.util.stream.Stream.of(serviceAccounts)
                    .map(n -> Map.of("kind", "ServiceAccount", "namespace", "a", "name", n)).toList());
        }

        Enterprise clusterBinding(String id, String name, String role, List<Map<String, String>> of) {
            clusterBindings.put(id, Map.of("name", name, "role_ref_kind", "ClusterRole", "role_ref_name", role,
                    "role_ref_api_group", "rbac.authorization.k8s.io", "subject_count", Integer.toString(of.size())));
            subjects.put(id, of);
            return this;
        }

        static Map<String, String> subject(String name, String... facts) {
            return with(Map.of("kind", "ServiceAccount", "namespace", "a", "name", name), facts);
        }

        Enterprise owner(String source, String type, String namespace, String name, String owner) {
            owners.add(Map.of("source", source, "type", type, "namespace", namespace, "name", name, "owner", owner));
            return this;
        }

        Enterprise approve(String binding, String... serviceAccounts) {
            approved.add(Map.of("source", k8s, "namespace", "a", "name", binding, "roleRef", Map.of("kind", "Role", "name", "view"),
                    "subjects", java.util.stream.Stream.of(serviceAccounts)
                            .map(n -> Map.of("kind", "ServiceAccount", "namespace", "a", "name", n)).toList()));
            return this;
        }

        private static void observe(Run run, String partition, String type, String id, Map<String, String> facts) {
            run.observed(partition, type, id, facts);
        }

        Run hrRun() {
            Run run = lab.run(hr);
            employees.forEach((id, status) -> observe(run, "source", "hr.employee", id, with(Map.of("hire_date", "2020-01-01",
                    "display_name", "Employee"), "employment_status", status)));
            return run;
        }

        Run adRun() {
            Run run = lab.run(ad);
            users.forEach((id, f) -> observe(run, OU, "ad.user", id, f));
            computers.forEach((id, f) -> observe(run, OU, "ad.computer", id, f));
            return run;
        }

        Run k8sRun() {
            Run run = lab.run(k8s);
            serviceAccounts.forEach((id, f) -> observe(run, NS, "k8s.service-account", id, f));
            bindings.forEach((id, f) -> observe(run, NS, "k8s.role-binding", id, f));
            clusterBindings.forEach((id, f) -> observe(run, "cluster", "k8s.cluster-role-binding", id, f));
            subjects.forEach((id, list) -> list.forEach(s -> {
                boolean wide = clusterBindings.containsKey(id);
                String at = wide ? "cluster" : NS;
                String subjectId = id + ":" + s.get("kind") + "/" + s.getOrDefault("namespace", "") + "/" + s.get("name");
                observe(run, at, "k8s.binding-subject", subjectId, s);
                run.relationship(at, "k8s.has-subject", wide ? "k8s.cluster-role-binding" : "k8s.role-binding", id, "k8s.binding-subject", subjectId);
            }));
            return run;
        }

        Enterprise discover() {
            hrRun().publish();
            adRun().publish();
            k8sRun().publish();
            lab.advance(Duration.ofMinutes(5));
            return this;
        }

        IdentityConfiguration identity() {
            CorrelationRule rule = new CorrelationRule("ad-number", ruleEnabled, ruleTrusted, ad, "ad.user", List.of("employee_id", "employee_number"), hr,
                    ruleTrusted ? CorrelationExpectedResultsIT.APPROVAL : null, ruleTrusted ? IdentityConfiguration.APPROVAL_SCOPE : null);
            return new IdentityConfiguration(Optional.of(hr), true, List.of(rule), EvaluationBounds.laboratory());
        }

        Declarations declarations(String people, List<String> directories, List<String> clusters) {
            Map<String, Object> d = new HashMap<>();
            d.put("schema", Declarations.SCHEMA);
            d.put("id", "it");
            d.put("version", 7); // not 1, which a fixed value could be
            d.put("people", people);
            d.put("directories", directories);
            d.put("clusters", clusters);
            d.put("nonHumanOwners", owners);
            d.put("roleBindings", approved);
            d.put("privilegedGroups", privileged);
            d.put("exceptions", exceptions);
            if (!rules.isEmpty()) {
                d.put("rules", rules);
            }
            if (databaseServers != null) {
                d.put("databaseServers", databaseServers);
            }
            if (desiredDatabaseServers != null) {
                d.put("desiredDatabaseServers", desiredDatabaseServers);
            }
            if (midpointGroups != null) {
                d.put("midpointGroups", midpointGroups);
            }
            if (desiredClusters != null) {
                d.put("desiredClusters", desiredClusters);
            }
            if (accountsWithoutPerson != null) {
                d.put("accountsWithoutPerson", accountsWithoutPerson);
            }
            if (incompatibleGroups != null) {
                d.put("incompatibleGroups", incompatibleGroups);
            }
            if (credentialPolicy != null) {
                d.put("credentialPolicy", credentialPolicy);
            }
            return Declarations.decode(d);
        }

        Declarations declarations() {
            return declarations(hr, List.of(ad), List.of(k8s));
        }

        Evaluation evaluate() {
            return evaluate(declarations(), BOUNDS);
        }

        Evaluation evaluate(Declarations declarations, Bounds bounds) {
            return evaluated(declarations, bounds).evaluation();
        }

        Evaluated evaluated(Declarations declarations, Bounds bounds) {
            return new GovernanceEvaluator(lab.projection(), identity(), bounds).evaluate(declarations);
        }

        Assessment assessment(Evaluation e, Rule rule, String source, String type, String id) {
            return e.assessments().stream().filter(a -> a.rule() == rule && a.object().equals(new EntityRef(source, type, id)))
                    .findFirst().orElseThrow(() -> new AssertionError("no assessment " + rule + " " + type + " " + id));
        }

        Outcome account(Evaluation e, String id) {
            return assessment(e, Rule.G01, ad, "ad.user", id).outcome();
        }
    }

    /** Rule and native id; a G05 finding also says on which source, by its kind. */
    private static String name(Finding f) {
        String source = f.object().source();
        return f.rule() + " " + f.object().nativeId() + (f.rule() == Rule.G05 ? " " + source.substring(0, source.indexOf('-')) : "");
    }

    private static Set<String> found(Evaluation e) {
        return e.findings().stream().map(GovernanceEvaluatorIT::name).collect(Collectors.toSet());
    }

    private static Set<String> reasons(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toSet());
    }

    private static Map<String, Change> changes(Evaluation before, Evaluation now) {
        Map<String, String> names = new HashMap<>();
        for (Evaluation e : List.of(before, now)) {
            e.findings().forEach(f -> names.put(f.key().value(), name(f)));
        }
        return Comparison.compare(before.evaluatedAt(), before.findings().stream().map(Open::of).toList(), now).stream()
                .collect(Collectors.toMap(t -> names.get(t.key().value()), Comparison.Transition::change));
    }

    /** One of every violation, and next to each its compliant twin. */
    static Enterprise divergent() {
        return divergent(DB);
    }

    static Enterprise divergent(PlatformTestDatabase db) {
        return divergent(new Enterprise(db));
    }

    static Enterprise divergent(Enterprise x) {
        x.user("u-active", "E1").user("u-leave", "E3").user("u-leaver", "E2").user("u-leaver-off", "E5", "account_disabled", "true");
        x.user("svc", "-", "has_service_principal_name", "true").owner(x.ad, "ad.user", "", "login-svc", "E1");
        x.user("svc-lost", "E6", "has_service_principal_name", "true");
        x.computer("pc").computer("msa", "managed_service_account", "true");
        x.serviceAccount("sa-ok").owner(x.k8s, "k8s.service-account", "a", "sa-ok", "E3");
        x.serviceAccount("sa-none").serviceAccount("sa-left").owner(x.k8s, "k8s.service-account", "a", "sa-left", "E2");
        x.binding("rb-ok", List.of(Enterprise.subject("sa-ok"))).approve("rb-ok", "sa-ok");
        x.binding("rb-new", List.of(Enterprise.subject("sa-ok")));
        x.binding("rb-role", List.of(Enterprise.subject("sa-ok")), "role_ref_name", "admin").approve("rb-role", "sa-ok");
        x.binding("rb-more", List.of(Enterprise.subject("sa-ok"), Enterprise.subject("sa-none"))).approve("rb-more", "sa-ok");
        x.binding("rb-twice", List.of(Enterprise.subject("sa-ok", "occurrences", "2")), "subject_count", "2").approve("rb-twice", "sa-ok");
        x.binding("rb-less", List.of()).approve("rb-less", "sa-ok");
        return x;
    }

    static final Set<String> VIOLATIONS = Set.of("G01 u-leaver", "G02 svc-lost", "G02 msa", "G02 sa-none", "G02 sa-left",
            "G03 rb-new", "G03 rb-role", "G03 rb-more", "G03 rb-less");

    @Test
    @DisplayName("Every violation is found and nothing else, with the evidence and the context of the projection")
    void everyViolationAndNothingElse() {
        Enterprise x = divergent().discover();
        Evaluation e = x.evaluate();
        assertThat(found(e)).isEqualTo(VIOLATIONS);
        assertThat(x.account(e, "u-active")).isEqualTo(Outcome.COMPLIANT);
        assertThat(x.account(e, "u-leave")).isEqualTo(Outcome.COMPLIANT);
        assertThat(x.account(e, "u-leaver-off")).isEqualTo(Outcome.COMPLIANT);
        assertThat(x.account(e, "svc")).as("declared, and names nobody").isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(x.assessment(e, Rule.G02, x.ad, "ad.computer", "pc").outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(x.assessment(e, Rule.G03, x.k8s, "k8s.role-binding", "rb-ok").outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(x.assessment(e, Rule.G03, x.k8s, "k8s.role-binding", "rb-twice").outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(e.evaluatedAt()).isEqualTo(x.lab.now);
        assertThat(e.epochs()).as("also of undeclared sources: the correlation reads them all")
                .isEqualTo(x.lab.<Map<String, String>>read(s -> s.context().epochs())).containsKeys(x.hr, x.ad, x.k8s);
        assertThat(e.projectionConfigurationDigest()).isEqualTo(x.lab.<String>read(s -> s.context().configurationDigest()));
        Finding leaver = e.findings().stream().filter(f -> f.rule() == Rule.G01).findFirst().orElseThrow();
        var stored = x.lab.object(x.ad, "ad.user", "u-leaver");
        assertThat(leaver.detail()).isEqualTo(new Finding.LeaverAccount(new EntityRef(x.hr, "hr.employee", "E2")));
        assertThat(leaver.evidence().getFirst().observed().observationId()).isEqualTo(stored.latestObservation().observationId());
        assertThat(leaver.evidence().getFirst().observed().runId()).isEqualTo(stored.latestObservation().runId());
        assertThat(leaver.evidence().getFirst().observed().partition()).isEqualTo(OU);
    }

    /** Every finding of G01 to G03 about these objects is open and undecided. */
    private static void nothingIsDecided(Enterprise x, Evaluation before, String source, String kind) {
        Set<String> about = before.findings().stream().filter(f -> f.object().source().equals(source) && f.object().type().startsWith(kind))
                .map(GovernanceEvaluatorIT::name).collect(Collectors.toSet());
        assertThat(about).isNotEmpty();
        Evaluation now = x.evaluate();
        assertThat(now.assessments()).filteredOn(a -> a.object().source().equals(source) && a.object().type().startsWith(kind)
                && a.rule() != Rule.G05).isNotEmpty().allSatisfy(a -> assertThat(reasons(a)).as(a.object().nativeId()).contains("outside-observed-scope"));
        assertThat(changes(before, now))
                .containsAllEntriesOf(about.stream().collect(Collectors.toMap(n -> n, n -> Change.NOT_VERIFIABLE)));
    }

    @Test
    @DisplayName("Objects that the configuration no longer reads are history: nothing about them is confirmed or closed")
    void reducedScope() {
        Enterprise x = divergent().discover();
        Evaluation before = x.evaluate();
        x.lab.configure(x.ad, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.computer", "ad.group"), List.of()));
        nothingIsDecided(x, before, x.ad, "ad.user");
        x.lab.run(x.ad).publish();
        x.lab.advance(Duration.ofMinutes(5));
        nothingIsDecided(x, before, x.ad, "ad.user");
    }

    @Test
    @DisplayName("Objects of another domain or cluster behind the same source are history too")
    void anotherIdentity() {
        Enterprise x = divergent().discover();
        Evaluation before = x.evaluate();
        x.lab.configure(x.ad, "ad-2", "active-directory", "dom-2", grant(OU, List.of("ad.user", "ad.computer", "ad.group"), List.of()));
        nothingIsDecided(x, before, x.ad, "ad.");
        x.lab.configure(x.k8s, "k8s-2", "kubernetes", "uid-b", grant(NS,
                List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"), List.of("k8s.has-subject")));
        nothingIsDecided(x, before, x.k8s, "k8s.");
    }

    @Test
    @DisplayName("Two subjects that cannot be told apart are not the approved one")
    void confusedSubjects() {
        Enterprise x = new Enterprise();
        x.serviceAccount("sa").binding("rb", List.of(Enterprise.subject("sa"))).approve("rb", "sa");
        x.hrRun().publish();
        x.adRun().publish();
        x.k8sRun().observed(NS, "k8s.binding-subject", "rb/again", Enterprise.subject("sa"))
                .relationship(NS, "k8s.has-subject", "k8s.role-binding", "rb", "k8s.binding-subject", "rb/again").publish();
        x.lab.advance(Duration.ofMinutes(5));
        assertThat(x.assessment(x.evaluate(), Rule.G03, x.k8s, "k8s.role-binding", "rb").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    @DisplayName("A subject that is still there does not prove that the binding still names it")
    void aLinkHasItsOwnEvidence() {
        Enterprise x = new Enterprise();
        x.serviceAccount("sa").binding("rb", List.of(Enterprise.subject("sa"))).approve("rb", "sa").discover();
        assertThat(x.assessment(x.evaluate(), Rule.G03, x.k8s, "k8s.role-binding", "rb").outcome()).isEqualTo(Outcome.COMPLIANT);
        x.lab.run(x.k8s).observed(NS, "k8s.role-binding", "rb", x.bindings.get("rb"))
                .observed(NS, "k8s.binding-subject", "rb:ServiceAccount/a/sa", Enterprise.subject("sa"))
                .status(NS, "k8s.has-subject", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        assertThat(x.assessment(x.evaluate(), Rule.G03, x.k8s, "k8s.role-binding", "rb").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    @DisplayName("A leaver's account carries the reservations of its association")
    void reservationsAreNamed() {
        Enterprise x = new Enterprise();
        x.user("u", "E2").discover();
        assertThat(x.evaluate().findings()).filteredOn(f -> f.rule() == Rule.G01).singleElement()
                .satisfies(f -> assertThat(f.qualifications()).extracting(Reason::code).contains("cross-source-evidence-not-simultaneous"));
    }

    @Test
    @DisplayName("A failed, partial or old discovery closes nothing, and the controls say that they are not evaluable")
    void weakEvidenceClosesNothing() {
        Enterprise x = divergent().discover();
        Evaluation before = x.evaluate();
        x.users.clear();
        x.adRun().fail();
        x.bindings.clear();
        x.subjects.clear();
        x.k8sRun().status(NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        Evaluation weak = x.evaluate();
        Map<String, Change> changes = changes(before, weak);
        assertThat(changes).containsEntry("G01 u-leaver", Change.NOT_VERIFIABLE).containsEntry("G03 rb-new", Change.NOT_VERIFIABLE)
                .containsEntry("G02 msa", Change.NOT_VERIFIABLE).containsEntry("G02 svc-lost", Change.NOT_VERIFIABLE)
                .containsEntry("G05 G01 ad", Change.NEW).containsEntry("G05 G03 k8s", Change.NEW);
        assertThat(changes.values()).doesNotContain(Change.CLOSED_ABSENT, Change.CLOSED_COMPLIANT);

        x.lab.advance(Duration.ofDays(30));
        Evaluation old = x.evaluate();
        assertThat(changes(before, old).entrySet()).allSatisfy(c -> assertThat(c.getValue())
                .isEqualTo(c.getKey().startsWith("G05") ? Change.NEW : Change.NOT_VERIFIABLE));
    }

    @Test
    @DisplayName("A corrected or vanished object closes its finding with fresh evidence, and a return is the same finding")
    void correctionAndReturn() {
        Enterprise x = divergent().discover();
        Evaluation first = x.evaluate();
        x.user("u-leaver", "E2", "account_disabled", "true");
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        x.discover();
        Evaluation second = x.evaluate();
        assertThat(changes(first, second)).containsEntry("G01 u-leaver", Change.CLOSED_COMPLIANT)
                .containsEntry("G03 rb-new", Change.CLOSED_ABSENT).containsEntry("G02 msa", Change.UNCHANGED);
        x.user("u-leaver", "E2");
        x.discover();
        Evaluation third = x.evaluate();
        assertThat(changes(second, third)).containsEntry("G01 u-leaver", Change.NEW);
        assertThat(third.findings()).anyMatch(f -> f.rule() == Rule.G01 && first.findings().stream().anyMatch(o -> o.key().equals(f.key())));
    }

    @Test
    @DisplayName("An object missing from a complete reading closes nothing if the reading is old, or a later one failed")
    void absenceNeedsACleanReading() {
        Enterprise x = divergent().discover();
        Evaluation before = x.evaluate();
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        x.discover();
        assertThat(changes(before, x.evaluate())).containsEntry("G03 rb-new", Change.CLOSED_ABSENT);
        Instant read = x.lab.now;
        x.lab.advance(Duration.ofDays(30));
        assertThat(changes(before, x.evaluate())).as("old").containsEntry("G03 rb-new", Change.NOT_VERIFIABLE);
        x.lab.now = read;
        x.k8sRun().fail();
        x.lab.advance(Duration.ofMinutes(5));
        assertThat(changes(before, x.evaluate())).as("a later one failed").containsEntry("G03 rb-new", Change.NOT_VERIFIABLE);
    }

    @Test
    @DisplayName("Values that were not observed, or are not understood, are counted and never judged")
    void missingValues() {
        Enterprise x = new Enterprise();
        x.employees.put("E4", "retired");
        x.user("u-state", "E2", "account_disabled", "-").user("u-login", "E2", "sam_account_name", "-").user("u-status", "E4");
        x.user("u-spn", "E1", "has_service_principal_name", "-");
        x.computer("c-kind", "managed_service_account", "-");
        x.serviceAccount("sa-name", "name", "-").serviceAccount("sa-ns", "namespace", "-");
        x.binding("rb-role", List.of(), "role_ref_name", "-").binding("rb-kind", List.of(), "role_ref_kind", "-");
        x.binding("rb-count", List.of(), "subject_count", "many").binding("rb-negative", List.of(), "subject_count", "-1");
        x.binding("rb-short", List.of(Enterprise.subject("a")), "subject_count", "2");
        x.binding("rb-times", List.of(Enterprise.subject("a", "occurrences", "many")));
        x.binding("rb-subject", List.of(Enterprise.subject("a", "kind", "-")));
        x.binding("rb-subject-ns", List.of(Enterprise.subject("a", "namespace", "-")));
        x.discover();
        Evaluation e = x.evaluate();
        assertThat(e.findings()).allMatch(f -> f.rule() == Rule.G05);
        assertThat(x.account(e, "u-state")).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(x.account(e, "u-login")).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(x.account(e, "u-status")).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(x.account(e, "u-spn")).as("G01 does not need the missing value").isEqualTo(Outcome.COMPLIANT);
        Assessment spn = x.assessment(e, Rule.G02, x.ad, "ad.user", "u-spn");
        assertThat(spn.reasons()).contains(new Reason("fact-not-observed", "has_service_principal_name"));
        for (String id : List.of("rb-role", "rb-kind", "rb-count", "rb-negative", "rb-short", "rb-times", "rb-subject", "rb-subject-ns")) {
            assertThat(x.assessment(e, Rule.G03, x.k8s, "k8s.role-binding", id).outcome()).as(id).isEqualTo(Outcome.NOT_EVALUABLE);
        }
        for (String id : List.of("sa-name", "sa-ns")) {
            assertThat(x.assessment(e, Rule.G02, x.k8s, "k8s.service-account", id).outcome()).as(id).isEqualTo(Outcome.NOT_EVALUABLE);
        }
        assertThat(x.assessment(e, Rule.G02, x.ad, "ad.computer", "c-kind").outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    @DisplayName("Only a definitive association names a person; only an account without a number names nobody")
    void associations() {
        Enterprise x = new Enterprise();
        x.user("u-nobody", "-").user("u-unknown", "E9").user("u-two", "E1", "employee_number", "E2");
        x.user("robot", "-").owner(x.ad, "ad.user", "", "login-robot", "E1");
        x.user("robot-named", "E9").owner(x.ad, "ad.user", "", "login-robot-named", "E1");
        x.discover();
        Evaluation e = x.evaluate();
        assertThat(reasons(x.assessment(e, Rule.G01, x.ad, "ad.user", "u-nobody"))).contains("no-person-identifier");
        for (String id : List.of("u-unknown", "u-two", "robot-named")) {
            Assessment a = x.assessment(e, Rule.G01, x.ad, "ad.user", id);
            assertThat(a.outcome()).as(id).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(reasons(a)).as(id).contains("association-not-settled").doesNotContain("no-person-identifier");
        }
        assertThat(x.account(e, "robot")).isEqualTo(Outcome.NOT_APPLICABLE);

        x.ruleTrusted = false;
        x.employees.put("E7", "terminated");
        x.user("u-leaver", "E7");
        x.discover();
        Evaluation candidates = x.evaluate();
        assertThat(found(candidates)).as("a candidate accuses nobody").doesNotContain("G01 u-leaver");
        assertThat(reasons(x.assessment(candidates, Rule.G01, x.ad, "ad.user", "u-leaver"))).contains("association-candidate", "candidate-rule");

        x.ruleEnabled = false;
        Evaluation without = x.evaluate();
        for (String id : List.of("u-nobody", "u-two", "robot")) {
            assertThat(reasons(x.assessment(without, Rule.G01, x.ad, "ad.user", id))).as("no rule looked for a number: " + id)
                    .contains("association-not-settled").doesNotContain("no-person-identifier");
        }
    }

    @Test
    @DisplayName("Declarations that do not fit the installation are refused, and so are more sources than the bound")
    void refusals() {
        Enterprise x = new Enterprise().user("u", "E1").user("v", "E2").serviceAccount("s").discover();
        refused("people-source-is-not-the-authoritative-source", x, x.declarations(x.ad, List.of(x.hr), List.of(x.k8s)), BOUNDS);
        refused("declared-source-unknown", x, x.declarations(x.hr, List.of("nowhere"), List.of(x.k8s)), BOUNDS);
        refused("declared-source-unknown", x, x.declarations(x.hr, List.of(x.ad), List.of(x.k8s, "nowhere")), BOUNDS);
        refused("declared-source-of-another-kind", x, x.declarations(x.hr, List.of(x.k8s), List.of(x.ad)), BOUNDS);
        refused("bound:too-many-sources", x, x.declarations(), new Bounds(2, 1000, 1000, 500, Duration.ofMinutes(1)));
    }

    private static void refused(String code, Enterprise x, Declarations declarations, Bounds bounds) {
        assertThatThrownBy(() -> x.evaluate(declarations, bounds)).isInstanceOfSatisfying(RefusedException.class,
                r -> assertThat(r.code()).isEqualTo(code));
    }

    @Test
    @DisplayName("Projection and correlation are read in one session")
    void oneSession() {
        Enterprise x = divergent().discover();
        JdbcCurrentStateProjection real = x.lab.projection();
        AtomicInteger sessions = new AtomicInteger();
        CurrentStateProjection counted = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                sessions.incrementAndGet();
                return real.read(reader);
            }
        };
        assertThat(found(new GovernanceEvaluator(counted, x.identity(), BOUNDS).evaluate(x.declarations()).evaluation())).isEqualTo(VIOLATIONS);
        assertThat(sessions).hasValue(1);
    }

    // --- G04 on the evaluator of M2-8 ------------------------------------------------------------------

    private static final List<String> DIRECTORY = List.of("ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group");

    static String guid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    /** A directory with the privileged group Admins, which admits ann. ann is a direct member, eve through Team, bob is not one. */
    static final class Privileged {

        final Enterprise x;
        final List<String> admitted = new ArrayList<>(List.of("ann"));

        Privileged() {
            this(new Enterprise());
        }

        Privileged(Enterprise x) {
            this.x = x;
            x.lab.configure(x.ad, "ad-1", "active-directory", "dom-1", grant(OU, DIRECTORY.subList(0, 3), DIRECTORY.subList(3, 5)));
            x.hrRun().publish();
            x.k8sRun().publish();
        }

        Run run(String version) {
            Run run = x.lab.run(x.ad).connectorVersion(version);
            DIRECTORY.forEach(t -> run.consistency(OU, t, ConsistencyClass.BRACKETED));
            for (String u : List.of("ann", "bob", "eve")) {
                run.observed(OU, "ad.user", guid(u), Map.of("sam_account_name", u, "account_disabled", "false", "has_service_principal_name", "false"));
                run.relationship(OU, "ad.primary-group", "ad.user", guid(u), "ad.group", guid("everybody"));
            }
            run.observed(OU, "ad.group", guid("admins"), Map.of("sam_account_name", "Admins"));
            run.observed(OU, "ad.group", guid("team"), Map.of("sam_account_name", "Team"));
            run.relationship(OU, "ad.member-of", "ad.user", guid("ann"), "ad.group", guid("admins"));
            run.relationship(OU, "ad.member-of", "ad.group", guid("team"), "ad.group", guid("admins"));
            run.relationship(OU, "ad.member-of", "ad.user", guid("eve"), "ad.group", guid("team"));
            return run;
        }

        Evaluation evaluate() {
            x.privileged.clear();
            x.privileged.add(Map.of("source", x.ad, "name", "admins",
                    "members", admitted.stream().map(n -> Map.of("type", "ad.user", "name", n)).toList()));
            return x.evaluate();
        }

        /** Of each account the outcome of G04, and of an undecided one the codes. */
        static Map<String, String> outcomes(Evaluation e) {
            Map<String, String> names = Stream.of("ann", "bob", "eve", "gone").collect(Collectors.toMap(GovernanceEvaluatorIT::guid, n -> n));
            return e.assessments().stream().filter(a -> a.rule() == Rule.G04).collect(Collectors.toMap(a -> names.get(a.object().nativeId()),
                    a -> a.outcome() + (a.outcome() == Outcome.NOT_EVALUABLE
                            ? " " + a.reasons().stream().map(Reason::code).distinct().sorted().toList() : "")));
        }

        static boolean controlEvaluable(Evaluation e) {
            return found(e).stream().noneMatch(f -> f.startsWith("G05 G04"));
        }
    }

    @Test
    @DisplayName("G04: a member nobody admitted is found, also through another group, and the others are cleared")
    void privilegedGroups() {
        Privileged p = new Privileged();
        p.run("0.2.0").publish();
        Evaluation e = p.evaluate();
        assertThat(Privileged.outcomes(e)).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "COMPLIANT", "eve", "VIOLATION"));
        assertThat(Privileged.controlEvaluable(e)).isTrue();
        // A later complete run without the nested membership clears the last one too.
        p.x.lab.advance(Duration.ofMinutes(5));
        Run second = p.run("0.2.0");
        second.relationships.removeIf(r -> r.from().nativeId().value().equals(guid("eve")) && r.type().value().equals("ad.member-of"));
        second.publish();
        assertThat(Privileged.outcomes(p.evaluate())).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "COMPLIANT", "eve", "COMPLIANT"));
    }

    @Test
    @DisplayName("G04: what a connector before 0.2.0 read decides nothing, until a later one completed a discovery")
    void privilegedGroupsReadByAnOldConnector() {
        Privileged p = new Privileged();
        p.run("0.1.0").publish();
        String undecided = "NOT_EVALUABLE [evidence-from-superseded-connector, membership-not-established";
        Evaluation e = p.evaluate();
        assertThat(Privileged.outcomes(e)).containsEntry("ann", "COMPLIANT")
                .hasEntrySatisfying("bob", o -> assertThat(o).startsWith(undecided)).hasEntrySatisfying("eve", o -> assertThat(o).startsWith(undecided));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
        // With everybody admitted there is nobody to judge, and the control is still blind: that connector may have hidden a member.
        p.admitted.addAll(List.of("bob", "eve"));
        e = p.evaluate();
        assertThat(Privileged.outcomes(e)).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "COMPLIANT", "eve", "COMPLIANT"));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
        p.x.lab.advance(Duration.ofMinutes(5));
        p.run("0.2.0").publish();
        assertThat(Privileged.controlEvaluable(p.evaluate())).isTrue();
        p.admitted.retainAll(List.of("ann"));
        assertThat(Privileged.outcomes(p.evaluate())).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "COMPLIANT", "eve", "VIOLATION"));
    }

    @Test
    @DisplayName("G04: a member list that was not read whole clears nobody, and a member outside the subtrees keeps the control blind")
    void privilegedGroupsWithHiddenMembers() {
        Privileged p = new Privileged();
        p.run("0.2.0").status(OU, "ad.member-of", CoverageStatus.PARTIAL).publish();
        Evaluation e = p.evaluate();
        assertThat(Privileged.outcomes(e)).containsEntry("ann", "COMPLIANT")
                .hasEntrySatisfying("bob", o -> assertThat(o).startsWith("NOT_EVALUABLE")).hasEntrySatisfying("eve", o -> assertThat(o).startsWith("NOT_EVALUABLE"));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
        p.x.lab.advance(Duration.ofMinutes(5));
        p.run("0.2.0").relationship(OU, "ad.member-of", "ad.user", guid("gone"), "ad.group", guid("team")).publish();
        e = p.evaluate();
        assertThat(Privileged.outcomes(e)).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "COMPLIANT", "eve", "VIOLATION",
                "gone", "NOT_EVALUABLE [member-not-observed]"));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @DisplayName("G04: a foreign principal or a contact in the group is named and keeps the control blind; only the first can stand for others")
    @CsvSource({"ad.foreign-security-principal,'NOT_EVALUABLE [member-list-not-observed, membership-not-established]'", "ad.contact,COMPLIANT"})
    void privilegedGroupsWithAForeignMember(String type, String others) {
        Privileged p = new Privileged();
        p.run("0.3.0").relationship(OU, "ad.member-of", type, guid("gone"), "ad.group", guid("team")).publish();
        Evaluation e = p.evaluate();
        assertThat(Privileged.outcomes(e)).isEqualTo(Map.of("ann", "COMPLIANT", "bob", others, "eve", "VIOLATION",
                "gone", "NOT_EVALUABLE [member-not-observed]"));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
    }

    @Test
    @DisplayName("G04: a question that is too long has no answer, and the control says so")
    void privilegedGroupsTooLarge() {
        Privileged p = new Privileged();
        p.run("0.2.0").publish();
        p.evaluate();
        Evaluation e = new GovernanceEvaluator(p.x.lab.projection(), p.x.identity(), BOUNDS, 2).evaluate(p.x.declarations()).evaluation();
        assertThat(Privileged.outcomes(e)).isEqualTo(Map.of("ann", "COMPLIANT", "bob", "NOT_EVALUABLE [membership-not-established, membership-over-bound]",
                "eve", "NOT_EVALUABLE [membership-not-established, membership-over-bound]"));
        assertThat(Privileged.controlEvaluable(e)).isFalse();
    }

    @Test
    @DisplayName("G04: a directory whose subtrees are no longer configured is not evaluable, and the other rules still are evaluated")
    void privilegedGroupsWithoutSubtree() {
        Privileged p = new Privileged();
        p.run("0.2.0").publish();
        p.evaluate();
        p.x.lab.unconfigure(p.x.ad);
        IdentityConfiguration withoutRules = new IdentityConfiguration(Optional.of(p.x.hr), true, List.of(), EvaluationBounds.laboratory());
        Evaluation e = new GovernanceEvaluator(p.x.lab.projection(), withoutRules, BOUNDS).evaluate(p.x.declarations()).evaluation();
        assertThat(Privileged.outcomes(e).get("eve")).contains("outside-observed-scope");
        assertThat(Privileged.outcomes(e).values()).doesNotContain("VIOLATION");
        assertThat(Privileged.controlEvaluable(e)).isFalse();
    }
}
