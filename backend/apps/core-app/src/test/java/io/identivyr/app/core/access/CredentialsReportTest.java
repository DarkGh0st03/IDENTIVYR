package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.observation.projection.*;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * The {@code credentials-report} command over an in-memory projection: that it dispatches each system to its reader,
 * writes the "missing" block before the credentials, says plainly when a system's dates are not collected, refuses an
 * unknown source, and escapes the text report. The readers' own behaviours (expiry values, per-(SA,Secret) rows,
 * not-observed existence) are pinned by CredentialsPostgresqlTest and CredentialsKubernetesTest; here is the command.
 */
class CredentialsReportTest {

    static final UUID RUN = new UUID(1, 1);
    final Map<String, SourceState> sources = new TreeMap<>();
    final Map<String, List<ObjectState>> objects = new TreeMap<>();
    final Map<String, List<RelationshipState>> rels = new TreeMap<>();
    final Map<String, List<CoverageEntryState>> cover = new TreeMap<>();

    void source(String key, String type, EntryResult result, List<EntryKey> boundary) {
        sources.put(key, new SourceState(key, true, null, type, boundary, null, null, null, null, null, null, null, List.of(), 0, false, null, List.of(),
                IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1"));
        objects.put(key, new ArrayList<>());
        rels.put(key, new ArrayList<>());
        cover.put(key, new ArrayList<>(boundary.stream().map(b -> new CoverageEntryState(b, true, true, result, null, null, null, null, null,
                new Freshness(FreshnessState.STALE, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, "x"))).toList()));
    }

    void object(String s, String type, String id, String partition, String... f) {
        Map<String, String> facts = new TreeMap<>();
        for (int i = 0; i < f.length; i += 2) {
            facts.put(f[i], f[i + 1]);
        }
        objects.get(s).add(new ObjectState(s, type, id, partition, Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new FactVersion(1, RUN, RUN, Instant.EPOCH, facts), new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()),
                RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
        objects.get(s).sort(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId));
    }

    CurrentStateProjection projection() {
        ProjectionSession session = (ProjectionSession) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ProjectionSession.class},
                (p, m, a) -> switch (m.getName()) {
                    case "context" -> new EvaluationContext(Instant.EPOCH, "cfg", Map.of("k8s", "e1", "pg", "e1", "ad", "e1"));
                    case "sources" -> List.copyOf(sources.values());
                    case "source" -> Optional.ofNullable(sources.get(a[0]));
                    case "coverage" -> cover.get(a[0]);
                    case "objects" -> ((Optional<?>) a[1]).isPresent() ? List.of() : objects.get(a[0]);
                    case "relationships" -> ((Optional<?>) a[1]).isPresent() ? List.of() : rels.get(a[0]);
                    default -> throw new AssertionError(m.getName());
                });
        return new CurrentStateProjection() {
            @Override public <T> T read(Reader<T> r) {
                return r.read(session);
            }
        };
    }

    Map<String, Object> run(String... args) {
        CurrentStateProjection p = projection();
        return CredentialsReport.report(p, new SourceLoader(p, new Bounds(10, 100000, 1000, 500, Duration.ofMinutes(1))), CredentialsReport.Options.of(args));
    }

    static String text(Map<String, Object> r) throws Exception {
        Method m = CredentialsReport.class.getDeclaredMethod("text", Map.class);
        m.setAccessible(true);
        return (String) m.invoke(null, r);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> r, String key) {
        return (List<Map<String, Object>>) r.get(key);
    }

    private static boolean reason(Map<String, Object> r, String code) {
        return list(r, "missing").stream().anyMatch(m -> code.equals(m.get("reason")));
    }

    static final List<EntryKey> PG = List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role"));
    static final List<EntryKey> K8S = List.of(new EntryKey("namespace:default", Kind.OBJECT, "k8s.service-account"));
    static final List<EntryKey> AD = List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.user"));

    @Test
    void noSourceReadSaysSoAndIsNotAnEmptyAnswer() {
        Map<String, Object> r = run();
        assertThat(reason(r, "no-source-read")).isTrue();
        assertThat(list(r, "credentials")).isEmpty();
        List<String> keys = new ArrayList<>(r.keySet());
        assertThat(keys.indexOf("missing")).as("missing before credentials").isLessThan(keys.indexOf("credentials"));
    }

    @Test
    void aPostgresqlRoleIsOnePasswordRowWithExistenceNotObserved() {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        object("pg", "pg.role", "20001", "cluster", "name", "app", "valid_until", "2030-01-01T00:00:00Z", "can_login", "true");
        Map<String, Object> r = run();
        List<Map<String, Object>> rows = list(r, "credentials");
        assertThat(rows).hasSize(1);
        Map<String, Object> row = rows.get(0);
        assertThat(row.get("system")).isEqualTo("postgresql");
        assertThat(row.get("type")).isEqualTo("password");
        assertThat(row.get("password_expiry")).isEqualTo("expires:2030-01-01T00:00:00Z");
        assertThat(row.get("account_expiry")).isEqualTo("not-observed");
        assertThat(row.get("persistent")).as("valid_until does not prove a password exists (C7)").isEqualTo("not-observed");
        assertThat(row.get("existence")).isEqualTo("not-observed");
    }

    @Test
    void aKubernetesServiceAccountIsOneRowPerReferencedSecret() {
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        object("k8s", "k8s.service-account", "default/builder", "namespace:default", "name", "builder",
                "referenced_objects", "[\"build-token\"]", "image_pull_refs", "[\"registry-cred\"]", "automount", "true");
        List<Map<String, Object>> rows = list(run(), "credentials");
        assertThat(rows).hasSize(2);
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.get("system")).isEqualTo("kubernetes");
            assertThat(row.get("type")).isEqualTo("referenced-secret");
            assertThat(((Map<?, ?>) row.get("secret")).get("type")).as("a cited Secret's type is never observed").isEqualTo("not-observed");
            assertThat(row.get("existence")).as("cited is not present").isEqualTo("not-observed");
            assertThat(row.get("changed_at")).as("created is the SA's, not the Secret's (C8)").isEqualTo("not-observed");
        });
        assertThat(rows.stream().map(row -> (String) ((Map<?, ?>) row.get("secret")).get("field")).toList())
                .containsExactlyInAnyOrder("secrets", "imagePullSecrets");
    }

    @Test
    void anActiveDirectorySourceWithNoCollectedDatesSaysSo() {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        object("ad", "ad.user", "11111111-1111-4111-8111-111111111111", "dc=x", "sam_account_name", "alice"); // no date facts
        Map<String, Object> r = run();
        assertThat(reason(r, "ad-dates-not-collected")).isTrue();
        assertThat(list(r, "credentials")).as("no row when the source collected no dates").isEmpty();
    }

    @Test
    void anActiveDirectoryUserWithDatesIsOnePasswordRow() {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        object("ad", "ad.user", "11111111-1111-4111-8111-111111111111", "dc=x", "sam_account_name", "alice",
                "sign_in_key_changed_at", "2025-01-01T00:00:00Z", "sign_in_key_expires_at", "no-expiry", "account_expires_at", "no-expiry");
        List<Map<String, Object>> credentials = list(run(), "credentials");
        assertThat(credentials).hasSize(1);
        Map<String, Object> row = credentials.get(0);
        assertThat(row.get("system")).isEqualTo("directory");
        assertThat(row.get("password_expiry")).isEqualTo("no-expiry");
        assertThat(row.get("persistent")).as("no-expiry computed value -> persistent user (R2)").isEqualTo("yes");
        assertThat(row.get("existence")).as("a password set at a known time exists").isEqualTo("yes");
        assertThat(reason(run(), "ad-dates-not-collected")).as("a source that collected dates is not flagged").isFalse();
    }

    @Test
    void anUnknownSourceIsRefused() {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        assertThatThrownBy(() -> run("--identivyr.credentials-report.source=nope"))
                .isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("unknown-or-not-a-credential-source");
    }

    @Test
    void aSourceThatIsNotCoveredIsNamed() throws Exception {
        source("staff", "keycloak", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("realm", Kind.OBJECT, "keycloak.user")));
        source("people", "hr-csv", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("source", Kind.OBJECT, "hr.employee")));
        // No source that is covered: both are said.
        assertThat(list(run(), "missing").stream().map(m -> m.get("reason") + " " + m.get("source") + " " + m.get("about")))
                .containsExactly("source-not-covered staff staff", "no-source-read null null");
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        object("pg", "pg.role", "20001", "cluster", "name", "app");
        Map<String, Object> r = run();
        assertThat(list(r, "missing")).as("human resources have no accounts").singleElement().satisfies(m -> {
            assertThat(m).containsEntry("reason", "source-not-covered").containsEntry("source", "staff").containsEntry("about", "staff");
            assertThat((String) m.get("detail")).contains("'staff' (keycloak)");
        });
        assertThat(list(r, "sources").stream().map(s -> s.get("source"))).containsExactly("pg");
        assertThat(list(r, "credentials")).hasSize(1);
        assertThat(text(r)).contains("NOT READ: source-not-covered [staff] - ");
        assertThat(list(run("--identivyr.credentials-report.system=postgresql"), "missing")).as("one system was asked for").isEmpty();
        assertThat(list(run("--identivyr.credentials-report.source=pg"), "missing")).as("one source was asked for").isEmpty();
        assertThatThrownBy(() -> run("--identivyr.credentials-report.source=staff")).hasMessageContaining("unknown-or-not-a-credential-source");
    }

    @Test
    void aSecretThatOnlyAWorkloadNamesIsNoRowAndTheReportSaysSo() {
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        object("k8s", "k8s.workload", "w-1", "namespace:default", "name", "web", "referenced_objects", "[\"db\"]");
        Map<String, Object> r = run();
        assertThat(list(r, "credentials")).isEmpty();
        assertThat((List<?>) r.get("limits")).anySatisfy(l -> assertThat((String) l)
                .contains("only a Secret that a ServiceAccount names is a row", "only a workload names", "workloads-report"));
        assertThat((List<?>) r.get("limits")).anySatisfy(l -> assertThat((String) l).contains("source-not-covered", "Keycloak"));
    }

    @Test
    void aSystemFilterKeepsOnlyThatSystem() {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        object("pg", "pg.role", "20001", "cluster", "name", "app", "can_login", "true");
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        object("k8s", "k8s.service-account", "default/builder", "namespace:default", "name", "builder",
                "referenced_objects", "[\"t\"]", "image_pull_refs", "[]", "automount", "false");
        Map<String, Object> r = run("--identivyr.credentials-report.system=postgresql");
        assertThat(list(r, "credentials")).allSatisfy(row -> assertThat(row.get("system")).isEqualTo("postgresql"));
        assertThat(list(r, "credentials")).isNotEmpty();
    }

    @Test
    void aSystemFilterThatMatchesNoSourceNamesThatSystem() {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        object("ad", "ad.user", "11111111-1111-4111-8111-111111111111", "dc=x", "sam_account_name", "alice",
                "sign_in_key_changed_at", "2025-01-01T00:00:00Z");
        Map<String, Object> r = run("--identivyr.credentials-report.system=postgresql");
        assertThat(reason(r, "no-source-read")).isTrue();
        assertThat(list(r, "missing").stream().filter(m -> "no-source-read".equals(m.get("reason")))
                .map(m -> (String) m.get("detail")).findFirst().orElseThrow())
                .as("the filter is honoured, not a blanket message").contains("PostgreSQL").doesNotContain("Kubernetes");
    }

    @Test
    void theFiftyThousandRowLimitRefusesAtLimitPlusOne() {
        assertThatThrownBy(() -> runWithReferencedSecrets(50_001))
                .isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("too-many-rows-use-source-to-narrow");
        assertThat(list(runWithReferencedSecrets(50_000), "credentials")).as("exactly at the limit is allowed").hasSize(50_000);
    }

    /** One ServiceAccount that names {@code n} Secrets, so the reader produces {@code n} rows from one object. */
    private Map<String, Object> runWithReferencedSecrets(int n) {
        sources.clear();
        objects.clear();
        rels.clear();
        cover.clear();
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        StringBuilder a = new StringBuilder("[");
        for (int i = 0; i < n; i++) {
            a.append(i > 0 ? ",\"s" : "\"s").append(i).append('"');
        }
        object("k8s", "k8s.service-account", "default/builder", "namespace:default", "name", "builder",
                "referenced_objects", a.append(']').toString(), "image_pull_refs", "[]", "automount", "false");
        return run();
    }

    @Test
    void anIncompleteReadIsNamedInMissing() {
        source("pg", "postgresql", EntryResult.PARTIAL, PG);
        object("pg", "pg.role", "20001", "cluster", "name", "app");
        assertThat(reason(run(), "source-not-complete")).isTrue();
    }

    @Test
    void whatWasNotReadNamesItsSourceToo() throws Exception {
        for (String source : List.of("ad-1", "ad-2")) { // the same account, unread in two sources
            source(source, "active-directory", EntryResult.PARTIAL, AD);
            object(source, "ad.user", "11111111-1111-4111-8111-111111111111", "dc=x");
        }
        Map<String, Object> r = run();
        assertThat(list(r, "missing").stream().filter(m -> "ad-account-not-read".equals(m.get("reason"))).map(m -> m.get("source") + " " + m.get("about")))
                .containsExactly("ad-1 ad.user/11111111-1111-4111-8111-111111111111", "ad-2 ad.user/11111111-1111-4111-8111-111111111111");
        assertThat(list(r, "missing").stream().filter(m -> "source-not-complete".equals(m.get("reason")))).allMatch(m -> m.get("about").equals(m.get("source")));
        assertThat(text(r)).contains("NOT READ: ad-account-not-read [ad-1: ad.user/11111111-1111-4111-8111-111111111111] - ",
                "NOT READ: source-not-complete [ad-2] - ");
    }

    @Test
    void theTextReportHasTheNotReadBlockAndEscapesControlCharacters() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        object("pg", "pg.role", "20001", "cluster", "name", "x\npostgresql password: pg.role evil\u001b[2J", "valid_until", "2030-01-01T00:00:00Z");
        Map<String, Object> r = run("--identivyr.credentials-report.format=text");
        String t = text(r);
        assertThat(t).doesNotContain("\u001b");
        assertThat(t.lines().filter(l -> l.startsWith("LIMIT: "))).isNotEmpty();
        List<String> credentialLines = t.lines().filter(l -> l.startsWith("postgresql ")).toList();
        assertThat(credentialLines).hasSize(1);
        assertThat(credentialLines.get(0)).as("the last-change date is a column of the report").contains("changed:not-observed");
    }

    @Test
    void aRefusedOptionMakesReportThrowThree() {
        assertThatThrownBy(() -> run("--identivyr.credentials-report.format=xml"))
                .isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("option-not-valid");
    }
}
