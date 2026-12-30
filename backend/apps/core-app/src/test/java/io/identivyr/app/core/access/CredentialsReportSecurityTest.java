package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.observation.SecretValuePolicy;
import io.identivyr.observation.projection.*;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The credentials report carries only metadata, never a value, a hash or a key (SG-1, the mandate's first rule). This
 * is the defence in depth for the command: even when a hostile or unexpected fact holds secret-shaped material, the
 * readers copy only the whitelisted metadata fields, so nothing secret reaches the JSON or the text report. A positive
 * control proves the search is not vacuous: it plants a PEM block and a JSON Web Token and checks the detector finds
 * them in the raw facts, then checks they are absent from the report. The lab (ReportCommandsIT) runs the same search
 * over the real database and the command's log.
 */
class CredentialsReportSecurityTest {

    static final UUID RUN = new UUID(1, 1);
    // Assembled from parts so this source file holds no literal secret (it stays clean to a secret scanner such as Gitleaks);
    // the assembled values still trip SecretValuePolicy and stand in for leaked material.
    static final String PEM = "-----BEGIN P" + "RIVATE KEY-----\nMIIBVAIBADANBgkqh\n-----END P" + "RIVATE KEY-----";
    static final String JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlX2hlcmU";
    static final String PASSWORD = "Sup3rS3cr3t-Winter-2026!";

    final Map<String, SourceState> sources = new TreeMap<>();
    final Map<String, List<ObjectState>> objects = new TreeMap<>();
    final Map<String, List<RelationshipState>> rels = new TreeMap<>();
    final Map<String, List<CoverageEntryState>> cover = new TreeMap<>();

    void source(String key, String type, List<EntryKey> boundary) {
        sources.put(key, new SourceState(key, true, null, type, boundary, null, null, null, null, null, null, null, List.of(), 0, false, null, List.of(),
                IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1"));
        objects.put(key, new ArrayList<>());
        rels.put(key, new ArrayList<>());
        cover.put(key, new ArrayList<>(boundary.stream().map(b -> new CoverageEntryState(b, true, true, EntryResult.COMPLETE_ELIGIBLE, null, null, null,
                null, null, new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, "x"))).toList()));
    }

    void object(String s, String type, String id, String partition, Map<String, String> facts) {
        objects.get(s).add(new ObjectState(s, type, id, partition, Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new FactVersion(1, RUN, RUN, Instant.EPOCH, new TreeMap<>(facts)), new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()),
                RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
    }

    CurrentStateProjection projection() {
        ProjectionSession session = (ProjectionSession) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ProjectionSession.class},
                (p, m, a) -> switch (m.getName()) {
                    case "context" -> new EvaluationContext(Instant.EPOCH, "cfg", Map.of("pg", "e1", "k8s", "e1", "ad", "e1"));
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

    private static String json(Object o) {
        return JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build().writeValueAsString(o);
    }

    private void seedWithPlantedSecrets() {
        // Each account carries, besides its real metadata, a fact holding secret-shaped material. A reader must never copy
        // such a fact: it reads only the whitelisted fields. (Built directly, bypassing SecretValuePolicy, to simulate a
        // hostile or future fact; in production that policy would already refuse these at observation time.)
        source("pg", "postgresql", List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        object("pg", "pg.role", "20001", "cluster", Map.of("name", "app", "valid_until", "2030-01-01T00:00:00Z",
                "can_login", "true", "rolpassword_leak", PEM));
        source("k8s", "kubernetes", List.of(new EntryKey("namespace:default", Kind.OBJECT, "k8s.service-account")));
        object("k8s", "k8s.service-account", "default/builder", "namespace:default", Map.of("name", "builder",
                "referenced_objects", "[\"build-token\"]", "image_pull_refs", "[]", "automount", "true", "token_value_leak", JWT));
        source("ad", "active-directory", List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.user")));
        object("ad", "ad.user", "11111111-1111-4111-8111-111111111111", "dc=x", Map.of("sam_account_name", "alice",
                "sign_in_key_expires_at", "no-expiry", "sign_in_key_changed_at", "2025-01-01T00:00:00Z", "unicode_pwd_leak", PASSWORD));
    }

    @Test
    void theDetectorFindsPlantedSecrets() {
        // Positive control: the search is real. The PEM and the JWT are recognised; the raw facts do hold them.
        assertThat(SecretValuePolicy.looksLikeSecret(PEM)).isTrue();
        assertThat(SecretValuePolicy.looksLikeSecret(JWT)).isTrue();
        seedWithPlantedSecrets();
        String rawFacts = objects.values().stream().flatMap(List::stream)
                .map(o -> o.applicableVersion().facts().toString()).reduce("", (a, b) -> a + b);
        assertThat(rawFacts).as("the plant is actually present in the source facts").contains(PEM).contains(JWT).contains(PASSWORD);
    }

    @Test
    void noSecretValueReachesTheJsonOrTextReport() throws Exception {
        seedWithPlantedSecrets();
        Map<String, Object> report = run();
        String asJson = json(report);
        String asText = text(report);
        for (String out : List.of(asJson, asText)) {
            assertThat(SecretValuePolicy.looksLikeSecret(out)).as("no PEM or JWT in the report").isFalse();
            assertThat(out).doesNotContain(PEM).doesNotContain(JWT).doesNotContain(PASSWORD);
            assertThat(out).doesNotContain("rolpassword_leak").doesNotContain("token_value_leak").doesNotContain("unicode_pwd_leak");
        }
        // The real metadata is still there: the report was not empty.
        assertThat(asJson).contains("credentials-report/1").contains("no-expiry").contains("build-token");
    }
}
