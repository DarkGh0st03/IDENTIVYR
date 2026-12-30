package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * FR-055 is partial because no connector reads a privilege's own expiry today, so every privilege row carries one of
 * three fixed {@code expiry} values. Kubernetes and PostgreSQL rows say {@code no-expiry-on-this-system}; Active
 * Directory rows say {@code expiry-not-observed} (a role's password expiry is not the privilege's). This checks the
 * field on real rows the command produces. A full three-system comparison on real targets is in the real-source
 * laboratory under {@code infra/privileged-report-lab/}.
 */
class PrivilegedReportExpiryTest extends RevCommandTest {

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> privileges(Map<String, Object> report) {
        return (List<Map<String, Object>>) report.get("privileges");
    }

    @Test
    void aPostgresqlRowSaysNoExpiryOnThisSystem() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        object("pg", "pg.role", "20001", "cluster", "name", "dba", "superuser", "true");
        List<Map<String, Object>> rows = privileges(run(Optional.empty()));
        assertThat(rows).as("a superuser is one privilege row").isNotEmpty();
        assertThat(rows).allSatisfy(r -> {
            assertThat(r.get("system")).isEqualTo("postgresql");
            assertThat(r.get("expiry")).isEqualTo("no-expiry-on-this-system");
        });
    }

    @Test
    void anActiveDirectoryRowSaysExpiryNotObserved() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        String group = "11111111-1111-4111-8111-111111111111", member = "22222222-2222-4222-8222-222222222222";
        object("ad", "ad.group", group, "dc=x", "sam_account_name", "Admins");
        object("ad", "ad.user", member, "dc=x", "sam_account_name", "alice");
        rels.get("ad").add(new RelationshipState("ad", "ad.member-of",
                new EndpointState("ad.user", member, true, Applicability.CONTEMPORARY, "dc=x", RUN),
                new EndpointState("ad.group", group, true, Applicability.CONTEMPORARY, "dc=x", RUN),
                "dc=x", Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of(), "0.3.0"), RUN, Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED));
        List<Map<String, Object>> rows = privileges(run(Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]"))));
        assertThat(rows).as("the member is one ad-member row").anySatisfy(r -> {
            assertThat(r.get("system")).isEqualTo("directory");
            assertThat(r.get("criterion")).isEqualTo("ad-member");
            assertThat(r.get("expiry")).isEqualTo("expiry-not-observed");
        });
    }

    @Test
    void aKubernetesRowSaysNoExpiryOnThisSystem() throws Exception {
        // Every row is stamped by the same private row() helper; the Kubernetes path calls it with system "kubernetes",
        // so a Kubernetes row carries no-expiry-on-this-system. The real-cluster comparison of the Kubernetes criterion
        // rows is in infra/privileged-report-lab (kubernetes-real.txt); it checks the criteria, not this expiry field.
        Method row = PrivilegedReport.class.getDeclaredMethod("row", String.class, String.class, String.class, String.class, boolean.class);
        row.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> r = (Map<String, Object>) row.invoke(null, "k8s", "kubernetes", "k8s-wildcard", "cluster", true);
        assertThat(r.get("expiry")).isEqualTo("no-expiry-on-this-system");
    }
}
