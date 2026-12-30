package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** What a reader could not decide, and a source not read to the end, reach the command's {@code missing} by name. */
class PrivilegedReportReaderMissingTest extends RevCommandTest {

    @SuppressWarnings("unchecked")
    private static List<String> reasons(Map<String, Object> report) {
        return ((List<Map<String, Object>>) report.get("missing")).stream().map(m -> (String) m.get("reason")).toList();
    }

    @Test
    void aKubernetesBindingThatCannotBeRead() {
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        object("k8s", "k8s.cluster-role-binding", "11111111-1111-4111-8111-111111111111", "cluster");
        assertThat(reasons(run(Optional.empty()))).contains("k8s-rule/facts-not-readable");
    }

    @Test
    void aPostgresqlRoleWhoseAttributesWereNotObserved() {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        object("pg", "pg.role", "20001", "cluster", "name", "app");
        assertThat(reasons(run(Optional.empty()))).anyMatch(r -> r.startsWith("pg-") && r.endsWith("-not-observed"));
    }

    @Test
    void aDeclaredDirectoryGroupThatWasNotObserved() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        Map<String, Object> r = run(Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]")));
        assertThat(reasons(r)).anyMatch(x -> x.startsWith("ad-member/"));
    }

    @Test
    void aSourceNotReadToTheEndIsNamed() {
        List<EntryKey> roles = List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role"));
        source("pg", "postgresql", EntryResult.NEVER_ATTEMPTED, roles);
        assertThat(reasons(run(Optional.empty()))).contains("source-never-read");
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, roles);
        assertThat(reasons(run(Optional.empty()))).doesNotContain("source-never-read", "source-not-complete");
        EntryResult partial = java.util.Arrays.stream(EntryResult.values()).filter(e -> e != EntryResult.NEVER_ATTEMPTED
                && e != EntryResult.COMPLETE_ELIGIBLE && e != EntryResult.COMPLETE_NOT_ELIGIBLE).findFirst().orElseThrow();
        source("pg", "postgresql", partial, roles);
        assertThat(reasons(run(Optional.empty()))).contains("source-not-complete");
    }
}
