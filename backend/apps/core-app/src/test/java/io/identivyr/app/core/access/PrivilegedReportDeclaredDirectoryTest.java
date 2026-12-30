package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * A declared privileged group that the report never looked at must be named in {@code missing}; an empty list is never
 * "no privilege" (defect A, found by the guide review). The two cases: a directory read without any group of its own,
 * and a directory with declared groups that was not read. A filter that excludes a directory also excludes its entry.
 */
class PrivilegedReportDeclaredDirectoryTest extends RevCommandTest {

    private static final List<EntryKey> AD = List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group"));
    private static final List<EntryKey> PG = List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role"));

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> missing(Map<String, Object> report) {
        return (List<Map<String, Object>>) report.get("missing");
    }

    private static boolean has(Map<String, Object> report, String reason, String about) {
        return missing(report).stream().anyMatch(m -> reason.equals(m.get("reason")) && about.equals(m.get("about")));
    }

    @Test
    void aDirectoryReadWithoutItsOwnGroupsIsNamed() throws Exception {
        source("ad1", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        Map<String, Object> r = run(Optional.of(declarations("[\"ad1\",\"ad2\"]", "[{\"source\": \"ad2\", \"name\": \"Admins\", \"members\": []}]")));
        assertThat(has(r, "no-privileged-group-for-source", "ad1")).as("ad1 read, no group of its own").isTrue();
        assertThat(has(r, "declared-directory-not-read", "ad2")).as("ad2 declared, not read").isTrue();
        assertThat((List<?>) r.get("privileges")).isEmpty();
    }

    @Test
    void aDeclaredDirectoryNotReadIsNamed() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        Map<String, Object> r = run(Optional.of(declarations("[\"ad2\"]", "[{\"source\": \"ad2\", \"name\": \"Admins\", \"members\": []}]")));
        assertThat(has(r, "declared-directory-not-read", "ad2")).isTrue();
    }

    @Test
    void aFilterThatExcludesTheDirectoryExcludesTheEntry() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, PG);
        String dec = "[\"ad2\"]";
        String groups = "[{\"source\": \"ad2\", \"name\": \"Admins\", \"members\": []}]";
        Map<String, Object> bySystem = run(Optional.of(declarations(dec, groups)), "--identivyr.privileged-report.system=postgresql");
        assertThat(has(bySystem, "declared-directory-not-read", "ad2")).as("system=postgresql excludes the directory").isFalse();
        Map<String, Object> bySource = run(Optional.of(declarations(dec, groups)), "--identivyr.privileged-report.source=pg");
        assertThat(has(bySource, "declared-directory-not-read", "ad2")).as("source=pg excludes the directory").isFalse();
    }
}
