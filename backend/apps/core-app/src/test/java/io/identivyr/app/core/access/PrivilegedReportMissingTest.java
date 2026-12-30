package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * The §2 "missing" block: every reason the command writes there must have a test that fails if the row stops being
 * written, because an empty "missing" list must never read as "no privilege". These pin the command-level reasons
 * that the other command tests did not assert by name; the reader-level reasons (k8s-.../, pg-.../, ad-member/...)
 * are pinned by the reader tests and the mutation lists. Found by the FR-054 matrix recheck: "no-declarations" had
 * no test, and the line that writes it could be removed with every command test still green.
 */
class PrivilegedReportMissingTest extends RevCommandTest {

    private static final List<EntryKey> AD = List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group"));

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> missing(Map<String, Object> r) {
        return (List<Map<String, Object>>) r.get("missing");
    }

    private static boolean reason(Map<String, Object> r, String code) {
        return missing(r).stream().anyMatch(m -> code.equals(m.get("reason")));
    }

    @Test
    void aDirectoryReadWithNoDeclarationsFileSaysSo() {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        Map<String, Object> r = run(Optional.empty());
        assertThat(reason(r, "no-declarations")).as("no declarations file -> no-declarations in missing").isTrue();
        // The missing block is written before the privileges list: an empty privileges list is never "no privilege".
        List<String> keys = new ArrayList<>(r.keySet());
        assertThat(keys.indexOf("missing")).as("missing before privileges").isLessThan(keys.indexOf("privileges"));
    }

    @Test
    void noSourceReadAtAllSaysSo() {
        Map<String, Object> r = run(Optional.empty());
        assertThat(reason(r, "no-source-read")).isTrue();
    }

    @Test
    void declarationsWithNoPrivilegedGroupSaysSo() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        Map<String, Object> r = run(Optional.of(declarations("[\"ad\"]", "[]")));
        assertThat(reason(r, "no-privileged-group-declared")).isTrue();
    }

    @Test
    void aDirectoryWithNoConfiguredBoundarySaysSo() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        SourceState s = sources.get("ad");
        sources.put("ad", new SourceState(s.source(), s.configured(), s.connectorInstance(), s.connectorType(),
                List.of(), s.configuredIdentity(), s.boundIdentity(), s.latestAttempt(), s.latestClosedAttempt(),
                s.latestPublished(), s.latestComplete(), s.openRun(), s.unsuccessfulSinceLatestPublished(),
                s.unsuccessfulSinceLatestPublishedCount(), s.runHistoryTruncated(), s.health(), s.healthFindings(),
                s.identityConfidence(), s.identityFindings(), s.latestIdentityConfirmation(), s.freshness(),
                s.limitations(), s.epoch()));
        Map<String, Object> r = run(Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]")));
        assertThat(reason(r, "no-configured-subtree")).isTrue();
    }

    @Test
    void anUnknownPrivilegedSourceIsRefused() {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, AD);
        assertThatThrownBy(() -> run(Optional.empty(), "--identivyr.privileged-report.source=nope"))
                .isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("unknown-or-not-a-privileged-source");
    }

    private static List<String> named(Map<String, Object> r) {
        return missing(r).stream().map(m -> m.get("reason") + " " + m.get("about")).toList();
    }

    @Test
    void aSourceThatIsNotCoveredIsNamed() {
        source("igor", "midpoint", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("source", Kind.OBJECT, "midpoint.person")));
        source("people", "hr-csv", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("source", Kind.OBJECT, "hr.employee")));
        source("staff", "keycloak", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("realm", Kind.OBJECT, "keycloak.user")));
        assertThat(named(run(Optional.empty()))).as("no source that is covered: both are said")
                .containsExactlyInAnyOrder("source-not-covered igor", "source-not-covered staff", "no-source-read null");
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        Map<String, Object> r = run(Optional.empty());
        assertThat(named(r)).as("human resources hold no access").containsExactlyInAnyOrder("source-not-covered igor", "source-not-covered staff");
        assertThat(missing(r).toString()).contains("'igor' (midpoint)", "'staff' (keycloak)");
        assertThat(((List<?>) r.get("sources"))).singleElement().satisfies(s -> assertThat(((Map<?, ?>) s).get("source")).isEqualTo("pg"));
        assertThat((List<?>) r.get("limits")).anySatisfy(l -> assertThat((String) l).contains("source-not-covered", "Keycloak", "midPoint"));
        assertThat(named(run(Optional.empty(), "--identivyr.privileged-report.system=postgresql"))).as("one system was asked for").isEmpty();
        assertThat(named(run(Optional.empty(), "--identivyr.privileged-report.source=pg"))).as("one source was asked for").isEmpty();
        assertThatThrownBy(() -> run(Optional.empty(), "--identivyr.privileged-report.source=staff"))
                .hasMessageContaining("unknown-or-not-a-privileged-source");
    }
}
