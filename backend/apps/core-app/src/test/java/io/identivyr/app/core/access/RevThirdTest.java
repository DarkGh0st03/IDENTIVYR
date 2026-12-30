package io.identivyr.app.core.access;
import static org.assertj.core.api.Assertions.*;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.util.*;
import org.junit.jupiter.api.Test;
/** The command turns a reader's refusal into its own: no report, whatever else was read. */
class RevThirdTest extends RevCommandTest {
    @Test void aGroupTooLargeRefusesTheReport() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        String g = "11111111-1111-4111-8111-111111111111";
        object("ad", "ad.group", g, "dc=x", "sam_account_name", "Admins");
        for (int i = 0; i < 8000; i++) {
            String u = new UUID(0x4000L | (long) i << 16, 0x8000000000000000L).toString();
            rels.get("ad").add(new RelationshipState("ad", "ad.member-of", new EndpointState("ad.user", u, false, null, null, RUN), new EndpointState("ad.group", g, true, null, "dc=x", RUN),
                    "dc=x", Applicability.CONTEMPORARY, List.of(), "PRESENT", new LatestObservation(RUN, RUN, java.time.Instant.EPOCH, java.time.Instant.EPOCH, List.of(), "0.3.0"), RUN, java.time.Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED));
        }
        var d = Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]"));
        var p = projection();
        var loader = new SourceLoader(p, new SourceLoader.Bounds(10, 100_000, 1000, 50_000, java.time.Duration.ofMinutes(1)));
        assertThatThrownBy(() -> PrivilegedReport.report(p, loader, PrivilegedReport.Options.of(new String[0]), d)).isInstanceOf(EvaluationRefusedException.class).satisfies(e -> System.out.println("REV3 refused " + ((EvaluationRefusedException) e).bound()));
    }
}
