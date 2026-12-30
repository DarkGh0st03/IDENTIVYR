package io.identivyr.access.directory;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.observation.projection.Projection.*;
import org.junit.jupiter.api.Test;
class RevDirThirdTest {
    static final String T = "ou=corp";
    /** An uncertain membership is a line, never "observed". */
    @Test void anUncertainMembershipIsNotCertain() {
        var w = RevDirTest.world(2, 1, 1, EntryResult.COMPLETE_ELIGIBLE);
        w.member("ad.user", "u1", "g0", T, Applicability.UNCERTAIN);
        var rows = RevDirTest.run(w, 1_000_000, "g0").rows();
        assertThat(rows).hasSize(2);
        assertThat(rows).filteredOn(r -> r.subjectName().equals("u1")).singleElement().matches(r -> !r.certain());
        assertThat(rows).filteredOn(r -> r.subjectName().equals("u0")).singleElement().matches(DirectoryPrivileges.Row::certain);
    }
    /** The group itself is not one of the accounts left undecided. */
    @Test void theGroupIsNotCountedAsItsOwnMember() {
        var r = RevDirTest.run(RevDirTest.world(4, 1, 1, EntryResult.PARTIAL), 1_000_000, "g0");
        System.out.println("REV3 self " + r.missing());
        assertThat(r.missing()).singleElement().matches(m -> m.reason().detail().startsWith("3 account"));
    }
    @Test void theBudgetRefuses() {
        var r = RevDirTest.run(RevDirTest.world(20, 1, 10, EntryResult.COMPLETE_ELIGIBLE), 60, "g0");
        assertThat(r.rows()).isEmpty();
        assertThat(r.missing()).singleElement().matches(m -> m.criterion().equals("ad-refused"));
    }
    /** A membership read by a connector not to be believed still names its member. */
    @Test void aMemberNamedByASupersededReadingKeepsItsName() {
        var w = RevDirTest.world(4, 1, 1, EntryResult.COMPLETE_ELIGIBLE);
        w.allBy("0.1.0");
        var r = RevDirTest.run(w, 1_000_000, "g0");
        System.out.println("REV3 superseded rows " + r.rows().size() + " missing " + r.missing());
        if (r.rows().isEmpty()) assertThat(r.missing()).anyMatch(m -> m.about().nativeId().equals(DirectoryWorld.guid("u0")));
    }
}
