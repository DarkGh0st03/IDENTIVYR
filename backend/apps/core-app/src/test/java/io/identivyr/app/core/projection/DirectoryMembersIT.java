package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.governance.DirectoryMembers;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.projection.Projection.Applicability;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M3-B: who a directory names as a member of a group, for G04, on relationships of the real store and projection. */
class DirectoryMembersIT {

    private static final String OU = GovernanceEvaluatorIT.OU;

    private final String ad = ProjectionLab.key("ad");
    private final ProjectionLab lab = new ProjectionLab(GovernanceEvaluatorIT.DB);

    @BeforeEach
    void configure() {
        lab.configure(ad, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user", "ad.computer", "ad.group"),
                List.of("ad.member-of", "ad.primary-group")));
    }

    private Run run(String... groups) {
        Run run = lab.run(ad).object(OU, "ad.user", "u1").object(OU, "ad.user", "u2").object(OU, "ad.computer", "c1");
        for (String g : groups) {
            run.object(OU, "ad.group", g);
        }
        return run;
    }

    private static Run member(Run run, String type, String id, String group) {
        return run.relationship(OU, "ad.member-of", type, id, "ad.group", group);
    }

    private void publish(Run run) {
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(5));
    }

    private Set<String> members(String group) {
        Loaded loaded = (Loaded) new SourceLoader(lab.projection(), GovernanceEvaluatorIT.BOUNDS).load(List.of(ad));
        return new DirectoryMembers(loaded.sources().get(ad)).of(new EntityRef(ad, "ad.group", group)).stream()
                .peek(m -> assertThat(m.source()).isEqualTo(ad)).map(m -> m.type() + " " + m.nativeId()).collect(Collectors.toSet());
    }

    private Applicability membership(String member) {
        return lab.<Applicability>read(s -> ((Loaded) new SourceLoader(lab.projection(), GovernanceEvaluatorIT.BOUNDS).load(List.of(ad)))
                .sources().get(ad).relationships().stream().filter(r -> r.from().nativeId().equals(member)).findFirst().orElseThrow().applicability());
    }

    @Test
    @DisplayName("Direct, nested, primary and unobserved members are named, also around a cycle")
    void everyMemberIsNamed() {
        Run run = run("g", "nested", "other");
        member(run, "ad.user", "u1", "g");
        member(run, "ad.group", "nested", "g");
        member(run, "ad.group", "g", "nested");
        member(run, "ad.user", "outside", "nested");
        member(run, "ad.user", "u2", "other");
        run.relationship(OU, "ad.primary-group", "ad.computer", "c1", "ad.group", "nested");
        publish(run);
        assertThat(members("g")).containsExactlyInAnyOrder("ad.user u1", "ad.group nested", "ad.group g", "ad.user outside", "ad.computer c1");
        assertThat(members("other")).containsExactly("ad.user u2");
        assertThat(members("nobody")).isEmpty();
    }

    @Test
    @DisplayName("A membership that a complete reading no longer found is not one; a reading that failed or is partial removes nobody")
    void aRemovedMemberIsNotNamed() {
        Run first = run("g", "nested");
        member(first, "ad.user", "outside", "g");
        member(first, "ad.group", "nested", "g");
        member(first, "ad.user", "u2", "nested");
        publish(first);
        assertThat(members("g")).containsExactlyInAnyOrder("ad.user outside", "ad.group nested", "ad.user u2");

        run("g", "nested").fail();
        lab.advance(Duration.ofMinutes(5));
        publish(run("g", "nested").status(OU, "ad.member-of", io.identivyr.observation.CoverageStatus.PARTIAL));
        assertThat(membership("outside")).isNotEqualTo(Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(members("g")).as("nobody was shown to be gone").hasSize(3);

        publish(member(run("g", "nested"), "ad.user", "u2", "nested"));
        assertThat(membership("outside")).isEqualTo(Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(members("g")).as("neither the member that left nor those of a group that left").isEmpty();
        assertThat(members("nested")).containsExactly("ad.user u2");

        publish(member(run("g", "nested"), "ad.user", "outside", "g"));
        assertThat(members("g")).as("it came back").containsExactly("ad.user outside");
    }
}
