package io.identivyr.observation.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.Coverage;
import io.identivyr.observation.projection.ProjectionEvidence.EntryHistory;
import io.identivyr.observation.projection.ProjectionEvidence.ItemRuns;
import io.identivyr.observation.projection.ProjectionEvidence.ObjectRecord;
import io.identivyr.observation.projection.ProjectionEvidence.RelationshipRecord;
import io.identivyr.observation.projection.ProjectionEvidence.Run;
import io.identivyr.observation.projection.ProjectionEvidence.Source;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What the items of one entry and one run have in common is evaluated once: each state is as if its item were the only one. */
class ProjectionSharingTest {

    private static final Instant T = ProjectionRulesTest.T;
    private static final Run RUN = ProjectionRulesTest.run("PUBLISHED", T, "uid-a", null, null);
    private static final Run BEFORE = ProjectionRulesTest.run("PUBLISHED", T.minusSeconds(7200), "uid-a", null, null);
    /** Received and closed when {@link #RUN} was: only its id tells it apart. */
    private static final Run SAME_TIME = ProjectionRulesTest.run("PUBLISHED", T, "uid-a", null, null);
    private static final Optional<Coverage> READ = Optional.of(new Coverage(RUN, "COMPLETE", "POINT_IN_TIME"));
    private static final Source SOURCE = ProjectionRulesTest.source(Optional.empty(), List.of(RUN, SAME_TIME, BEFORE), 3,
            Map.of(ProjectionRulesTest.ROLES, new EntryHistory(ProjectionRulesTest.ROLES, READ, READ, READ, Optional.empty(), Set.of())));

    private final Random random = new Random(1);

    private static ProjectionRules.Evaluation evaluation() {
        SourceState state = ProjectionRules.source(SOURCE, T, "e");
        return new ProjectionRules.Evaluation(SOURCE, state, ProjectionRules.coverage(SOURCE, T), T);
    }

    private <X> X pick(List<X> of) {
        return of.get(random.nextInt(of.size()));
    }

    private ItemRuns runs(Run last) {
        return new ItemRuns(last.receivedAt(), last.closedAt(), pick(List.of("COMPLETE", "PARTIAL")), "POINT_IN_TIME", RUN.receivedAt(), RUN.closedAt(), pick(List.of("1", "2")));
    }

    private ObjectRecord object(int i) {
        Run last = pick(List.of(RUN, SAME_TIME, BEFORE));
        boolean seen = random.nextInt(4) > 0;
        return new ObjectRecord(i, pick(List.of("k8s.role", "k8s.other")), "o" + i, pick(List.of("namespace:alpha", "namespace:beta")),
                seen ? "OBSERVED" : "NOT_OBSERVED_IN_COMPLETE_RUN", seen ? null : pick(List.of(RUN, SAME_TIME)).runId(), BEFORE.runId(), last.runId(), T, T.plusSeconds(i), 1, last.runId(), new UUID(1, i), T,
                Map.of("name", "n" + i), new UUID(2, i), pick(List.of(Set.of(), Set.of("CONCURRENT_CHANGE_POSSIBLE"))), pick(List.of("k8s-1", "k8s-2")),
                pick(List.of("kubernetes", "other")), runs(last));
    }

    private RelationshipRecord relationship(int i, String type) {
        ObjectRecord o = object(i);
        return new RelationshipRecord(i, type, "k8s.role", "f" + i, "k8s.role", "t" + i, o.partition(), o.presence(), o.presenceRunId(), o.firstRunId(), o.lastRunId(), T,
                T.plusSeconds(i), new UUID(3, i), o.lastUncertainties(), o.lastRunConnectorInstance(), o.lastRunConnectorType(), o.runs());
    }

    @Test
    @DisplayName("Many items evaluated together have the states they have one by one")
    void together() {
        ProjectionRules.Evaluation all = evaluation();
        List<ObjectRecord> records = IntStream.range(0, 2_000).mapToObj(this::object).toList();
        List<ObjectState> states = records.stream().map(all::object).toList();
        assertThat(states).isEqualTo(records.stream().map(r -> evaluation().object(r)).toList());
        assertThat(states.stream().map(ObjectState::applicability).distinct().count()).as("the items differ").isGreaterThan(2);
        for (int i = 0; i < 2_000; i++) {
            RelationshipRecord r = relationship(i, pick(List.of("k8s.role", "k8s.has-rule")));
            Optional<EndpointState> from = random.nextInt(5) == 0 ? Optional.empty() : Optional.of(ProjectionRules.Evaluation.end(pick(states)));
            Optional<EndpointState> to = random.nextInt(5) == 0 ? Optional.empty() : Optional.of(ProjectionRules.Evaluation.end(pick(states)));
            assertThat(all.relationship(r, from, to)).isEqualTo(evaluation().relationship(r, from, to));
        }
    }

    @Test
    @DisplayName("What is an item's own is not shared: its run, its uncertainties and when it was observed")
    void own() {
        ProjectionRules.Evaluation all = evaluation();
        for (int i = 0; i < 500; i++) {
            ObjectRecord r = object(i);
            ObjectState s = all.object(r);
            assertThat(s.latestObservation().runId()).isEqualTo(r.lastRunId());
            assertThat(s.latestObservation().observationId()).isEqualTo(r.lastObservationId());
            assertThat(s.latestObservation().uncertainties()).containsExactlyInAnyOrderElementsOf(r.lastUncertainties());
            assertThat(s.latestObservation().connectorVersion()).isEqualTo(r.runs().lastRunConnectorVersion());
            if (r.partition().equals("namespace:alpha") && r.type().equals("k8s.role") && r.observed()) {
                assertThat(s.coverage().laterThanItemEvidence()).as("the entry was read by another run").isEqualTo(!r.lastRunId().equals(RUN.runId()));
            }
            assertThat(s.evidence().positiveEntryStatus()).isEqualTo(r.runs().lastRunEntryStatus());
        }
    }

    @Test
    @DisplayName("Each end keeps its place, one that was not read is unresolved, and a relationship is not judged by the entry of the objects")
    void ends() {
        ObjectState o = evaluation().object(object(7));
        RelationshipRecord r = new RelationshipRecord(1, "k8s.role", "k8s.role", "f1", "k8s.role", "t1", "namespace:alpha", "OBSERVED", null, RUN.runId(), RUN.runId(), T, T,
                new UUID(3, 1), Set.of(), "k8s-1", "kubernetes", runs(RUN));
        RelationshipState s = evaluation().relationship(r, Optional.of(ProjectionRules.Evaluation.end(o)), Optional.empty());
        assertThat(s.from().resolved()).isTrue();
        assertThat(s.from().nativeId()).isEqualTo("o7");
        assertThat(s.to().resolved()).isFalse();
        assertThat(s.to()).isEqualTo(new EndpointState("k8s.role", "t1", false, null, null, null));
        // The only entry configured is of the objects k8s.role: a relationship of that name is out of the scope.
        assertThat(s.applicability()).isEqualTo(Projection.Applicability.HISTORICAL_ONLY);
    }
}
