package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.kubernetes.KubernetesWorkloads.Account;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Citation;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Cited;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Conclusion;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Reading;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Report;
import io.identivyr.access.kubernetes.KubernetesWorkloads.State;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Token;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Who runs as each account and what it cites: every answer, and what takes it away. */
class KubernetesWorkloadsTest {

    private static final UUID RUN = new UUID(1, 1);
    private final List<ObjectState> objects = new ArrayList<>();
    private final List<CoverageEntryState> coverage = new ArrayList<>();

    private ObjectState object(String type, String id, Applicability a, UUID run, String... facts) {
        Map<String, String> f = new TreeMap<>(Map.of("namespace", "app"));
        for (int i = 0; i < facts.length; i += 2) {
            f.put(facts[i], facts[i + 1]);
        }
        f.values().removeIf(String::isEmpty);
        ObjectState o = new ObjectState("k8s", type, id, "namespace:app", a, List.of(), "OBSERVED", new FactVersion(1, run, run, Instant.EPOCH, f),
                new LatestObservation(run, run, Instant.EPOCH, Instant.EPOCH, List.of()), run, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED);
        objects.add(o);
        return o;
    }

    private void account(String name, String... facts) {
        List<String> all = new ArrayList<>(List.of("name", name));
        all.addAll(List.of(facts));
        object("k8s.service-account", "sa-" + name, Applicability.CONTEMPORARY, RUN, all.toArray(String[]::new));
    }

    private void workload(String kind, String name, String account, String... facts) {
        List<String> all = new ArrayList<>(List.of("kind", kind, "name", name, "service_account", account));
        all.addAll(List.of(facts));
        object("k8s.workload", "w-" + name, Applicability.UNCERTAIN, RUN, all.toArray(String[]::new));
    }

    private void cites(String workload, String kind, String name) {
        object("k8s.workload-reference", "w-" + workload + ":" + kind + name, Applicability.UNCERTAIN, RUN, "kind", kind, "name", name, "ways", "[\"env\"]");
    }

    private void entry(String type, EntryResult result, FreshnessState fresh, Boolean requested, boolean inScope) {
        coverage.removeIf(c -> c.entry().type().equals(type));
        coverage.add(new CoverageEntryState(new EntryKey("namespace:app", Kind.OBJECT, type), inScope, requested, result, null, null, null, null, null,
                new Freshness(fresh, null, null, null, Duration.ofHours(1)), List.of(), null));
    }

    private void whole() {
        for (String type : List.of("k8s.service-account", "k8s.workload", "k8s.workload-reference")) {
            entry(type, EntryResult.COMPLETE_NOT_ELIGIBLE, FreshnessState.FRESH, true, true);
        }
    }

    private Report report() {
        return KubernetesWorkloads.of(objects, coverage);
    }

    private Account of(String name) {
        return report().accounts().stream().filter(a -> a.name().equals(name)).findFirst().orElseThrow();
    }

    private Token token(String name) {
        return of("sa").workloads().stream().filter(w -> w.name().equals(name)).findFirst().orElseThrow().token();
    }

    @Test
    void theTokenOfATemplateFollowsTheAccountAndThatOfAPodDoesNot() {
        for (String account : List.of("", "true", "false", "none")) {
            objects.clear();
            if (!account.equals("none")) {
                account("sa", "automount", account);
            }
            workload("Deployment", "silent", "sa");
            workload("Deployment", "yes", "sa", "automount", "true");
            workload("Deployment", "no", "sa", "automount", "false");
            workload("Deployment", "volume", "sa", "automount", "false", "account_volume", "true");
            workload("Deployment", "audience", "sa", "automount", "false", "account_volume_audience", "true");
            workload("Deployment", "both", "sa", "automount", "true", "account_volume_audience", "true");
            workload("Pod", "pod-with", "sa", "account_volume", "true");
            workload("Pod", "pod-without", "sa");
            workload("Pod", "pod-says-yes", "sa", "automount", "true");
            workload("Pod", "pod-audience", "sa", "account_volume_audience", "true");
            workload("ReplicaSet", "revision", "sa", "controller_kind", "Deployment");
            workload("ReplicaSet", "alone", "sa", "automount", "true");
            Token silent = switch (account) {
                case "false" -> Token.NOT_MOUNTED;
                case "none" -> Token.NOT_DETERMINABLE;
                default -> Token.MOUNTED;
            };
            assertThat(token("silent")).as(account).isEqualTo(silent);
            assertThat(token("yes")).isEqualTo(Token.MOUNTED);
            assertThat(token("no")).isEqualTo(Token.NOT_MOUNTED);
            assertThat(token("volume")).isEqualTo(Token.MOUNTED);
            assertThat(token("audience")).isEqualTo(Token.CUSTOM_AUDIENCE);
            assertThat(token("both")).isEqualTo(Token.MOUNTED);
            assertThat(token("pod-with")).isEqualTo(Token.MOUNTED);
            assertThat(token("pod-without")).isEqualTo(Token.NOT_MOUNTED);
            assertThat(token("pod-says-yes")).isEqualTo(Token.NOT_MOUNTED);
            assertThat(token("pod-audience")).isEqualTo(Token.CUSTOM_AUDIENCE);
            assertThat(token("revision")).isEqualTo(Token.NOT_DETERMINABLE);
            assertThat(token("alone")).isEqualTo(Token.MOUNTED);
        }
    }

    @Test
    void nobodyIsSaidOnlyAfterAWholeAndRecentReading() {
        whole();
        account("sa");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NONE_OBSERVED);
        for (EntryResult result : EntryResult.values()) {
            entry("k8s.workload", result, FreshnessState.FRESH, true, true);
            boolean complete = result == EntryResult.COMPLETE_ELIGIBLE || result == EntryResult.COMPLETE_NOT_ELIGIBLE;
            assertThat(of("sa").conclusion()).as(result.name()).isEqualTo(complete ? Conclusion.NONE_OBSERVED : Conclusion.NOT_DETERMINABLE);
        }
        for (FreshnessState state : FreshnessState.values()) {
            entry("k8s.workload", EntryResult.COMPLETE_NOT_ELIGIBLE, state, true, true);
            assertThat(report().places().getFirst().workloads()).isEqualTo(state == FreshnessState.FRESH ? Reading.WHOLE : Reading.WHOLE_BUT_OLD);
            assertThat(of("sa").conclusion()).isEqualTo(state == FreshnessState.FRESH ? Conclusion.NONE_OBSERVED : Conclusion.NOT_DETERMINABLE);
        }
        // Switched off after it was read, or taken out of what the core grants.
        entry("k8s.workload", EntryResult.COMPLETE_NOT_ELIGIBLE, FreshnessState.FRESH, false, true);
        assertThat(report().places().getFirst().workloads()).isEqualTo(Reading.NOT_ASKED);
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NOT_DETERMINABLE);
        entry("k8s.workload", EntryResult.COMPLETE_NOT_ELIGIBLE, FreshnessState.FRESH, true, false);
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NOT_DETERMINABLE);
        coverage.removeIf(c -> c.entry().type().equals("k8s.workload"));
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NOT_DETERMINABLE);
    }

    @Test
    void whatAStoppedWorkloadStartedAndStillRunsIsAUse() {
        whole();
        account("sa");
        workload("CronJob", "suspended", "sa", "idle", "true", "still_running", "true");
        workload("Job", "done", "sa", "finished", "true", "still_running", "true");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.WORKLOADS_OBSERVED);
        assertThat(of("sa").workloads()).extracting(KubernetesWorkloads.Workload::state).containsOnly(State.STILL_RUNNING);
    }

    @Test
    void whatDoesNotRunIsNotAUseAndNotNothing() {
        whole();
        account("sa");
        workload("Deployment", "idle", "sa", "idle", "true");
        workload("Job", "done", "sa", "finished", "true");
        workload("ReplicaSet", "revision", "sa", "idle", "true", "controller_kind", "Deployment");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.ONLY_NOT_RUNNING);
        assertThat(of("sa").workloads()).extracting(KubernetesWorkloads.Workload::state)
                .containsExactly(State.IDLE, State.FINISHED, State.KEPT_REVISION);
        entry("k8s.workload", EntryResult.PARTIAL, FreshnessState.FRESH, true, true);
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NOT_DETERMINABLE);
        workload("Pod", "running", "sa");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.WORKLOADS_OBSERVED);
    }

    @Test
    void whatTheLastReadingDidNotSeeIsCountedAndNotListed() {
        whole();
        account("sa");
        object("k8s.workload", "w-old", Applicability.UNKNOWN, new UUID(2, 2), "kind", "Pod", "name", "old", "service_account", "sa");
        object("k8s.workload", "w-history", Applicability.HISTORICAL_ONLY, new UUID(2, 2), "kind", "Pod", "name", "history", "service_account", "sa");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NONE_OBSERVED);
        assertThat(report().places().getFirst().notSeen()).isEqualTo(1);
    }

    @Test
    void citationsGoWithTheirWorkload() {
        whole();
        account("sa", "referenced_objects", "[\"sa-token\"]");
        workload("Deployment", "web", "sa");
        workload("Deployment", "other", "gone");
        cites("web", "Secret", "db");
        cites("other", "Secret", "db");
        cites("other", "Secret", "sa-token");
        cites("nobody", "Secret", "lost");
        // Of an earlier run, while the workload was seen again without it.
        object("k8s.workload-reference", "w-web:old", Applicability.UNCERTAIN, new UUID(2, 2), "kind", "Secret", "name", "old", "ways", "[\"env\"]");
        Report r = report();
        assertThat(r.citations().keySet()).containsExactly(new Cited("app", "Secret", "db"), new Cited("app", "Secret", "sa-token"));
        assertThat(r.citations().get(new Cited("app", "Secret", "db"))).extracting(c -> c.workload().name()).containsExactly("web", "other");
        assertThat(of("sa").cites()).containsExactly(new Cited("app", "Secret", "db"));
        assertThat(of("sa").throughSecret()).extracting(Citation::workload).extracting(KubernetesWorkloads.Workload::name).containsExactly("other");
        assertThat(of("gone").item()).isNull();
        assertThat(of("gone").conclusion()).isEqualTo(Conclusion.WORKLOADS_OBSERVED);
    }

    @Test
    void whyNobodyMayBeSaidToCiteAnObject() {
        Cited cited = new Cited("app", "Secret", "x");
        whole();
        account("sa");
        workload("Deployment", "web", "sa");
        assertThat(report().doubts(cited)).isEmpty();
        assertThat(report().doubts(new Cited("elsewhere", "Secret", "x"))).containsExactly("citations-not-read-whole-and-recently");
        entry("k8s.workload-reference", EntryResult.PARTIAL, FreshnessState.FRESH, true, true);
        assertThat(report().doubts(cited)).containsExactly("citations-not-read-whole-and-recently");
        whole();
        entry("k8s.workload", EntryResult.PARTIAL, FreshnessState.FRESH, true, true);
        assertThat(report().doubts(cited)).containsExactly("citations-not-read-whole-and-recently");
        whole();
        workload("Deployment", "differs", "sa", "pods_differ", "true");
        workload("Deployment", "keeps", "sa", "automount", "false", "pods_account_volume", "true");
        assertThat(report().doubts(cited)).containsExactly("a-pod-cites-more-than-its-workload");
        workload("ReplicaSet", "kept", "sa", "idle", "true", "controller_kind", "Deployment");
        assertThat(report().doubts(cited)).containsExactly("a-pod-cites-more-than-its-workload", "a-replica-set-of-a-deployment-is-not-read-further");
    }

    @Test
    void aCitationThatCouldNotBeReadIsSaid() {
        whole();
        account("sa");
        workload("Deployment", "web", "sa", "citations_incomplete", "true");
        assertThat(of("sa").workloads()).extracting(KubernetesWorkloads.Workload::citationsIncomplete).containsExactly(true);
    }

    @Test
    void aReplicaSetOfADeploymentIsNeverReadWhole() {
        whole();
        account("sa");
        workload("ReplicaSet", "still-running", "sa", "controller_kind", "Deployment");
        assertThat(of("sa").workloads().getFirst()).satisfies(w -> {
            assertThat(w.state()).isEqualTo(State.RUNNING);
            assertThat(w.citationsIncomplete()).isTrue();
        });
        assertThat(report().doubts(new Cited("app", "Secret", "x"))).containsExactly("a-replica-set-of-a-deployment-is-not-read-further");
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.WORKLOADS_OBSERVED);
    }

    @Test
    void anObjectThatCannotBeReadSpoilsTheReading() {
        whole();
        account("sa");
        for (String missing : List.of("name", "kind", "service_account", "namespace")) {
            ObjectState bad = object("k8s.workload", "w-bad", Applicability.UNCERTAIN, RUN, "kind", "Pod", "name", "bad", "service_account", "sa", missing, "");
            assertThat(of("sa").conclusion()).as(missing).isEqualTo(Conclusion.NOT_DETERMINABLE);
            assertThat(report().places().getFirst().workloads()).isEqualTo(Reading.IN_PART);
            objects.remove(bad);
        }
        assertThat(of("sa").conclusion()).isEqualTo(Conclusion.NONE_OBSERVED);
    }
}
