package io.identivyr.app.accessverifier;

import io.identivyr.app.accessverifier.CoreChannel.Answered;
import io.identivyr.app.accessverifier.CoreChannel.Review;
import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.RolePermissions.Answer;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * One pass: takes the questions that the core has, asks each cluster, gives back the answers. It decides nothing: whether a
 * remediation is verified is for the core to conclude, from these answers and from a new discovery.
 *
 * <p>A cluster needs a moment to apply a deletion, so a "yes" is asked again, a limited number of times, and the last answer
 * counts. A question that got no answer leaves the whole review to the next pass: "nobody answered" is never delivered as if
 * the cluster had said it.
 */
final class AccessVerifier {

    /** A cluster and the identity that the core must name for it. The verifier may read nothing, so it cannot ask who it is. */
    record Cluster(String uid, ClusterReviewer reviewer) {
    }

    record Result(int answered, int left) {
    }

    private final CoreChannel core;
    private final Map<String, Cluster> clusters;
    private final int attempts;
    private final Duration pause;
    private final Clock clock;
    private final Consumer<Duration> sleep;
    private final Consumer<String> log;

    AccessVerifier(CoreChannel core, Map<String, Cluster> clusters, int attempts, Duration pause, Clock clock, Consumer<Duration> sleep,
            Consumer<String> log) {
        this.core = core;
        this.clusters = Map.copyOf(clusters);
        this.attempts = attempts;
        this.pause = pause;
        this.clock = clock;
        this.sleep = sleep;
        this.log = log;
    }

    /** @throws IOException if the core does not say what there is to ask */
    Result pass() throws IOException {
        int answered = 0;
        int left = 0;
        for (Review review : core.pending()) {
            Cluster cluster = clusters.get(review.source());
            if (cluster == null || !cluster.uid().equals(review.clusterUid())) {
                log.accept(review.operation() + " left: " + (cluster == null ? "this cluster is not configured" : "another cluster is configured"));
                left++;
                continue;
            }
            try {
                Instant asked = clock.instant();
                List<Answered> answers = ask(cluster.reviewer(), review);
                core.answer(review.operation(), answers, asked, clock.instant());
                log.accept(review.operation() + " answered: " + answers.stream().filter(a -> a.answer() == Answer.ALLOWED).count()
                        + " of " + answers.size() + " still allowed");
                answered++;
            } catch (IOException e) {
                log.accept(review.operation() + " left: " + e.getMessage());
                left++;
            }
        }
        return new Result(answered, left);
    }

    private List<Answered> ask(ClusterReviewer reviewer, Review review) throws IOException {
        List<Answered> answers = new ArrayList<>();
        for (AccessQuestion question : review.questions()) {
            answers.add(new Answered(reviewer.ask(review.account(), question), 1));
        }
        for (int time = 2; time <= attempts && answers.stream().anyMatch(a -> a.answer() == Answer.ALLOWED); time++) {
            sleep.accept(pause);
            for (int i = 0; i < answers.size(); i++) {
                if (answers.get(i).answer() == Answer.ALLOWED) {
                    answers.set(i, new Answered(reviewer.ask(review.account(), review.questions().get(i)), time));
                }
            }
        }
        return answers;
    }
}
