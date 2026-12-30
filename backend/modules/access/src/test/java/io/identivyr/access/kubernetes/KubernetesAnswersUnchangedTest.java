package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The answers of the Kubernetes evaluators, their digests, the work that each question takes and the bound at which it is refused, over
 * generated clusters. The expected value was recorded on {@code b6bc1b04}, before the walk over bindings, roles and rules
 * became a class with a second user (ADR-056 §12): that move may change none of them.
 *
 * <p>The value with the work and the bounds was recorded again when a question stopped looking at the bindings that name only
 * other users (docs/08-engineering/v1.0/large-scale.md §8): the work became less. The value of the answers alone is the one of
 * before that change.
 *
 * <p>If a change is meant to alter an answer or its cost, record the new value in the same commit and say why.
 */
class KubernetesAnswersUnchangedTest {

    private static final long SEED = 20261224L;
    private static final int CLUSTERS = 60;
    private static final List<String> USERS = List.of("u0", "u1", "system:serviceaccount:a:s0", "system:serviceaccount:b:s0", "system:anonymous");
    private static final long PLENTY = 1_000_000_000L;

    private final MessageDigest digest = MessageDigest.getInstance("SHA-256");
    /** Without the work and the bounds. */
    private final MessageDigest alone = MessageDigest.getInstance("SHA-256");
    private int answers;

    KubernetesAnswersUnchangedTest() throws Exception {
    }

    @Test
    @DisplayName("Every answer, its digests, its work and its bound are those recorded before the move")
    void unchanged() throws Exception {
        Random r = new Random(SEED);
        for (int i = 0; i < CLUSTERS; i++) {
            RbacWorld world = KubernetesPropertiesTest.observe(r, KubernetesPropertiesTest.cluster(r, 8), .2, .3, .2, .1).world();
            if (i % 3 == 0) {
                world.account("a", "s0");
            }
            damage(r, world);
            KubernetesFacts facts = world.facts();
            for (GoldenCases.Request request : KubernetesPropertiesTest.requests()) {
                KubernetesRequest q = KubernetesRbacEvaluatorTest.request(request);
                for (String user : USERS) {
                    forward(facts, user, Optional.empty(), q);
                    if (user.startsWith("u")) {
                        forward(facts, user, Optional.of(Set.of("g0")), q);
                    }
                }
                inverse(facts, q);
            }
        }
        assertThat(answers).isEqualTo(19_320);
        assertThat(HexFormat.of().formatHex(alone.digest())).as("the answers").isEqualTo("175eee2c7136c603d42edd0b339621dd4c041a537b7d0ca6551144ff6df801d9");
        assertThat(HexFormat.of().formatHex(digest.digest())).isEqualTo("0c64a4033bc008678600e92ffda43f6d0bbf8c942468ee025980d8589dec6e0e");
    }

    /** What a cluster can also give: a role or a subject that cannot be read, parts that are missing, two roles of one name. */
    private static void damage(Random r, RbacWorld world) {
        for (String key : List.copyOf(world.objects.keySet())) {
            if (r.nextInt(12) == 0) {
                String fact = key.startsWith("k8s.policy-rule ") ? "verbs" : key.contains("binding ") ? "role_ref_name" : "name";
                world.change(key, f -> {
                    f.remove(fact);
                    return f;
                });
            } else if (r.nextInt(12) == 0) {
                world.change(key, f -> {
                    f.replace("rule_count", "9");
                    f.replace("subject_count", "9");
                    f.replace("name", "r1", "r0");
                    return f;
                });
            }
        }
    }

    private void forward(KubernetesFacts facts, String user, Optional<Set<String>> groups, KubernetesRequest q) throws Exception {
        AccessQuery query = q.askedFor(RbacWorld.SOURCE, user);
        EvaluationProvenance direct = KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, groups);
        record(new KubernetesRbacEvaluator(), query, facts, direct);
        record(new KubernetesPotentialEvaluator(), query, facts, KubernetesPotentialEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, groups));
        if (answers % 7 == 0) {
            say(digest, "bound " + bound(query, facts, direct));
        }
    }

    private void record(AccessEvaluator<KubernetesFacts> evaluator, AccessQuery query, KubernetesFacts facts, EvaluationProvenance provenance) throws Exception {
        Work work = Work.atMost(PLENTY);
        AccessResult a = evaluator.evaluate(query, facts, provenance, work);
        answers++;
        String answer = a.outcome() + " " + a.currency() + " " + a.reasons() + " " + (a instanceof Unknown u ? u.residual() : "") + " " + a.semanticDigest() + " "
                + a.contentDigest() + " " + a.contextDigest();
        say(alone, answer);
        say(digest, answer + " " + spent(work));
    }

    /** The smallest bound under which the question is answered. */
    private static int bound(AccessQuery query, KubernetesFacts facts, EvaluationProvenance provenance) {
        for (int steps = 1; ; steps++) {
            try {
                new KubernetesRbacEvaluator(steps).evaluate(query, facts, provenance, Work.unlimited());
                return steps;
            } catch (EvaluationRefusedException e) {
                assertThat(e.bound()).isEqualTo("kubernetes-max-steps");
            }
        }
    }

    private void inverse(KubernetesFacts facts, KubernetesRequest q) {
        AccessQuery query = q.askedFor(RbacWorld.SOURCE, "anybody");
        var catalog = new KubernetesSubjects(RbacWorld.source(io.identivyr.observation.projection.Projection.IdentityConfidence.CONFIRMED), RbacWorld.CONTEXT);
        for (long work : new long[] {PLENTY, 1_500}) {
            InverseAnswer a = new InverseEvaluator<>(new KubernetesRbacEvaluator(), catalog, 100, work).whoCan(query.action(), query.resource(), facts);
            say(digest, a.toString());
            if (work == PLENTY) {
                say(alone, a.toString());
            }
        }
    }

    private static long spent(Work work) throws Exception {
        Field left = Work.class.getDeclaredField("left");
        left.setAccessible(true);
        return PLENTY - left.getLong(work);
    }

    private static void say(MessageDigest into, String line) {
        into.update((line + "\n").getBytes(StandardCharsets.UTF_8));
    }
}
