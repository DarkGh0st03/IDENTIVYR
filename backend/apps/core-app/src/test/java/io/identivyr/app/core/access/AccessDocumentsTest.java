package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** The documents and their schema, for all four outcomes (M2-11, gate 2). */
class AccessDocumentsTest {

    private static final JsonSchema SCHEMA = JsonSchema.load("access-evaluation-1.schema.json");
    private static final AccessQuestion QUESTION = QuestionReaderTest.read(QuestionReaderTest.GET_PODS);
    private static final AccessQuery Q = KubernetesRequest.resource("get", "", "pods", null, "a", null).askedFor("k8s-a", "alice");
    private static final UUID RUN = UUID.randomUUID();
    private static final EvaluationProvenance CONTEXT = new EvaluationProvenance(Instant.parse("2026-12-23T10:00:00Z"), "cfg",
            Map.of("k8s-a", "e1"), "kubernetes-rbac", "1", Map.of("authorizers", "Node,RBAC"), Map.of());

    private static Witness witness(boolean uncertain) {
        return new Witness(Q, List.of(Step.observed(StepKind.DECLARATION, "k8s.role-binding", Q.subject().ref(), Q.resource().ref(),
                uncertain ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY, uncertain ? Set.of("evidence-stale") : Set.of(), RUN, UUID.randomUUID())));
    }

    private static DependencySet coverage(boolean uncertain) {
        CoverageEntryState state = new CoverageEntryState(new EntryKey("cluster", Kind.OBJECT, "k8s.cluster-role"), true, true,
                EntryResult.COMPLETE_ELIGIBLE, null, null, null, null, null,
                new Freshness(uncertain ? FreshnessState.STALE : FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, "run"));
        return new DependencySet(List.of(new DependencySet.Entry("k8s-a", state, IdentityConfidence.CONFIRMED)), Set.of());
    }

    static AccessResult result(AccessResult.Outcome outcome, boolean uncertain) {
        return switch (outcome) {
            case CONFIRMED -> new Confirmed(Q, Layer.L1, witness(uncertain), CONTEXT);
            case POTENTIAL -> new Potential(Q, Layer.L1, witness(uncertain), Set.of(Condition.of("may-create", "pods")), CONTEXT);
            case DENIED -> new Denied(Q, Layer.L1, coverage(uncertain), CONTEXT);
            case UNKNOWN -> new Unknown(Q, Layer.L1, Set.of(Reason.of("user-groups-not-observed")), Set.of(Condition.of("member-of", "ops")), CONTEXT);
        };
    }

    static ObjectNode document(AccessResult r) {
        return document(r, AccessResult.Outcome.DENIED);
    }

    /** @param direct what is known of the access without the step, for a POTENTIAL */
    static ObjectNode document(AccessResult r, AccessResult.Outcome direct) {
        return JsonMapper.shared().valueToTree(AccessDocuments.evaluation(QUESTION, new AccessQuestion.Answer(r, null,
                r instanceof Potential ? result(direct, true) : null)));
    }

    @ParameterizedTest
    @EnumSource(AccessResult.Outcome.class)
    @DisplayName("The document says what the result says, digests included, and is valid")
    void sameAsTheResult(AccessResult.Outcome outcome) throws IOException {
        for (boolean uncertain : List.of(false, true)) {
            AccessResult r = result(outcome, uncertain);
            ObjectNode d = document(r);
            assertThat(SCHEMA.errors(d)).isEmpty();
            Path built = Files.createDirectories(Path.of("target", "access-api", "built"));
            Files.writeString(built.resolve(outcome.name().toLowerCase(Locale.ROOT)
                    + r.currency().map(c -> "-" + c.name().toLowerCase(Locale.ROOT)).orElse("") + ".json"), d.toPrettyString() + "\n");
            assertThat(d.get("outcome").asString()).isEqualTo(outcome.name());
            assertThat(d.get("definitive").asBoolean()).isEqualTo(r.definitive());
            assertThat(d.get("currency").isNull()).isEqualTo(outcome == AccessResult.Outcome.UNKNOWN);
            r.currency().ifPresent(c -> assertThat(d.get("currency").asString()).isEqualTo(c.name()));
            assertThat(d.get("reasons")).hasSize(r.reasons().size());
            assertThat(d.get("digests").get("semantic").asString()).isEqualTo(r.semanticDigest());
            assertThat(d.get("digests").get("content").asString()).isEqualTo(r.contentDigest());
            assertThat(d.get("digests").get("context").asString()).isEqualTo(r.contextDigest());
            assertThat(d.has("path")).isEqualTo(r instanceof Confirmed || r instanceof Potential);
            assertThat(d.has("coverage")).isEqualTo(r instanceof Denied);
            assertThat(d.has("directAccess")).isEqualTo(r instanceof Potential);
            assertThat(d.has("residualConditions")).isEqualTo(r instanceof Unknown || r instanceof Potential);
        }
    }

    @Test
    @DisplayName("The schema refuses what the model cannot mean, and any field that is not in the format")
    void theSchemaIsStrict() {
        List<Consumer<ObjectNode>> wrong = List.of(
                d -> d.putNull("currency"),
                d -> d.put("displayName", "Alice"),
                d -> ((ObjectNode) d.get("question").get("subject")).put("email", "a@example.test"),
                d -> ((ObjectNode) d.get("path").get(0).get("from")).put("displayName", "Alice"),
                d -> d.remove("path"),
                d -> d.remove("definitive"),
                d -> d.remove("limits"),
                d -> d.put("outcome", "UNKNOWN"),
                d -> d.put("outcome", "DENIED"),
                d -> d.put("outcome", "ALLOWED"),
                d -> d.put("format", "access-evaluation/2"),
                d -> d.putArray("coverage"),
                d -> d.put("definitive", true).put("currency", "UNCERTAIN"),
                d -> ((ObjectNode) d.get("digests")).put("content", "x"));
        for (Consumer<ObjectNode> change : wrong) {
            ObjectNode d = document(result(AccessResult.Outcome.CONFIRMED, false));
            change.accept(d);
            assertThat(SCHEMA.errors(d)).as(d.toString()).isNotEmpty();
        }
        ObjectNode potential = document(result(AccessResult.Outcome.POTENTIAL, false));
        assertThat(SCHEMA.errors(potential.put("definitive", true))).isNotEmpty();
        List<Consumer<ObjectNode>> wrongDirect = List.of(
                d -> d.remove("directAccess"),
                d -> ((ObjectNode) d.get("directAccess")).put("outcome", "CONFIRMED"),
                d -> ((ObjectNode) d.get("directAccess")).put("outcome", "UNKNOWN"),
                d -> ((ObjectNode) d.get("directAccess")).put("definitive", true),
                d -> ((ObjectNode) d.get("directAccess")).putArray("reasons"),
                d -> ((ObjectNode) d.get("directAccess")).remove("contentDigest"));
        for (Consumer<ObjectNode> change : wrongDirect) {
            ObjectNode d = document(result(AccessResult.Outcome.POTENTIAL, false));
            change.accept(d);
            assertThat(SCHEMA.errors(d)).as(d.toString()).isNotEmpty();
        }
        ObjectNode notKnown = document(result(AccessResult.Outcome.POTENTIAL, false), AccessResult.Outcome.UNKNOWN);
        assertThat(SCHEMA.errors(notKnown)).isEmpty();
        assertThat(SCHEMA.errors(document(result(AccessResult.Outcome.DENIED, false)).set("directAccess", notKnown.get("directAccess")))).isNotEmpty();
        ObjectNode unknown = document(result(AccessResult.Outcome.UNKNOWN, false));
        assertThat(SCHEMA.errors(unknown.put("currency", "UNCERTAIN"))).isNotEmpty();
    }

    @Test
    @DisplayName("A POTENTIAL without its direct access, or with one that is not that, is a defect and no answer")
    void directAccessIsNeverLeftOut() {
        AccessResult potential = result(AccessResult.Outcome.POTENTIAL, false);
        AccessResult denied = result(AccessResult.Outcome.DENIED, false);
        assertThatThrownBy(() -> new AccessQuestion.Answer(potential, null, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AccessQuestion.Answer(potential, null, result(AccessResult.Outcome.CONFIRMED, false))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AccessQuestion.Answer(denied, null, denied)).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"kubernetes-create-pod-as-potential", "kubernetes-impersonate-potential", "kubernetes-groups-not-observed-potential",
            "kubernetes-declared-groups-potential",
            "postgresql-step-not-decided-denied", "kubernetes-step-not-decided-unknown", "postgresql-set-role-potential",
            "postgresql-admin-self-grant-potential", "postgresql-inherit-not-known-potential", "confirmed", "denied", "unknown", "postgresql-confirmed", "postgresql-denied", "postgresql-unknown",
            "directory-confirmed", "directory-denied", "directory-unknown", "directory-person-confirmed", "built/confirmed-contemporary", "built/confirmed-uncertain", "built/denied-contemporary",
        "built/denied-uncertain", "built/potential-contemporary", "built/potential-uncertain", "built/unknown"})
    @DisplayName("The examples given to the console are valid: recorded over HTTP, and in built/ made from the result model")
    void examples(String name) throws IOException {
        try (InputStream in = getClass().getResourceAsStream("/access-api/" + name + ".json")) {
            JsonNode d = JsonMapper.shared().readTree(in);
            assertThat(SCHEMA.errors(d)).isEmpty();
            assertThat(d.get("outcome").asString()).isEqualToIgnoringCase(name.replaceAll("^built/|-(contemporary|uncertain)$", "").replaceAll("^.*-", ""));
        }
    }

    @Test
    @DisplayName("An answer about a person names the account it speaks of, and no other answer has an association")
    void association() throws IOException {
        try (InputStream in = getClass().getResourceAsStream("/access-api/directory-person-confirmed.json");
                InputStream other = getClass().getResourceAsStream("/access-api/directory-confirmed.json")) {
            ObjectNode person = (ObjectNode) JsonMapper.shared().readTree(in);
            ObjectNode account = (ObjectNode) JsonMapper.shared().readTree(other);
            assertThat(SCHEMA.errors(account.deepCopy().set("association", person.get("association")))).isNotEmpty();
            ObjectNode uncertain = person.deepCopy();
            ((ObjectNode) uncertain.get("association")).put("currency", "UNCERTAIN");
            assertThat(SCHEMA.errors(uncertain)).isNotEmpty();
            person.remove("association");
            assertThat(SCHEMA.errors(person)).isNotEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"kubernetes", "postgresql", "directory", "directory-old", "work-limit"})
    @DisplayName("The recorded lists are valid; one that hides what it cannot contain is not")
    void inverseExamples(String name) throws IOException {
        JsonSchema schema = JsonSchema.load("inverse-access-evaluation-1.schema.json");
        try (InputStream in = getClass().getResourceAsStream("/access-api/inverse-" + name + ".json")) {
            ObjectNode d = (ObjectNode) JsonMapper.shared().readTree(in);
            assertThat(schema.errors(d)).isEmpty();
            ObjectNode silent = d.deepCopy();
            ((ObjectNode) silent.get("subjectSet")).put("enumerable", !d.get("subjectSet").get("enumerable").asBoolean());
            assertThat(schema.errors(silent)).isNotEmpty();
            for (String field : List.of("subjectSet", "unknown", "notEvaluated", "counts", "limits")) {
                ObjectNode without = d.deepCopy();
                without.remove(field);
                assertThat(schema.errors(without)).as(field).isNotEmpty();
            }
        }
    }

    @Test
    @DisplayName("A refusal has a code and no outcome")
    void refusal() {
        JsonNode d = JsonMapper.shared().valueToTree(AccessDocuments.refusal(AccessRefusal.failed()));
        assertThat(new ArrayList<>(d.propertyNames())).containsExactly("format", "code", "why", "meaning");
    }
}
