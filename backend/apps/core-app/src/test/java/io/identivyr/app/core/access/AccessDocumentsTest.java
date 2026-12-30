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
import io.identivyr.access.CompositeResult;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Witness;
import io.identivyr.access.kubernetes.KubernetesReach;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.access.postgresql.RowAccess;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import io.identivyr.testsupport.api.JsonSchema;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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

    private static ObjectNode rows(String name) throws IOException {
        try (InputStream in = AccessDocumentsTest.class.getResourceAsStream("/access-api/rows/" + name + ".json")) {
            return (ObjectNode) JsonMapper.shared().readTree(in);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"confirmed-with-password", "confirmed-without-password", "denied-connect-and-columns", "denied-login", "denied-login-and-columns",
            "denied-many-causes", "denied-no-policy", "denied-password-expired", "denied-privilege", "unknown-columns", "unknown-no-assumption",
            "unknown-policy", "unknown-role-settings", "unknown-schema-not-observed", "unknown-view"})
    @DisplayName("The examples about rows are valid, and the schema refuses one that contradicts itself")
    void rowExamples(String name) throws IOException {
        JsonSchema schema = JsonSchema.load("row-access-evaluation-1.schema.json");
        ObjectNode d = rows(name);
        assertThat(schema.errors(d)).isEmpty();
        assertThat(SCHEMA.errors(d)).as("no answer of one layer").isNotEmpty();
        List<Consumer<ObjectNode>> wrong = new ArrayList<>(List.of(
                x -> x.put("outcome", "POTENTIAL"),
                x -> x.put("displayName", "Alice"),
                x -> x.putArray("limits"),
                x -> x.put("definitive", true).put("outcome", "CONFIRMED"),
                x -> ((ObjectNode) x.get("layers")).remove("login"),
                x -> ((ObjectNode) x.get("layers")).set("login", x.get("layers").get("privileges")),
                x -> ((ObjectNode) x.get("layers").get("rowSecurity")).remove(List.of("path", "coverage", "residualConditions")),
                x -> ((ObjectNode) x.get("layers").get("rowSecurity")).put("privilege", "SELECT"),
                x -> ((tools.jackson.databind.node.ArrayNode) x.get("privileges")).remove(0),
                x -> ((ObjectNode) x.get("privileges").get(0)).remove("on"),
                x -> x.set("causes", x.get("causes").isEmpty() ? JsonMapper.shared().readTree("[{\"code\":\"role-cannot-log-in\",\"detail\":\"\"}]")
                        : JsonMapper.shared().createArrayNode())));
        for (String other : List.of("CONFIRMED", "DENIED", "UNKNOWN")) {
            if (!d.get("outcome").asString().equals(other)) {
                wrong.add(x -> x.put("outcome", other));
            }
        }
        if (name.startsWith("confirmed")) {
            wrong.add(x -> ((ObjectNode) x.get("question").get("hypotheses")).putNull("login"));
        }
        for (Consumer<ObjectNode> change : wrong) {
            ObjectNode changed = d.deepCopy();
            change.accept(changed);
            assertThat(schema.errors(changed)).as(changed.toString()).isNotEmpty();
        }
    }

    @Test
    @DisplayName("A DENIED about rows without a cause, or a cause without a DENIED, is a defect and no answer")
    void causesAndOutcomeAgree() {
        AccessResult denied = result(AccessResult.Outcome.DENIED, false);
        for (boolean isDenied : List.of(true, false)) {
            AccessResult l1 = result(isDenied ? AccessResult.Outcome.DENIED : AccessResult.Outcome.UNKNOWN, false);
            var layers = new CompositeResult(l1, new Unknown(Q, Layer.L2, Set.of(Reason.of("x")), Set.of(), CONTEXT), new Unknown(Q, Layer.L3, Set.of(Reason.of("x")), Set.of(), CONTEXT));
            Set<Reason> cause = Set.of(Reason.of("role-cannot-log-in"));
            assertThat(RowAnswer.of(new RowAccess(List.of(denied), layers, isDenied ? cause : Set.of())).causes()).hasSize(isDenied ? 1 : 0);
            assertThatThrownBy(() -> RowAnswer.of(new RowAccess(List.of(denied), layers, isDenied ? Set.of() : cause))).isInstanceOf(IllegalArgumentException.class);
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
    @DisplayName("What an account reaches: what a rule does not give, what is not known of it and what was not read are each said where they belong")
    void reachSaysEverything() throws IOException {
        ReachQuestion question = new QuestionReader(List.of(new KubernetesDomain())).readReach(QuestionReaderTest.REACH.getBytes(StandardCharsets.UTF_8));
        EntityRef thing = Q.subject().ref();
        var way = new KubernetesReach.Way("Group", "system:serviceaccounts", thing, true);
        var written = new KubernetesReach.Written(List.of("get", "bind"), List.of("", "apps"), List.of("pods", "nodes"), List.of(), List.of("/healthz"));
        var notGranted = new KubernetesReach.Part("resource-of-the-whole-cluster", List.of("get"), List.of(new KubernetesReach.Target("", "nodes")), List.of(), List.of());
        var undecided = new KubernetesReach.Part("not-decided", List.of("bind"), List.of(new KubernetesReach.Target("apps", "pods")), List.of("x"), List.of());
        var uncertain = new KubernetesReach.Part("not-observed", List.of("get"), List.of(), List.of(), List.of("/healthz"));
        var known = new KubernetesReach.Line(true, AccessResult.Currency.UNCERTAIN, Set.of(Reason.of("evidence-stale")), "a", thing, List.of(way), thing, "reader", thing,
                written, List.of(notGranted), List.of(undecided), List.of(uncertain));
        var unknown = new KubernetesReach.Line(false, null, Set.of(Reason.of("not-observed")), null, thing,
                List.of(new KubernetesReach.Way("ServiceAccount", "builder", thing, false)), thing, "reader", thing, written, List.of(), List.of(), List.of());
        Map<String, Integer> left = new TreeMap<>(Map.of("", 2, "a", 1_500));
        var answer = new KubernetesReach.Answer(thing, true, null, false, Set.of(Reason.of("work-limit-reached")), List.of(known, unknown),
                new KubernetesReach.WithoutEffect(3, Map.of("url-through-a-role-binding", 3)), new KubernetesReach.NotEvaluated(List.of(), left));
        ObjectNode d = JsonMapper.shared().valueToTree(AccessDocuments.reach(question, new ReachQuestion.Answer(answer, CONTEXT)));
        assertThat(JsonSchema.load("access-reach-evaluation-1.schema.json").errors(d)).isEmpty();
        assertThat(d.get("counts").toString()).isEqualTo("{\"CONFIRMED\":1,\"UNKNOWN\":1,\"WITHOUT_EFFECT\":3,\"NOT_EVALUATED\":1502}");
        assertThat(d.get("notEvaluated").toString())
                .isEqualTo("{\"onlyCounted\":true,\"bindings\":[],\"count\":[{\"namespace\":null,\"bindings\":2},{\"namespace\":\"a\",\"bindings\":1500}]}");
        assertThat(d.get("why").toString()).contains("work-limit-reached");
        assertThat(d.get("withoutEffectReasons").toString()).isEqualTo("{\"url-through-a-role-binding\":3}");
        JsonNode first = d.get("lines").get(0);
        assertThat(first.get("notGranted").toString())
                .isEqualTo("[{\"reason\":\"resource-of-the-whole-cluster\",\"verbs\":[\"get\"],\"resources\":[{\"apiGroup\":\"\",\"resource\":\"nodes\"}],\"names\":[],\"urls\":[]}]");
        assertThat(first.get("undecided").get(0).get("names").toString()).isEqualTo("[\"x\"]");
        assertThat(first.get("uncertain").get(0).get("urls").toString()).isEqualTo("[\"/healthz\"]");
        assertThat(first.get("verbs").toString() + first.get("apiGroups") + first.get("resources") + first.get("urls"))
                .isEqualTo("[\"get\",\"bind\"][\"\",\"apps\"][\"pods\",\"nodes\"][\"/healthz\"]");
        JsonNode second = d.get("lines").get(1);
        assertThat(second.get("outcome").asString()).isEqualTo("UNKNOWN");
        assertThat(second.get("currency").isNull() && second.get("namespace").isNull()).isTrue();
        assertThat(second.get("reasons").toString()).contains("not-observed");
        assertThat(second.get("ways").get(0).get("usable").asBoolean()).isFalse();
        assertThat(d.get("limits")).hasSize(question.domain().reachLimits().size());
        Files.writeString(Files.createDirectories(Path.of("target", "access-api", "built")).resolve("reach.json"), d.toPrettyString() + "\n");
    }

    @ParameterizedTest
    @ValueSource(strings = {"kubernetes", "impersonate", "not-observed", "work-limit"})
    @DisplayName("The recorded lists of what an account reaches are valid; one that hides what can be missing is not")
    void reachExamples(String name) throws IOException {
        JsonSchema schema = JsonSchema.load("access-reach-evaluation-1.schema.json");
        try (InputStream in = getClass().getResourceAsStream("/access-api/reach-" + name + ".json")) {
            ObjectNode d = (ObjectNode) JsonMapper.shared().readTree(in);
            assertThat(schema.errors(d)).isEmpty();
            assertThat(schema.errors(d.deepCopy().put("complete", !d.get("complete").asBoolean()))).isNotEmpty();
            for (String field : List.of("subjectObserved", "complete", "why", "counts", "withoutEffectReasons", "notEvaluated", "lines", "limits")) {
                ObjectNode without = d.deepCopy();
                without.remove(field);
                assertThat(schema.errors(without)).as(field).isNotEmpty();
            }
            for (int i = 0; i < d.get("lines").size(); i++) {
                boolean confirmed = d.get("lines").get(i).get("outcome").asString().equals("CONFIRMED");
                List<Consumer<ObjectNode>> wrong = List.of(
                        l -> l.put("outcome", confirmed ? "UNKNOWN" : "CONFIRMED"),
                        l -> l.put("outcome", "DENIED"),
                        l -> l.put("displayName", "Alice"),
                        l -> l.remove("notGranted"),
                        l -> l.remove("undecided"),
                        l -> l.remove("uncertain"),
                        l -> l.putArray("ways"));
                for (Consumer<ObjectNode> change : wrong) {
                    ObjectNode other = d.deepCopy();
                    change.accept((ObjectNode) other.get("lines").get(i));
                    assertThat(schema.errors(other)).as(other.get("lines").get(i).toString()).isNotEmpty();
                }
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"role,role", "role-in-a-schema,role", "role-superuser,role", "role-read-all-data,role", "role-in-doubt,role", "role-not-observed,role",
            "membership,membership", "membership-undecided,membership", "steps-kubernetes,access-steps", "steps-kubernetes-impersonation,access-steps",
            "steps-postgresql,access-steps", "steps-postgresql-undecided,access-steps"})
    @DisplayName("The recorded lists of a role, of a principal and of chains are valid; without any one of their fields, or with one more, they are not")
    void listExamples(String name, String schemaName) throws IOException {
        JsonSchema schema = JsonSchema.load(schemaName + (schemaName.equals("access-steps") ? "" : "-reach") + "-evaluation-1.schema.json");
        try (InputStream in = getClass().getResourceAsStream("/access-api/lists/" + name + ".json")) {
            ObjectNode d = (ObjectNode) JsonMapper.shared().readTree(in);
            assertThat(schema.errors(d)).isEmpty();
            assertThat(schema.errors(d.deepCopy().put("complete", !d.get("complete").asBoolean()))).as("complete").isNotEmpty();
            everyObject(d, (parent, field) -> {
                JsonNode value = parent.remove(field);
                assertThat(schema.errors(d)).as("without " + field).isNotEmpty();
                parent.set(field, value);
                parent.put("displayName", "Alice");
                assertThat(schema.errors(d)).as("a name beside " + field).isNotEmpty();
                parent.remove("displayName");
            });
        }
    }

    /** Every field of every object, but of those that are maps. */
    private static void everyObject(JsonNode node, BiConsumer<ObjectNode, String> check) {
        if (node instanceof ObjectNode o) {
            for (String field : List.copyOf(o.propertyNames())) {
                check.accept(o, field);
                if (!List.of("epochs", "domain", "assumptions").contains(field)) {
                    everyObject(o.get(field), check);
                }
            }
        } else if (node.isArray()) {
            node.forEach(n -> everyObject(n, check));
        }
    }

    @Test
    @DisplayName("A chain is never more than POTENTIAL, a line in doubt never confirmed, and what the groups permit never said to be known")
    void listsDoNotSayMore() throws IOException {
        JsonSchema steps = JsonSchema.load("access-steps-evaluation-1.schema.json");
        for (String outcome : List.of("CONFIRMED", "DENIED", "UNKNOWN")) {
            assertThat(changed(steps, "steps-kubernetes", d -> ((ObjectNode) d.get("lines").get(0)).put("outcome", outcome))).isNotEmpty();
        }
        assertThat(changed(steps, "steps-kubernetes", d -> ((ObjectNode) d.get("lines").get(0)).putArray("residualConditions"))).isNotEmpty();
        assertThat(changed(steps, "steps-kubernetes", d -> ((ObjectNode) d.get("lines").get(0)).put("as", "IMPERSONATION"))).isNotEmpty();
        assertThat(changed(steps, "steps-kubernetes", d -> ((ObjectNode) d.get("lines").get(0)).put("length", 2))).isNotEmpty();
        assertThat(changed(steps, "steps-kubernetes", d -> d.putArray("notSought"))).isNotEmpty();
        assertThat(changed(steps, "steps-postgresql", d -> d.putArray("ofTheSession"))).isNotEmpty();
        JsonSchema role = JsonSchema.load("role-reach-evaluation-1.schema.json");
        assertThat(changed(role, "role-in-doubt", d -> doubtful(d).put("outcome", "CONFIRMED"))).isNotEmpty();
        assertThat(changed(role, "role-in-doubt", d -> doubtful(d).put("outcome", "DENIED"))).isNotEmpty();
        assertThat(changed(role, "role-in-doubt", d -> doubtful(d).put("currency", "UNCERTAIN"))).isNotEmpty();
        assertThat(changed(role, "role-superuser", d -> ((ObjectNode) d.get("everywhere").get(0)).put("outcome", "UNKNOWN"))).isNotEmpty();
        JsonSchema membership = JsonSchema.load("membership-reach-evaluation-1.schema.json");
        assertThat(changed(membership, "membership", d -> d.put("elsewhere", "nothing"))).isNotEmpty();
        assertThat(changed(membership, "membership", d -> d.putArray("why"))).isNotEmpty();
        assertThat(changed(membership, "membership-undecided", d -> ((ObjectNode) d.get("groups")).putArray("undecidedGroups"))).isNotEmpty();
        assertThat(changed(membership, "membership", d -> ((ObjectNode) d.get("lines").get(0)).put("how", "nested"))).isNotEmpty();
    }

    private static ObjectNode doubtful(ObjectNode d) {
        return (ObjectNode) d.get("lines").valueStream().flatMap(l -> l.get("privileges").valueStream()).filter(p -> p.get("outcome").asString().equals("UNKNOWN"))
                .findFirst().orElseThrow();
    }

    private static List<String> changed(JsonSchema schema, String name, Consumer<ObjectNode> change) throws IOException {
        try (InputStream in = AccessDocumentsTest.class.getResourceAsStream("/access-api/lists/" + name + ".json")) {
            ObjectNode d = (ObjectNode) JsonMapper.shared().readTree(in);
            assertThat(schema.errors(d)).isEmpty();
            change.accept(d);
            return schema.errors(d);
        }
    }

    @Test
    @DisplayName("A refusal has a code and no outcome")
    void refusal() {
        JsonNode d = JsonMapper.shared().valueToTree(AccessDocuments.refusal(AccessRefusal.failed()));
        assertThat(new ArrayList<>(d.propertyNames())).containsExactly("format", "code", "why", "meaning");
    }
}
