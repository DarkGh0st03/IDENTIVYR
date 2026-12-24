package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.access.kubernetes.KubernetesSubjects;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;

/**
 * "May this user name make this request, or could it by one step of its own?", asked to the evaluator of potential access (M2-10,
 * ADR-055 part B). "Who may?" is asked to that of the direct access (M2-4, ADR-048).
 */
final class KubernetesDomain implements AccessDomain {

    private static final String SERVICE_ACCOUNT = "system:serviceaccount:";
    static final int MAX_DECLARED_GROUPS = 200;
    static final List<String> RESOURCE_VERBS = List.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection");
    static final List<String> URL_VERBS = List.of("get", "head", "post", "put", "patch", "delete", "options");
    private static final List<String> REQUEST = List.of("verb", "apiGroup", "resource", "subresource", "namespace", "name", "url");

    /** What a forward answer does not cover, whatever it is. That of an inverse one is {@link AccessReport#LIMITS}: it looks for no step. */
    static final List<String> LIMITS = Stream.concat(AccessReport.LIMITS.stream().filter(l -> !l.startsWith("impersonation")), Stream.of(
            "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or "
                    + "impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
            POTENTIAL)).toList();
    static final List<String> STEPS = List.of("create-pod-as", "impersonate-service-account");

    /** Of the direct access: the only one an inverse question asks. */
    private final KubernetesRbacEvaluator direct = new KubernetesRbacEvaluator();
    private final KubernetesPotentialEvaluator evaluator = new KubernetesPotentialEvaluator();

    @Override
    public String name() {
        return KubernetesRbacEvaluator.NAME;
    }

    @Override
    public String connectorType() {
        return "kubernetes";
    }

    @Override
    public List<String> limits() {
        return LIMITS;
    }

    @Override
    public List<String> inverseLimits() {
        return AccessDomain.withoutSteps(AccessReport.LIMITS);
    }

    @Override
    public Map<String, Object> capabilities() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", name());
        out.put("evaluator", KubernetesPotentialEvaluator.NAME);
        out.put("evaluatorVersion", KubernetesPotentialEvaluator.VERSION);
        out.put("inverseEvaluator", KubernetesRbacEvaluator.NAME);
        out.put("inverseEvaluatorVersion", KubernetesRbacEvaluator.VERSION);
        out.put("layer", evaluator.layer().name());
        out.put("questions", List.of("forward", "inverse"));
        out.put("outcomes", List.of("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN"));
        out.put("inverseOutcomes", List.of("CONFIRMED", "DENIED", "UNKNOWN"));
        out.put("steps", STEPS);
        Map<String, Object> subjects = new LinkedHashMap<>();
        subjects.put("kinds", List.of("user"));
        subjects.put("person", "not-supported");
        out.put("subjects", subjects);
        Map<String, Object> actions = new LinkedHashMap<>();
        actions.put("resource", RESOURCE_VERBS);
        actions.put("url", URL_VERBS);
        actions.put("others", "accepted: the checks the API server makes beside a request, such as bind, and other HTTP methods");
        out.put("actions", actions);
        out.put("hypotheses", List.of("declaredGroups"));
        out.put("assumptions", new TreeMap<>(KubernetesRbacEvaluator.DOMAIN));
        out.put("unmodelledPaths", List.of("other-authorizers", "admission-control", "impersonation-of-a-user-or-group", "indirect-grants",
                "client-certificate-groups", "aggregated-api-servers"));
        out.put("limits", limits());
        return out;
    }

    @Override
    public AccessQuestion read(String source, JsonNode question) {
        JsonNode subject = QuestionReader.object(question, "subject", true);
        String kind = QuestionReader.text(subject, "kind");
        if ("person".equals(kind)) {
            throw AccessRefusal.question("person-not-supported",
                    "nothing observed links a person to a Kubernetes user name: ask about the user name");
        }
        if (!"user".equals(kind)) {
            throw AccessRefusal.question("invalid-question", "the kind of a subject is user");
        }
        QuestionReader.only(subject, "a subject", Set.of("kind", "name"));
        String user = QuestionReader.text(subject, "name");
        if (user != null && user.startsWith(SERVICE_ACCOUNT) && !user.substring(SERVICE_ACCOUNT.length()).matches("[^:]+:[^:]+")) {
            throw AccessRefusal.question("invalid-question", "a ServiceAccount is named " + SERVICE_ACCOUNT + "<namespace>:<name>");
        }
        JsonNode hypotheses = QuestionReader.object(question, "hypotheses", false);
        List<String> declared = null;
        if (hypotheses != null) {
            QuestionReader.only(hypotheses, "the hypotheses", Set.of("declaredGroups"));
            declared = QuestionReader.texts(hypotheses, "declaredGroups", MAX_DECLARED_GROUPS);
        }
        // An empty declaration is a hypothesis too ("no other group"), and differs from none.
        Optional<List<String>> groups = Optional.ofNullable(declared).map(g -> List.copyOf(new TreeSet<>(g)));

        Map<String, Object> request = request(question);
        AccessQuery query = query(source, user, request);
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.FORMAT);
        normalised.put("domain", name());
        normalised.put("source", source);
        Map<String, Object> who = new LinkedHashMap<>();
        who.put("kind", kind);
        who.put("name", user);
        normalised.put("subject", who);
        normalised.put("request", request);
        Map<String, Object> supposed = new LinkedHashMap<>();
        supposed.put("declaredGroups", groups.orElse(null));
        normalised.put("hypotheses", supposed);
        return new AccessQuestion(this, source, connectorType(), normalised, (loaded, work) -> {
            SourceFacts s = loaded.sources().get(source);
            return Answer.of(query, new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage()),
                    evaluator, KubernetesPotentialEvaluator.provenance(loaded.context(), source, groups),
                    direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups), work);
        });
    }

    @Override
    public InverseQuestion readInverse(String source, JsonNode question) {
        Map<String, Object> request = request(question);
        AccessQuery query = query(source, "anybody", request);
        return InverseQuestion.of(this, source, request, (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new InverseQuestion.Answer(new InverseEvaluator<>(direct, new KubernetesSubjects(s.state(), loaded.context()),
                    InverseEvaluator.MAX_CANDIDATES, maxWork)
                    .whoCan(query.action(), query.resource(), new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage())),
                    KubernetesRbacEvaluator.provenance(loaded.context(), source, Optional.empty()));
        });
    }

    private static Map<String, Object> request(JsonNode question) {
        JsonNode asked = QuestionReader.object(question, "request", true);
        QuestionReader.only(asked, "a request", Set.copyOf(REQUEST));
        Map<String, Object> request = new LinkedHashMap<>();
        REQUEST.forEach(f -> request.put(f, QuestionReader.text(asked, f)));
        return request;
    }

    private static AccessQuery query(String source, String user, Map<String, Object> request) {
        try {
            return new KubernetesRequest((String) request.get("verb"), (String) request.get("apiGroup"), (String) request.get("resource"),
                    (String) request.get("subresource"), (String) request.get("namespace"), (String) request.get("name"),
                    (String) request.get("url")).askedFor(source, user);
        } catch (IllegalArgumentException e) {
            throw AccessRefusal.question("invalid-question", e.getMessage());
        }
    }
}
