package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.Reads;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesReach;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.access.kubernetes.KubernetesStepChains;
import io.identivyr.access.kubernetes.KubernetesSubjects;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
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

    /** What a list of what an account reaches does not cover, whatever it holds. */
    static final List<String> REACH_LIMITS = Stream.concat(Stream.of(
            "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or "
                    + "granting itself a role; nor is any step to another system",
            "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
            "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
            "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for "
                    + "another verb, such as constrained impersonation for a collection, is not shown",
            "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
            "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list"),
            AccessReport.LIMITS.stream().filter(l -> !l.startsWith("impersonation") && !l.startsWith("the groups of a user"))).toList();
    /** What a list of chains does not cover, whatever it holds. */
    static final List<String> STEPS_LIMITS = Stream.of(Stream.of(
            "every line is POTENTIAL: the permissions allow the steps, nobody tried them, and the residualConditions of each one of a chain are open",
            "a line says whom one could become, not what that account can do: ask what it reaches",
            "after an impersonation only the pods that the impersonated account may create lead further: a request carries one impersonated identity",
            "one chain is given to each account, the shortest: taking away one of its steps can leave another chain",
            "only two steps are followed; notSought names other ways to another identity, and complete says nothing about them",
            "a line without an account is about every account of the namespace: the subject itself or one of an earlier line can be among them",
            "steps to another system are not evaluated"),
            AccessReport.LIMITS.stream().filter(l -> !l.startsWith("impersonation") && !l.startsWith("the groups of a user"))).flatMap(s -> s).toList();
    private static final Pattern NAMESPACE = Pattern.compile("[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?");

    /** Of the direct access: the only one an inverse question asks. */
    private final KubernetesRbacEvaluator direct = new KubernetesRbacEvaluator();
    private final KubernetesPotentialEvaluator evaluator = new KubernetesPotentialEvaluator();
    private final KubernetesReach reach = new KubernetesReach();
    private final KubernetesStepChains chains = new KubernetesStepChains();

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
        String user = user(question);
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
        normalised.put("subject", who(user));
        normalised.put("request", request);
        Map<String, Object> supposed = new LinkedHashMap<>();
        supposed.put("declaredGroups", groups.orElse(null));
        normalised.put("hypotheses", supposed);
        return new AccessQuestion(this, source, connectorType(), Optional.of(KubernetesFacts.BY_PAGE), normalised, (loaded, work) -> {
            SourceFacts s = loaded.sources().get(source);
            return Answer.of(query, facts(s),
                    evaluator, KubernetesPotentialEvaluator.provenance(loaded.context(), source, groups),
                    direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups), work);
        });
    }

    @Override
    public InverseQuestion readInverse(String source, JsonNode question) {
        Map<String, Object> request = request(question);
        AccessQuery query = query(source, "anybody", request);
        return InverseQuestion.of(this, source, Optional.of(KubernetesFacts.BY_PAGE), request, (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new InverseQuestion.Answer(new InverseEvaluator<>(direct, new KubernetesSubjects(s.state(), loaded.context()),
                    InverseEvaluator.MAX_CANDIDATES, maxWork)
                    .whoCan(query.action(), query.resource(), facts(s)),
                    KubernetesRbacEvaluator.provenance(loaded.context(), source, Optional.empty()));
        });
    }

    @Override
    public List<String> reachLimits() {
        return REACH_LIMITS;
    }

    @Override
    public ReachQuestion readReach(String source, JsonNode question) {
        String user = account(question);
        String within = QuestionReader.text(question, "within");
        if (within != null && !NAMESPACE.matcher(within).matches()) {
            throw AccessRefusal.question("invalid-question", "within is the name of a namespace");
        }
        return ReachQuestion.of(this, source, Optional.of(KubernetesFacts.BY_PAGE), who(user), within, (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new ReachQuestion.Answer(reach.of(user, within, facts(s),
                    Work.atMost(maxWork)), KubernetesReach.provenance(loaded.context(), source));
        });
    }

    @Override
    public String longerThanOneAnswer() {
        return "the list is longer than one answer may be: ask within one namespace; if the bindings of the whole cluster alone are too many, there is no list";
    }

    @Override
    public boolean answersSteps() {
        return true;
    }

    @Override
    public StepsQuestion readSteps(String source, JsonNode question) {
        String user = account(question);
        return StepsQuestion.of(this, source, Optional.of(KubernetesFacts.BY_PAGE), who(user), (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new StepChainsAnswer.Kubernetes(chains.of(user, facts(s),
                    loaded.context(), Work.atMost(maxWork)), KubernetesStepChains.provenance(loaded.context(), source));
        });
    }

    /** What the evaluators of Kubernetes read. */
    static KubernetesFacts facts(SourceFacts loaded) {
        SourceFacts s = loaded.with(KubernetesFacts.READS);
        if (s.reader().isPresent()) {
            return ((KubernetesFacts.Reader) s.reader().get()).join(s.state(), s.coverage());
        }
        return new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage());
    }

    /** For a loader of sources of several kinds: of a cluster what {@link #facts} needs, of any other source everything. */
    static Optional<Reads> reads(SourceState source) {
        return "kubernetes".equals(source.connectorType()) ? Optional.of(KubernetesFacts.BY_PAGE) : Optional.empty();
    }

    /** The user name of the ServiceAccount that a list is about. */
    private static String account(JsonNode question) {
        String user = user(question);
        if (user == null) {
            throw AccessRefusal.question("invalid-question", "a subject has a name");
        }
        if (!user.startsWith(SERVICE_ACCOUNT)) {
            throw AccessRefusal.question("subject-not-supported", "only a ServiceAccount can be asked about: nobody observes the groups of another "
                    + "user, so what is missing from its list could not be told");
        }
        return user;
    }

    private static Map<String, Object> who(String user) {
        Map<String, Object> who = new LinkedHashMap<>();
        who.put("kind", "user");
        who.put("name", user);
        return who;
    }

    /** The user name that a question is about; {@code null} if it gives none. */
    private static String user(JsonNode question) {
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
        return user;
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
