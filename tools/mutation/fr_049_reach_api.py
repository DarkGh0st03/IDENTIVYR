"""FR-049: deliberate faults in the API of what an account reaches, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/fr_049_reach_api.py 2 -pl apps/core-app -am verify \
      -Dtest='QuestionReaderTest,AccessDocumentsTest' '-Dit.test=AccessApiIT,ApiRoutesIT'

Needs Docker. The faults of the list itself are in fr_049_reach.py.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/'
DOCUMENTS, KUBERNETES, READER = C + 'access/AccessDocuments.java', C + 'access/KubernetesDomain.java', C + 'access/QuestionReader.java'
SERVICE, API, DOMAIN = C + 'access/AccessEvaluationService.java', C + 'api/AccessController.java', C + 'access/AccessDomain.java'
QUESTION = C + 'access/ReachQuestion.java'
SECURITY, ROUTES = C + 'security/AdminApiSecurityConfiguration.java', C + 'security/AdminRoutes.java'
# The rule of every route is made in one loop from AdminRoutes (ADR-062).
RULE = "if (route.need() == AdminRoutes.Need.ACT) {"


def anyone(path, rule="authenticated"):
    return f'if (route.path().equals("/api/v1/admin{path}")) {{ requests.{rule}(); }} else ' + RULE


M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('any-signed-in-user', SECURITY, RULE, anyone('/access/reach-evaluations')),
    ('any-method', SECURITY, 'auth.requestMatchers(route.method(), route.path())',
     'route.path().endsWith("/reach-evaluations") ? auth.requestMatchers(route.path()) : auth.requestMatchers(route.method(), route.path())'),
    ('not-released', ROUTES, '            post(AccessController.REACH_EVALUATIONS_PATH, Need.READ),\n', ''),
    ('event-of-the-forward-question', API, 'answer(token, request, REACH_EVENT,', 'answer(token, request, EVALUATION_EVENT,'),
    ('incomplete-in-silence', DOCUMENTS, 'out.put("complete", a.complete());', 'out.put("complete", true);'),
    ('why-left-out', DOCUMENTS, 'out.put("why", a.why().stream().map(AccessDocuments::reason).toList());', 'out.put("why", List.of());'),
    ('account-always-observed', DOCUMENTS, 'out.put("subjectObserved", a.accountObserved());', 'out.put("subjectObserved", true);'),
    ('not-evaluated-not-counted', DOCUMENTS, 'a.notEvaluated().count().values().stream().mapToInt(Integer::intValue).sum()', 'a.notEvaluated().bindings().size()'),
    ('unknown-lines-not-counted', DOCUMENTS, 'counts.put("UNKNOWN", a.lines().size() - confirmed);', 'counts.put("UNKNOWN", 0);'),
    ('unknown-lines-left-out', DOCUMENTS, 'a.lines().stream().map(AccessDocuments::line)', 'a.lines().stream().filter(KubernetesReach.Line::confirmed).map(AccessDocuments::line)'),
    ('unknown-line-as-confirmed', DOCUMENTS, 'confirmed ? "CONFIRMED" : "UNKNOWN"', '"CONFIRMED"'),
    ('undecided-as-not-granted', DOCUMENTS, 'out.put("notGranted", l.notGranted().stream()', 'out.put("notGranted", java.util.stream.Stream.concat(l.notGranted().stream(), l.undecided().stream())'),
    ('not-granted-left-out', DOCUMENTS, 'out.put("notGranted", l.notGranted().stream().map(AccessDocuments::part).toList());', 'out.put("notGranted", List.of());'),
    ('undecided-left-out', DOCUMENTS, 'out.put("undecided", l.undecided().stream().map(AccessDocuments::part).toList());', 'out.put("undecided", List.of());'),
    ('uncertain-left-out', DOCUMENTS, 'out.put("uncertain", l.uncertain().stream().map(AccessDocuments::part).toList());', 'out.put("uncertain", List.of());'),
    ('names-of-a-part-left-out', DOCUMENTS, 'out.put("names", p.names());', 'out.put("names", List.of());'),
    ('names-of-a-rule-left-out', DOCUMENTS, 'out.put("names", l.written().names());', 'out.put("names", List.of());'),
    ('groups-and-resources-swapped', DOCUMENTS, 'out.put("apiGroups", l.written().apiGroups());', 'out.put("apiGroups", l.written().resources());'),
    ('unusable-way-as-usable', DOCUMENTS, 'way.put("usable", w.usable());', 'way.put("usable", true);'),
    ('whole-cluster-as-a-namespace', DOCUMENTS, 'e.getKey().isEmpty() ? null : e.getKey()', 'e.getKey()'),
    ('limits-of-the-forward-question', DOCUMENTS, 'question.domain().reachLimits());', 'question.domain().limits());'),
    ('within-not-read', KUBERNETES, 'String within = QuestionReader.text(question, "within");', 'String within = null;'),
    ('within-not-evaluated', KUBERNETES, 'reach.of(user, within, facts', 'reach.of(user, null, facts'),
    ('within-not-in-the-question', KUBERNETES, 'who(user), within, (loaded', 'who(user), null, (loaded'),
    ('bad-namespace-taken', KUBERNETES, 'if (within != null && !NAMESPACE.matcher(within).matches()) {', 'if (within != null && within.isEmpty()) {'),
    ('user-taken', KUBERNETES, 'if (!user.startsWith(SERVICE_ACCOUNT)) {', 'if (user.isEmpty()) {'),
    ('work-not-bounded', KUBERNETES, 'Work.atMost(maxWork)), KubernetesReach', 'Work.unlimited()), KubernetesReach'),
    ('another-format-taken', READER, 'return read(body, REACH_FORMAT,', 'return read(body, FORMAT,'),
    ('other-fields-taken', READER, 'Set.of("format", "domain", "source", "subject", "within")', 'Set.of("format", "domain", "source", "subject", "within", "request", "hypotheses", "evaluatedAt")'),
    ('work-limit-as-complete', QUESTION, 'return !reach.notEvaluated().count().isEmpty();', 'return reach.why().isEmpty();'),
    ('list-too-long-without-a-way-out', SERVICE, 'case "reach-max-lines", "reach-max-values" ->', 'case "" ->'),
]]
