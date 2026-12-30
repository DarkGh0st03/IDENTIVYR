"""FR-048 and FR-049: deliberate faults in the API of what a role and a principal reach, and of chains of steps, for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py apps/core-app tools/mutation/fr_048_049_api.py --workers 2

Needs Docker, and the test classes of core-app as mutate_module.py says. The faults of the lists themselves are in fr_049_postgresql.py,
fr_049_directory.py and fr_048_steps.py; those of the list of a Kubernetes account through this API in fr_049_reach_api.py.
"""
FAST = ['io.identivyr.app.core.access.QuestionReaderTest', 'io.identivyr.app.core.access.AccessDocumentsTest',
        'io.identivyr.app.core.access.ListAnswerDocumentsTest']
SLOW = ['io.identivyr.app.core.projection.ReachAndStepsApiIT', 'io.identivyr.app.core.projection.AccessApiIT', 'io.identivyr.app.core.api.ApiRoutesIT']

DOCUMENTS, READER, SERVICE = 'AccessDocuments.java', 'QuestionReader.java', 'AccessEvaluationService.java'
KUBERNETES, POSTGRESQL, DIRECTORY = 'KubernetesDomain.java', 'PostgresqlDomain.java', 'DirectoryDomain.java'
ROLE, MEMBERSHIP, CHAINS = 'RoleReachAnswer.java', 'MembershipReachAnswer.java', 'StepChainsAnswer.java'
API, SECURITY, ROUTES = 'AccessController.java', 'AdminApiSecurityConfiguration.java', 'AdminRoutes.java'
# The rule of every route is made in one loop from AdminRoutes (ADR-062).
RULE = 'if (route.need() == AdminRoutes.Need.ACT) {'
MATCHERS = 'auth.requestMatchers(route.method(), route.path())'

FAULTS = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Who may ask, and what is recorded.
    ('any-signed-in-user', SECURITY, RULE, 'if (route.path().endsWith("/step-chains")) { requests.authenticated(); } else ' + RULE),
    ('any-method', SECURITY, MATCHERS, 'route.path().endsWith("/step-chains") ? auth.requestMatchers(route.path()) : ' + MATCHERS),
    ('not-released', ROUTES, '            post(AccessController.STEP_CHAINS_PATH, Need.READ),\n', ''),
    ('event-of-another-question', API, 'answer(token, request, STEPS_EVENT,', 'answer(token, request, REACH_EVENT,'),
    ('time-of-another-question', SERVICE, 'timed(stepsEvaluations, question', 'timed(reachEvaluations, question'),
    ('ended-by-the-work-as-incomplete', SERVICE, 'answer.workLimit() ? WORK_LIMIT : answer.complete()', 'answer.complete()'),
    ('incomplete-as-complete-in-the-metric', SERVICE, 'answer.complete() ? COMPLETE : NOT_COMPLETE', 'COMPLETE'),
    ('steps-too-long-without-advice', SERVICE, '                case "steps-max-lines" -> "the list is longer than one answer may be, and there is no narrower question";\n', ''),
    # The question.
    ('unknown-field-of-steps-ignored', READER, 'Set.of("format", "domain", "source", "subject"), AccessDomain::readSteps', 'Set.of("format", "domain", "source", "subject", "within", "maxLength"), AccessDomain::readSteps'),
    ('person-has-groups', DIRECTORY, '''        if ("person".equals(kind)) {
            throw AccessRefusal.question("person-not-supported", "a list is about''', '''        if (false) {
            throw AccessRefusal.question("person-not-supported", "a list is about'''),
    ('contact-has-groups', DIRECTORY, 'if (type != null && ACCOUNT_TYPES.contains(type) && !REACH_TYPES.contains(type)) {', 'if (false) {'),
    ('within-of-a-directory-ignored', DIRECTORY, 'if (QuestionReader.text(question, "within") != null) {', 'if (false) {'),
    ('directory-steps-without-a-list', DIRECTORY, '"whom an account could become is not evaluated in a directory: nobody looks for " + NOT_SOUGHT', '"not evaluated"'),
    ('boundary-of-a-role-not-read', POSTGRESQL, 'if (within != null && !PostgresqlReach.isBoundary(within)) {', 'if (false) {'),
    ('boundary-of-a-role-forgotten', POSTGRESQL, 'reach.of(who, within, ', 'reach.of(who, null, '),
    ('public-is-a-role', POSTGRESQL, 'if (who == null || !PostgresqlReach.supports(who)) {', 'if (who == null) {'),
    # Work that a caller limits must reach the search.
    ('work-of-a-role-unbounded', POSTGRESQL, 'loaded.context(), Work.atMost(maxWork)),\n                    PostgresqlReach.provenance', 'loaded.context(), Work.atMost(Long.MAX_VALUE)),\n                    PostgresqlReach.provenance'),
    ('work-of-a-principal-unbounded', DIRECTORY, 'loaded.context(), Work.atMost(maxWork)),\n                    DirectoryReach', 'loaded.context(), Work.atMost(Long.MAX_VALUE)),\n                    DirectoryReach'),
    ('work-of-role-chains-unbounded', POSTGRESQL, 'chains.of(who, facts(loaded, source), Work.atMost(maxWork))', 'chains.of(who, facts(loaded, source), Work.atMost(Long.MAX_VALUE))'),
    ('work-of-account-chains-unbounded', KUBERNETES, 'loaded.context(), Work.atMost(maxWork)), KubernetesStepChains', 'loaded.context(), Work.atMost(Long.MAX_VALUE)), KubernetesStepChains'),
    # What the capabilities say.
    ('role-list-not-announced', POSTGRESQL, '    public boolean answersRoleReach() {\n        return true;', '    public boolean answersRoleReach() {\n        return false;'),
    ('principal-list-not-announced', DIRECTORY, '    public boolean answersMembershipReach() {\n        return true;', '    public boolean answersMembershipReach() {\n        return false;'),
    ('role-chains-not-announced', POSTGRESQL, '    public boolean answersSteps() {\n        return true;', '    public boolean answersSteps() {\n        return false;'),
    ('account-chains-not-announced', KUBERNETES, '    public boolean answersSteps() {\n        return true;', '    public boolean answersSteps() {\n        return false;'),
    ('bounds-swapped', DOCUMENTS, '"maxLines", PostgresqlReach.MAX_LINES, "maxValues", PostgresqlReach.MAX_VALUES', '"maxLines", PostgresqlReach.MAX_VALUES, "maxValues", PostgresqlReach.MAX_LINES'),
    # The list of a role.
    ('role-incomplete-in-silence', ROLE, 'out.put("complete", reach.complete());', 'out.put("complete", true);'),
    ('role-why-left-out', ROLE, 'out.put("why", AccessDocuments.reasons(reach.why()));', 'out.put("why", java.util.List.of());'),
    ('role-always-observed', ROLE, 'out.put("subjectObserved", reach.observed());', 'out.put("subjectObserved", true);'),
    ('role-superuser-in-silence', ROLE, 'out.put("superuser", reach.superuser());', 'out.put("superuser", false);'),
    ('role-everywhere-left-out', ROLE, 'reach.everywhere().stream().map(RoleReachAnswer::everywhere).toList()', 'java.util.List.of()'),
    ('role-doubtful-rule-as-certain', ROLE, 'e.doubt() == null ? "CONFIRMED" : "UNKNOWN"', '"CONFIRMED"'),
    ('role-rule-on-uncertain-objects', ROLE, 'count.put("uncertain", p.getValue().uncertain());', 'count.put("uncertain", 0);'),
    ('role-contemporary-and-all-swapped', ROLE, 'count.put("contemporary", p.getValue().contemporary());', 'count.put("contemporary", p.getValue().objects());'),
    ('role-held-otherwise-left-out', ROLE, 'count.put("otherwise", p.getValue().otherwise());', 'count.put("otherwise", 0);'),
    ('role-unreadable-objects-in-silence', ROLE, 'out.put("unreadable", r.unreadable());', 'out.put("unreadable", 0);'),
    ('role-objects-not-examined-in-silence', ROLE, 'out.put("notEvaluated", r.notEvaluated());', 'out.put("notEvaluated", 0);'),
    ('role-listed-as-all', ROLE, 'out.put("listed", r.listed());', 'out.put("listed", r.objects());'),
    ('role-doubts-of-the-rest-left-out', ROLE, 'doubt.put("privileges", d.privileges());', 'doubt.put("privileges", java.util.List.of());'),
    ('role-column-as-its-relation', ROLE, 'l.column() == 0 ? null : l.column()', 'null'),
    ('role-owner-left-out', ROLE, 'if (l.owner() == null) {', 'if (true) {'),
    ('role-doubtful-owner-as-certain', ROLE, 'l.owner().doubt() == null ? null : AccessDocuments.reason(l.owner().doubt())', 'null'),
    ('role-basis-left-out', ROLE, 'out.put("grant", h.grant() == null ? null : AccessDocuments.ref(h.grant()));', 'out.put("grant", null);'),
    ('role-ways-left-out', ROLE, 'out.put("through", h.through().stream().map(AccessDocuments::ref).toList());', 'out.put("through", java.util.List.of());'),
    ('role-other-roles-left-out', ROLE, 'reach.otherRoles().stream().map(', 'reach.otherRoles().stream().limit(0).map('),
    ('role-limits-of-the-question', ROLE, 'PostgresqlDomain.REACH_LIMITS', 'PostgresqlDomain.STEPS_LIMITS'),
    ('role-columns-of-sequences-in-silence', POSTGRESQL, 'the columns of a sequence are not observed', 'the columns of a sequence are observed'),
    # The groups of a principal.
    ('principal-complete', MEMBERSHIP, 'out.put("complete", complete());', 'out.put("complete", true);'),
    ('principal-complete-in-the-metric', MEMBERSHIP, '    public boolean complete() {\n        return false;', '    public boolean complete() {\n        return true;'),
    ('principal-always-observed', MEMBERSHIP, 'out.put("subjectObserved", reach.observed());', 'out.put("subjectObserved", true);'),
    ('principal-elsewhere-left-out', MEMBERSHIP, '        out.put("elsewhere", "not-observed");\n', ''),
    ('principal-undecided-in-silence', MEMBERSHIP, 'groups.put("undecided", reach.undecided());', 'groups.put("undecided", 0);'),
    ('principal-undecided-names-left-out', MEMBERSHIP, 'reach.undecidedGroups().stream().map(AccessDocuments::ref).toList()', 'java.util.List.of()'),
    ('principal-causes-left-out', MEMBERSHIP, 'reach.causes().stream().map(', 'reach.causes().stream().limit(0).map('),
    ('principal-only-counted-in-silence', MEMBERSHIP, 'reach.undecided() > reach.undecidedGroups().size()', 'false'),
    ('principal-way-left-out', MEMBERSHIP, 'l.through().stream().map(AccessDocuments::ref).toList()', 'java.util.List.of()'),
    ('unknown-as-confirmed', DOCUMENTS, 'confirmed ? "CONFIRMED" : "UNKNOWN"', '"CONFIRMED"'),
    ('currency-left-out', DOCUMENTS, 'out.put("currency", currency == null ? null : currency.name());', 'out.put("currency", null);'),
    # The chains.
    ('chain-as-certain', CHAINS, 'out.put("outcome", "POTENTIAL");', 'out.put("outcome", "CONFIRMED");'),
    ('chain-origin-one-too-far', CHAINS, 'before < 0 ? null : before)', 'before < 0 ? null : before + 1)'),
    ('chain-origin-of-the-subject', CHAINS, 'before < 0 ? null : before)', 'before)'),
    ('chain-length-left-out', CHAINS, 'out.put("length", length);', 'out.put("length", 1);'),
    ('chain-open-conditions-left-out', CHAINS, 'line.put("residualConditions", AccessDocuments.conditions(open));', 'line.put("residualConditions", List.of());'),
    ('chain-path-left-out', CHAINS, 'line.put("path", enabling.stream().map(AccessDocuments::step).toList());', 'line.put("path", List.of());'),
    ('chain-incomplete-in-silence', CHAINS, 'out.put("complete", complete);', 'out.put("complete", true);'),
    ('chain-why-left-out', CHAINS, 'out.put("why", AccessDocuments.reasons(why));', 'out.put("why", List.of());'),
    ('chain-not-sought-left-out', CHAINS, 'out.put("notSought", notSought);', 'out.put("notSought", List.of());'),
    ('chain-always-observed', CHAINS, 'out.put("subjectObserved", observed);', 'out.put("subjectObserved", true);'),
    ('chain-account-not-observed-in-silence', CHAINS, 'line.put("observed", l.observed());', 'line.put("observed", true);'),
    ('chain-only-named-in-silence', CHAINS, 'line.put("onlyNamed", l.onlyNamed());', 'line.put("onlyNamed", 0);'),
    ('chain-gaps-left-out', CHAINS, 'line.put("gaps", AccessDocuments.reasons(l.gaps()));', 'line.put("gaps", List.of());'),
    ('chain-undecided-accounts-left-out', CHAINS, 'chains.undecided().stream().map(d -> {\n                Map<String, Object> doubt = new LinkedHashMap<>();\n                doubt.put("step", d.step());\n                doubt.put("namespace"', 'chains.undecided().stream().limit(0).map(d -> {\n                Map<String, Object> doubt = new LinkedHashMap<>();\n                doubt.put("step", d.step());\n                doubt.put("namespace"'),
    ('chain-undecided-roles-left-out', CHAINS, 'chains.undecided().stream().map(d -> {\n                Map<String, Object> doubt = new LinkedHashMap<>();\n                doubt.put("step", d.step());\n                doubt.put("role"', 'chains.undecided().stream().limit(0).map(d -> {\n                Map<String, Object> doubt = new LinkedHashMap<>();\n                doubt.put("step", d.step());\n                doubt.put("role"'),
    ('chain-reaches-a-superuser-in-silence', CHAINS, 'out.put("reachesSuperuser", chains.reachesSuperuser());', 'out.put("reachesSuperuser", false);'),
    ('chain-superuser-of-a-line-in-silence', CHAINS, 'line.put("superuser", l.superuser());', 'line.put("superuser", false);'),
    ('chain-of-the-session-left-out', CHAINS, 'out.put("ofTheSession", PostgresqlStepChains.OF_THE_SESSION);', 'out.put("ofTheSession", List.of());'),
    ('chain-login-left-out', CHAINS, 'out.put("canLogin", chains.canLogin());', 'out.put("canLogin", true);'),
]]
