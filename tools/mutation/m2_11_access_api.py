"""M2-11: deliberate faults in the access read API, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/m2_11_access_api.py 3 -pl apps/core-app -am verify \
      -Dtest='QuestionReaderTest,AccessDocumentsTest,AccessDefectTest,SourceLoaderTest' '-Dit.test=AccessApiIT,ForwardWorkLimitIT'

Needs Docker: most of them are found through HTTP and the real database.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/'
API, SERVICE, READER = C + 'api/AccessController.java', C + 'access/AccessEvaluationService.java', C + 'access/QuestionReader.java'
DOCUMENTS, KUBERNETES = C + 'access/AccessDocuments.java', C + 'access/KubernetesDomain.java'
POSTGRESQL, DIRECTORY = C + 'access/PostgresqlDomain.java', C + 'access/DirectoryDomain.java'
QUESTION = C + 'access/AccessQuestion.java'
A = 'modules/access/src/main/java/io/identivyr/access/'
K_STEPS, P_STEPS = A + 'kubernetes/potential/KubernetesPotentialEvaluator.java', A + 'postgresql/potential/PostgresqlPotentialEvaluator.java'
SECURITY = C + 'security/AdminApiSecurityConfiguration.java'
ROLE = ('HttpMethod.POST, AccessController.EVALUATIONS_PATH,\n                                '
        'AccessController.INVERSE_EVALUATIONS_PATH)\n                                '
        '.hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)')

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Who may ask
    ('role-not-required', SECURITY, ROLE, ROLE.replace('.hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)', '.authenticated()')),
    ('capabilities-without-role', SECURITY, 'AccessController.CAPABILITIES_PATH)\n                                .hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)',
     'AccessController.CAPABILITIES_PATH)\n                                .authenticated()'),
    ('any-method', SECURITY, 'HttpMethod.POST, AccessController.EVALUATIONS_PATH', 'AccessController.EVALUATIONS_PATH'),
    # Potential access: the API with it, each step, and what must not change
    ('direct-outcome-left-out', DOCUMENTS, '                out.put("directAccess", direct(answer.direct()));\n', ''),
    ('direct-outcome-always-denied', DOCUMENTS, 'out.put("outcome", r.outcome().name());\n        standing(out, r);\n        out.put("evaluator"',
     'out.put("outcome", "DENIED");\n        standing(out, r);\n        out.put("evaluator"'),
    ('direct-reasons-of-the-step', DOCUMENTS, 'direct(answer.direct())', 'direct(new AccessResult.Unknown(r.query(), r.layer(), r.reasons(), java.util.Set.of(), r.provenance()))'),
    ('direct-not-required', QUESTION, 'if ((result.outcome() == Outcome.POTENTIAL) != (direct != null))', 'if (result.outcome() != Outcome.POTENTIAL && direct != null)'),
    ('direct-may-be-confirmed', QUESTION, 'direct.outcome() != Outcome.DENIED && direct.outcome() != Outcome.UNKNOWN || ', ''),
    ('k8s-no-steps', KUBERNETES, '                    evaluator, KubernetesPotentialEvaluator.provenance(loaded.context(), source, groups),\n',
     '                    direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups),\n'),
    ('pg-no-steps', POSTGRESQL, '                    evaluator, PostgresqlPotentialEvaluator.provenance(loaded.context(), source),\n',
     '                    direct, PostgresqlEvaluator.provenance(loaded.context(), source),\n'),
    ('k8s-inverse-limits-of-forward', KUBERNETES, 'AccessDomain.withoutSteps(AccessReport.LIMITS)', 'AccessDomain.withoutSteps(LIMITS)'),
    ('pg-steps-misnamed', POSTGRESQL, 'List.of("set-role", "admin-self-grant")', 'List.of("set-role")'),
    ('step-create-pod-as', K_STEPS, '                step(CREATE_POD_AS, pods, account, access);\n', ''),
    ('step-impersonate', K_STEPS, '                step(IMPERSONATE, as, account, access);\n', ''),
    ('step-set-role', P_STEPS, 's.kind() != Kind.SET_ROLE || switchCounts()', 's.kind() != Kind.SET_ROLE'),
    ('step-admin-self-grant', P_STEPS, 's.kind() != Kind.SET_ROLE || switchCounts()', 's.kind() == Kind.SET_ROLE && switchCounts()'),
    ('k8s-undecided-is-potential', K_STEPS, 'if (ability instanceof Confirmed can && access instanceof Confirmed has) {',
     'if (ability.outcome() == Outcome.UNKNOWN && access instanceof Confirmed h && (Object) h.witness() instanceof Witness w) {\n                found.add(new Potential(query, layer(), w, preconditions(name, account), provenance));\n            }\n            if (ability instanceof Confirmed can && access instanceof Confirmed has) {'),
    ('k8s-unknown-loses-its-reasons', K_STEPS, 'Set<Reason> reasons = new TreeSet<>(u.reasons());', 'Set<Reason> reasons = new TreeSet<>(Set.of(Reason.of("no-reason")));'),
    ('pg-denied-loses-its-reasons', P_STEPS, 'Set<Reason> limits = new TreeSet<>(d.limits());', 'Set<Reason> limits = new TreeSet<>();'),
    ('direct-without-the-declared-groups', KUBERNETES, 'direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups), work);',
     'direct, KubernetesRbacEvaluator.provenance(loaded.context(), source, Optional.empty()), work);'),
    ('direct-digest-of-the-step', DOCUMENTS, '"directAccess", direct(answer.direct()));',
     '"directAccess", new LinkedHashMap<>(direct(answer.direct())) {{ put("contentDigest", r.contentDigest()); }});'),
    ('direct-evaluator-of-the-step', DOCUMENTS, '"directAccess", direct(answer.direct()));',
     '"directAccess", new LinkedHashMap<>(direct(answer.direct())) {{ put("evaluator", r.provenance().evaluator()); }});'),
    ('pg-inverse-limits-of-forward', POSTGRESQL, 'withoutSteps(DIRECT_LIMITS)', 'withoutSteps(LIMITS)'),
    ('pg-inverse-silent-about-steps', POSTGRESQL, 'return AccessDomain.withoutSteps(DIRECT_LIMITS);',
     'return Stream.concat(INVERSE_LIMITS.stream(), DIRECT_LIMITS.stream()).toList();'),
    ('work-not-bounded', QUESTION, 'evaluator.apply(loaded, Work.atMost(maxWork))', 'evaluator.apply(loaded, Work.unlimited())'),
    ('work-of-the-service-not-bounded', SERVICE, 'public Answer evaluate(AccessQuestion question, Asker asker) {\n        return evaluate(question, asker, InverseEvaluator.MAX_WORK);',
     'public Answer evaluate(AccessQuestion question, Asker asker) {\n        return evaluate(question, asker, Long.MAX_VALUE);'),
    ('work-of-each-evaluation', QUESTION, 'direct.evaluate(query, facts, ofDirect, work)', 'direct.evaluate(query, facts, ofDirect)'),
    ('work-spent-is-a-defect', SERVICE, 'catch (Work.ExhaustedException e)', 'catch (java.util.concurrent.CompletionException e)'),
    # One at a time
    ('place-not-released', SERVICE, '            turns.leave();\n', ''),
    ('no-limit', SERVICE, 'if (!entered)', 'if (!entered && turns == null)'),
    ('retry-after-missing', API, 'if (e.kind() == Kind.BUSY)', 'if (e.kind() == null)'),
    # Refusals are not answers
    ('not-loadable-is-a-defect', SERVICE, 'ProjectionUnavailableException | PagingContractException e', 'PagingContractException e'),
    ('other-connector-type', SERVICE, 'if (type != null && !type.equals(question.connectorType()))', 'if (type == null && question == null)'),
    ('bound-is-a-server-error', API, 'case QUESTION, BOUND -> HttpStatus.UNPROCESSABLE_CONTENT;',
     'case QUESTION -> HttpStatus.UNPROCESSABLE_CONTENT;\n            case BOUND -> HttpStatus.SERVICE_UNAVAILABLE;'),
    # Reading strictly
    ('unknown-fields-ignored', READER, 'if (!fields.containsAll(object.propertyNames()))', 'if (fields.isEmpty())'),
    ('repeated-fields-allowed', READER, '                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)\n', ''),
    ('trailing-content-allowed', READER, '            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)\n',
     '            .disable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)\n'),
    ('no-size-limit', READER, 'if (body.length > MAX_BYTES)', 'if (body.length < 0)'),
    ('control-characters-allowed', READER, ' || s.chars().anyMatch(Character::isISOControl)', ''),
    ('invalid-unicode-allowed', READER, '\n                || !StandardCharsets.UTF_8.newEncoder().canEncode(s)', ''),
    ('question-in-url', API, 'if (request.getQueryString() != null)', 'if (request.getMethod() == null)'),
    ('any-media-type', API, 'if (!json(request.getContentType()))', 'if (request.getMethod() == null)'),
    ('person-as-user', KUBERNETES, 'if (!"user".equals(kind))', 'if (kind == null)'),
    ('no-groups-is-not-declared', KUBERNETES, 'Optional.ofNullable(declared)', 'Optional.ofNullable(declared).filter(g -> !g.isEmpty())'),
    # The answer
    ('currency-lost', DOCUMENTS, 'r.currency().map(Enum::name).orElse(null)', '"CONTEMPORARY"'),
    ('definitive-from-outcome', DOCUMENTS, 'out.put("definitive", r.definitive());', 'out.put("definitive", r instanceof Confirmed || r instanceof Denied);'),
    ('reasons-lost', DOCUMENTS, 'out.put("reasons", r.reasons().stream()', 'out.put("reasons", r.reasons().stream().limit(0)'),
    ('digests-swapped', DOCUMENTS, 'digests.put("semantic", r.semanticDigest());', 'digests.put("semantic", r.contentDigest());'),
    # PostgreSQL
    ('pg-request-checked-late', POSTGRESQL, '            PostgresqlRequest.of(query);\n', ''),
    ('pg-hypotheses-ignored', POSTGRESQL, 'if (hypotheses != null && !hypotheses.isEmpty())', 'if (hypotheses != null && hypotheses.isNull())'),
    ('pg-other-subject', POSTGRESQL, 'if (!"role".equals(kind))', 'if (kind == null)'),
    ('pg-privilege-untold', POSTGRESQL, 'List.of("CREATE", "CONNECT", "TEMPORARY")', 'List.of("CREATE", "CONNECT")'),
    ('pg-of-another-connector', POSTGRESQL, 'return "postgresql";', 'return "kubernetes";'),
    # A defect is not a bad question, and a refusal repeats nothing (review of PR 70)
    ('defect-is-a-bad-question', SERVICE, '        } catch (CapacityExhaustedException e) {', '        } catch (IllegalArgumentException e) {\n            throw AccessRefusal.question("invalid-question", e.getMessage());\n        } catch (CapacityExhaustedException e) {'),
    ('service-account-checked-late', KUBERNETES, 'if (user != null && user.startsWith(SERVICE_ACCOUNT)', 'if (user == null && SERVICE_ACCOUNT.isEmpty()'),
    ('pg-type-repeated', POSTGRESQL, 'if (request.get("type") == null || !PRIVILEGES.containsKey((String) request.get("type")))', 'if (request.get("type") == null)'),
    # Active Directory and people
    ('person-link-not-current', DIRECTORY, 'if (!only.association().definitiveCurrent())', 'if (only.association().outcome() == null)'),
    ('person-first-of-several', DIRECTORY, 'if (linked.size() > 1)', 'if (linked.size() > 9)'),
    ('person-claimants-not-counted', DIRECTORY, 'anyMatch(c -> c.identityId().equals(identity))', 'anyMatch(c -> false)'),
    ('person-of-any-source', DIRECTORY, '.filter(p -> p.ref().source().equals(source))', ''),
    ('person-unknown-untold', DIRECTORY, 'noneMatch(i -> i.identityId().equals(identity))', 'noneMatch(i -> true)'),
    ('person-id-unchecked', DIRECTORY, 'if (!IdentityId.isWellFormed(identity))', 'if (identity == null)'),
    ('person-account-untold', DOCUMENTS, 'if (answer.person() != null)', 'if (answer.person() == null && question == null)'),
    ('ad-any-action', DIRECTORY, '!DirectoryMembershipEvaluator.MEMBER.name().equals(QuestionReader.text(asked, "action"))', 'QuestionReader.text(asked, "action") == null'),
    ('ad-hypotheses-ignored', DIRECTORY, 'if (hypotheses != null && !hypotheses.isEmpty())', 'if (hypotheses != null && hypotheses.isNull())'),
    ('ad-not-configured-is-invalid', DIRECTORY, 'if (state.configuredBoundary().isEmpty())', 'if (state == null)'),
    ('identity-place-ignored', SERVICE, 'identities.withCapacity(() -> loader.load(List.of(question.source()), session -> people.set(identities.evaluate(session))))', 'loader.load(List.of(question.source()), session -> people.set(identities.evaluate(session)))'),
    ('identity-bound-is-unavailable', SERVICE, 'if (e.boundExceeded())', 'if (!e.boundExceeded())'),
    # Inverse questions
    ('inverse-set-untold', DOCUMENTS, 'set.put("enumerable", a.enumerable());', 'set.put("enumerable", true);'),
    ('inverse-unknown-dropped', DOCUMENTS, 'a.unknown().stream().map(AccessDocuments::line).toList()', 'List.of()'),
    ('inverse-denied-wrong', DOCUMENTS, 'counts.put("DENIED", a.denied());', 'counts.put("DENIED", 0);'),
    ('inverse-not-evaluated-dropped', DOCUMENTS, 'a.notEvaluated().stream().map(AccessDocuments::ref).toList()', 'List.of()'),
    ('inverse-not-evaluated-is-denied', DOCUMENTS, 'counts.put("NOT_EVALUATED", a.notEvaluated().size());', 'counts.put("NOT_EVALUATED", 0);'),
    ('inverse-outside-the-place', SERVICE, 'T answer = inPlace(turns.enter(asker), work);', 'T answer = question instanceof InverseQuestion ? work.get() : inPlace(turns.enter(asker), work);'),
    ('inverse-measured-as-forward', SERVICE, 'return timed(inverseEvaluations, question,', 'return timed(evaluations, question,'),
    ('work-limit-not-measured', SERVICE, '!subjects.notEvaluated().isEmpty() ? WORK_LIMIT : ', ''),
    ('inverse-with-a-subject', READER, 'INVERSE_FORMAT, Set.of("format", "domain", "source", "request")', 'INVERSE_FORMAT, Set.of("format", "domain", "source", "request", "subject", "hypotheses")'),
    ('inverse-event-of-forward', API, 'INVERSE_EVENT = "admin.access.inverse.evaluated"', 'INVERSE_EVENT = "admin.access.evaluated"'),
    ('inverse-not-released', SECURITY, 'AccessController.EVALUATIONS_PATH,\n                                AccessController.INVERSE_EVALUATIONS_PATH)', 'AccessController.EVALUATIONS_PATH)'),
    # Audit and logs
    ('outcome-in-audit', API, '.put("result", "answered")', '.put("result", "answered").put("outcome", String.valueOf(answer.body().get("outcome")))'),
    ('unknown-source-in-audit', API, 'question != null && e.sourceKnown()', 'question != null'),
    ('answer-although-not-audited', API, '            audit.recordSuccess(token, event', '            audit.recordFailure(token, event'),
    ('message-in-log', API, 'e.getClass().getName(), e.getStack', 'e.toString(), e.getStack'),
]]
