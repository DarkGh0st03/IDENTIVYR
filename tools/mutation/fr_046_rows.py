"""FR-046: deliberate faults in the questions about the rows of a PostgreSQL relation, between the evaluators of M2-7 and HTTP. For mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/fr_046_rows.py 3 -pl apps/core-app -am verify \
      -Dtest='RowAccessTest,QuestionReaderTest,AccessDocumentsTest' '-Dit.test=RowAccessApiIT' -Dsurefire.failIfNoSpecifiedTests=false \
      -Dfailsafe.failIfNoSpecifiedTests=false

Needs Docker. The faults inside the evaluators are those of infra/postgresql-lab/privileges/mutations.py.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/access/'
DOMAIN, ANSWER, DOCUMENTS = C + 'PostgresqlRowsDomain.java', C + 'RowAnswer.java', C + 'AccessDocuments.java'
CONFIGURATION = C + 'AccessApiConfiguration.java'
ROWS = 'modules/access/src/main/java/io/identivyr/access/postgresql/RowAccess.java'
SCHEMA = 'apps/core-app/src/main/resources/schemas/row-access-evaluation-1.schema.json'
CALL = 'loaded.context(), login, work)'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # The assumption about the login
    ('assumption-ignored', DOMAIN, CALL, 'loaded.context(), null, work)'),
    ('assumption-made-up', DOMAIN, CALL, 'loaded.context(), login == null ? LoginAssumption.WITHOUT_PASSWORD : login, work)'),
    ('assumptions-swapped', DOMAIN, CALL, 'loaded.context(), login == LoginAssumption.PASSWORD ? LoginAssumption.WITHOUT_PASSWORD : login, work)'),
    ('assumption-untold', DOMAIN, 'supposed.put("login", login == null ? null : login.value());', 'supposed.put("login", null);'),
    ('assumption-unknown-is-none', DOMAIN, '.orElseThrow(() -> AccessRefusal.question("invalid-question", "what is supposed about the login is one of " + String.join(", ", LOGINS)))', '.orElse(null)'),
    ('hypotheses-not-checked', DOMAIN, '        QuestionReader.only(hypotheses, "the hypotheses", Set.of("login"));\n', ''),
    # The question
    ('always-read', DOMAIN, 'new Action((String) request.get("command"))', 'new Action("READ_ROWS")'),
    ('update-and-delete-swapped', DOMAIN, 'new Action((String) request.get("command"))',
     'new Action(request.get("command").equals("UPDATE_ROWS") ? "DELETE_ROWS" : request.get("command").equals("DELETE_ROWS") ? "UPDATE_ROWS" : (String) request.get("command"))'),
    ('command-not-checked', DOMAIN, 'if (!COMMANDS.contains((String) request.get("command")))', 'if (request.get("command") == null)'),
    ('type-not-checked', DOMAIN, 'if (!RELATION.equals(request.get("type")))', 'if (request.get("type") == null)'),
    ('request-fields-not-checked', DOMAIN, '        QuestionReader.only(asked, "a request", Set.of("command", "type", "nativeId"));\n', ''),
    ('checked-late', DOMAIN, '            RowRequest.of(query);\n', ''),
    ('refusal-repeats-the-command', DOMAIN, '"the command is one of "', 'request.get("command") + " is not one of "'),
    ('inverse-as-a-privilege', DOMAIN, 'throw AccessRefusal.question("inverse-not-supported", ', 'throw AccessRefusal.question("invalid-question", '),
    # The answer
    ('layers-swapped', DOCUMENTS, 'layers.put("rowSecurity", finding(new LinkedHashMap<>(), all.l2()));\n        layers.put("login", finding(new LinkedHashMap<>(), all.l3()));',
     'layers.put("rowSecurity", finding(new LinkedHashMap<>(), all.l3()));\n        layers.put("login", finding(new LinkedHashMap<>(), all.l2()));'),
    ('first-layer-twice', DOCUMENTS, 'layers.put("rowSecurity", finding(new LinkedHashMap<>(), all.l2()));', 'layers.put("rowSecurity", finding(new LinkedHashMap<>(), all.l1()));'),
    ('outcome-of-the-privileges', DOCUMENTS, 'out.put("outcome", all.outcome().name());', 'out.put("outcome", all.l1().outcome().name());'),
    ('currency-of-a-layer', DOCUMENTS, 'all.currency().map(Enum::name).orElse(null)', 'all.l2().currency().map(Enum::name).orElse(null)'),
    ('condition-untold', DOCUMENTS, 'List.copyOf(all.conditionalOn())', 'List.of()'),
    ('definitive-when-decided', DOCUMENTS, 'out.put("definitive", all.definitive());', 'out.put("definitive", all.outcome() != AccessResult.Outcome.UNKNOWN);'),
    ('causes-untold', DOCUMENTS, 'answer.causes().stream()', 'answer.causes().stream().limit(0)'),
    ('one-cause-untold', DOCUMENTS, 'answer.causes().stream()', 'answer.causes().stream().limit(1)'),
    ('privilege-on-the-relation', DOCUMENTS, 'ref(p.query().resource().ref())', 'ref(all.l1().query().resource().ref())'),
    ('privileges-reversed', DOCUMENTS, 'answer.rows().privileges().stream()', 'answer.rows().privileges().reversed().stream()'),
    ('privilege-of-the-layer', DOCUMENTS, 'return finding(one, p);', 'return finding(one, all.l1());'),
    ('causes-of-the-evaluator', ANSWER, '        rows.privileges().stream().filter(RowAnswer::perhapsOnColumns).forEach(p -> causes.remove(new Reason("privilege-not-held", p.query().action().name())));\n', ''),
    ('causes-only-by-layer', ANSWER, 'rows.privileges().stream().filter(RowAnswer::perhapsOnColumns)',
     'rows.privileges().stream().filter(p -> rows.layers().l1().outcome() != Outcome.DENIED)'),
    ('no-cause-is-an-answer', ANSWER, 'if (causes.isEmpty() == (rows.outcome() == Outcome.DENIED))', 'if (causes.isEmpty() && rows == null)'),
    ('time-of-the-answer', ANSWER, 'rows.layers().l1().provenance().evaluatedAt()', 'Instant.EPOCH'),
    # What is said beside it
    ('settings-limit-untold', DOMAIN, '"recovery: where there is one of these, CONFIRMED can be wrong",', '"recovery",'),
    ('limits-untold', DOCUMENTS, '        out.put("digests", Map.of("question", question.digest()));\n        out.put("limits", question.domain().limits());\n        return out;\n    }\n\n    /** One result',
     '        out.put("digests", Map.of("question", question.digest()));\n        out.put("limits", PostgresqlDomain.LIMITS);\n        return out;\n    }\n\n    /** One result'),
    ('potential-offered', DOMAIN, 'List.of("CONFIRMED", "DENIED", "UNKNOWN")', 'List.of("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN")'),
    ('assumptions-of-the-server-untold', DOMAIN, 'new TreeMap<>(RowAccess.DOMAIN)', 'new TreeMap<String, String>()'),
    ('not-offered', CONFIGURATION, 'new DirectoryDomain(),\n            new PostgresqlRowsDomain());', 'new DirectoryDomain());'),
    # The work
    ('work-not-bounded', DOMAIN, CALL, 'loaded.context(), login)'),
    ('work-of-row-security-not-counted', ROWS, 'l2.provenance(context, source, assumption), work);', 'l2.provenance(context, source, assumption));'),
    ('work-of-the-privileges-not-counted', ROWS, 'l1.parts(query, facts, p1, work)', 'l1.parts(query, facts, p1, Work.unlimited())'),
    # The schema
    ('schema-confirmed-without-assumption', SCHEMA, '"login": {\n                  "type": "string"\n                }', '"login": true'),
    ('schema-denied-without-cause', SCHEMA, '"causes": {\n          "minItems": 1\n        }', '"causes": true'),
]]
