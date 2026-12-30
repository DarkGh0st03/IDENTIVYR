"""NFR-018: deliberate differences between the core and its OpenAPI description, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/api_description_core.py 3 -pl apps/core-app -am verify -Dtest=NONE \
      '-Dit.test=ApiRoutesIT,GovernanceApiIT,RemediationApiIT,IdentityApiIT,ObservationIngestIT,AdminApiCompatibilityIT,IdentityHistoryIT,RowAccessApiIT,AccessApiIT,InternalErrorIT' -Dfailsafe.skipAfterFailureCount=1

Needs Docker. A fault of the code that another assertion of these tests notices first says nothing of the description: those are not here.
"""
A = 'apps/core-app/src/main/java/io/identivyr/app/core/'
SESSION, LEDGER, FINDINGS = A + 'api/AdminSessionController.java', A + 'api/LedgerController.java', A + 'api/GovernanceController.java'
CHANGES, READER, IDENTITIES = A + 'api/ObservedChangesController.java', A + 'governance/GovernanceReader.java', A + 'identity/IdentityDocuments.java'
REVIEWS, ERRORS = A + 'remediation/AccessReviewController.java', A + 'api/AdminApiExceptionHandler.java'
API = '../docs/reference/openapi/core.openapi.json'
READ = 'audit.recordSuccess(token, "admin.session.read"'
SUMMARY = '"description": "The counts.", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/IdentitySummary"}}}},\n'
ONLY = '''            "description": "Only this finding.",
            "required": false,
            "schema": {"type": "string", "pattern": "^G03:[0-9a-f]{64}$"}
          },
'''
MORE = '''          {"name": "%s", "in": "query", "description": "More.", "required": false, "schema": {"type": "string"}},
'''
USERNAME = '"username": {"type": ["string", "null"], "description": "Name shown by the identity provider."}'
SUBJECT = '"subject": {"type": "string", "description": "Stable identifier of the caller."}'

SESSION_CLOSED = '"authenticatedAt", "expiresAt"],\n        "additionalProperties": false'
HISTORY, ROWS = A + 'api/IdentityHistoryController.java', A + 'access/PostgresqlRowsDomain.java'
HISTORY_VALUES = '"description": "Verbatim from the source. A field that it does not have is absent. Null if not observed.",\n            "properties": {"employment_status": {"type": "string"}, "hire_date": {"type": "string"}, "termination_date": {"type": "string"}}'
ROW_ANSWER = '{\n            "$ref": "../../../backend/apps/core-app/src/main/resources/schemas/row-access-evaluation-1.schema.json"'
WITNESS = 'platform/test-support/src/main/java/io/identivyr/testsupport/api/ApiWitness.java'
ERROR = '          "500": {"$ref": "#/components/responses/InternalError"},\n'
JSON_ONLY = '          "406": {"$ref": "#/components/responses/NotAcceptable"},\n'
STORE_503 = '          "503": {"description": "The store or the audit ledger is not available. No body."}\n'
STORE = ERROR + STORE_503
REFUSED = SUMMARY + '''          "401": {"$ref": "#/components/responses/Unauthorized"},
          "403": {"$ref": "#/components/responses/Forbidden"},
'''

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # The code changes and the description does not
    ('code-field-added', READER, 'm.put("reopened", r.getBoolean("reopened"));', 'm.put("reopened", r.getBoolean("reopened"));\n        m.put("more", 1);'),
    ('code-field-removed', READER, '        m.put("lastShownAt", time(r, "shown_at"));\n', ''),
    ('code-field-renamed', READER, 'm.put("lastShownAt"', 'm.put("shownAt"'),
    ('code-type-changed', IDENTITIES, 'd.put("objectsScanned", s.objectsScanned());', 'd.put("objectsScanned", "" + s.objectsScanned());'),
    ('code-null-that-is-not-described', READER, 'm.put("openedAt", time(r, "opened_at"));', 'm.put("openedAt", null);'),
    ('code-name-of-a-list-changed', READER, 'm.put("state", open ? "OPEN" : "CLOSED");', 'm.put("state", open ? "ACTIVE" : "CLOSED");'),
    ('code-status-changed', ERRORS, 'HttpStatus.TOO_MANY_REQUESTS', 'HttpStatus.BANDWIDTH_LIMIT_EXCEEDED'),
    ('code-parameter-of-the-findings', FINDINGS, 'int limit = limit(request.getParameter("limit"));\n        // No value',
     'request.getParameter("owner");\n        int limit = limit(request.getParameter("limit"));\n        // No value'),
    ('code-parameter-of-the-changes', CHANGES, 'int limit = limit(request.getParameter("limit"));',
     'request.getParameter("since");\n        int limit = limit(request.getParameter("limit"));'),
    ('code-parameter-of-the-changes-gone', CHANGES, 'limit(request.getParameter("limit"))', 'limit(null)'),
    ('code-parameter-read-by-hand', SESSION, READ, 'request.getParameter("more");\n        ' + READ),
    ('code-parameter-declared', LEDGER, '@RequestParam(required = false) String after',
     '@RequestParam(required = false) String until, @RequestParam(required = false) String after'),
    ('code-limit-raised', CHANGES, 'MAX_LIMIT = 200', 'MAX_LIMIT = 500'),
    ('code-limit-lowered', CHANGES, 'MAX_LIMIT = 200', 'MAX_LIMIT = 150'),
    ('code-route-added', SESSION, '    @GetMapping(PATH)\n',
     '    @GetMapping("/api/v1/admin/more")\n    String more() {\n        return "";\n    }\n\n    @GetMapping(PATH)\n'),
    ('code-field-of-the-services-renamed', REVIEWS, 'String serviceAccountName, List<AccessQuestion> questions)',
     'String serviceAccountName, @com.fasterxml.jackson.annotation.JsonProperty("asked") List<AccessQuestion> questions)'),
    ('code-body-of-the-services-with-a-field-more', REVIEWS, 'if (!node.isObject() || !node.propertyNames().stream().collect(Collectors.toSet()).equals(names))',
     'if (!node.isObject() || !node.propertyNames().stream().collect(Collectors.toSet()).containsAll(names))'),
    # The description changes and the code does not
    ('api-route-removed', API, '    "/api/v1/admin/identity/summary": {', '    "/api/v1/admin/identity/totals": {'),
    ('api-method-changed', API, '"get": {\n        "operationId": "changes"', '"post": {\n        "operationId": "changes"'),
    ('api-parameter-removed', API, '          {\n            "name": "finding",\n            "in": "query",\n' + ONLY, ''),
    ('api-parameter-invented', API, ONLY, ONLY + MORE % 'since'),
    ('api-limit-of-a-parameter', API, ONLY + '''          {
            "name": "limit",
            "in": "query",
            "description": "Entries of a page.",
            "required": false,
            "schema": {"type": "integer", "minimum": 1, "maximum": 200''', ONLY + '''          {
            "name": "limit",
            "in": "query",
            "description": "Entries of a page.",
            "required": false,
            "schema": {"type": "integer", "minimum": 1, "maximum": 250'''),
    ('api-status-missing', API, SUMMARY + '          "401": {"$ref": "#/components/responses/Unauthorized"},\n', SUMMARY),
    ('api-status-invented', API, SUMMARY, SUMMARY + '          "404": {"description": "Nothing."},\n'),
    ('api-field-removed', API, '          ' + SUBJECT + ',\n', ''),
    ('api-field-invented', API, SUBJECT, SUBJECT + ',\n          "more": {"type": "string"}'),
    ('api-field-renamed', API, USERNAME, USERNAME.replace('username', 'userName')),
    ('api-type-changed', API, SUBJECT, SUBJECT.replace('"string"', '"integer"')),
    ('api-null-missing', API, USERNAME, USERNAME.replace('["string", "null"]', '"string"')),
    ('api-null-invented', API, SUBJECT, SUBJECT.replace('"string"', '["string", "null"]')),
    ('api-field-no-longer-required', API, '"required": ["subject", "username", ', '"required": ["subject", '),
    ('api-name-of-a-list-invented', API, '"enum": ["HIGH", "MEDIUM", "LOW"], "description": "Severity of a finding."',
     '"enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"], "description": "Severity of a finding."'),
    ('api-name-of-a-list-missing', API, '"enum": ["HIGH", "MEDIUM", "LOW"], "description": "Severity of a finding."',
     '"enum": ["HIGH", "MEDIUM"], "description": "Severity of a finding."'),
    ('api-field-of-a-request-no-longer-required', API, '"required": ["askedAt", "finishedAt", "answers"]', '"required": ["askedAt", "answers"]'),
    ('api-null-of-a-request-invented', API, '"times": {"type": "integer"', '"times": {"type": ["integer", "null"]'),
    ('api-not-of-openapi', API, '"operationId": "changes",', '"operationId": "changes", "parameter": [],'),
    ('api-object-no-longer-closed', API, SESSION_CLOSED, SESSION_CLOSED.replace('false', 'true')),
    ('api-object-that-does-not-say-if-it-is-closed', API, SESSION_CLOSED, SESSION_CLOSED.replace(',\n        "additionalProperties": false', '')),
    ('api-format-that-the-tests-do-not-know', API, SUBJECT, SUBJECT.replace('"string"', '"string", "format": "email"')),
    # Errors that no controller writes: the answer comes from a second dispatch, in front of the rules for requests from outside
    ('witness-inside-the-answer-to-an-error', WITNESS, 'registration.setOrder(Ordered.HIGHEST_PRECEDENCE);', 'registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);'),
    ('api-unexpected-error-missing', API, STORE, STORE.replace(ERROR, '')),
    ('api-failure-of-the-verifiers-store-missing', API, ERROR + STORE_503, ERROR.rstrip(',\n') + '\n'),
    ('api-only-format-missing', API, REFUSED + JSON_ONLY, REFUSED),
    ('api-only-format-invented', API, '          "204": {"description": "Recorded. The same', JSON_ONLY + '          "204": {"description": "Recorded. The same'),
    # The history of an identity and the rows of a relation
    ('code-field-of-the-history-renamed', HISTORY, 'm.put("observedAt"', 'm.put("seenAt"'),
    ('code-field-of-the-rows-added', ROWS, 'out.put("layers", List.of("L1", "L2", "L3"));', 'out.put("layers", List.of("L1", "L2", "L3"));\n        out.put("more", 1);'),
    ('api-null-of-the-history-missing', API, '"version": {"type": ["integer", "null"], "minimum": 1', '"version": {"type": "integer", "minimum": 1'),
    ('api-value-of-the-history-always-there', API, HISTORY_VALUES, HISTORY_VALUES.replace('"properties"', '"required": ["hire_date"],\n            "properties"', 1)),
    ('api-answer-of-the-rows-missing', API, ROW_ANSWER, '{"type": "integer"'),
    ('api-field-of-a-question-about-rows-no-longer-required', API, '"required": ["command", "type", "nativeId"]', '"required": ["command", "type"]'),
    ('api-bound-of-a-list-of-reach-missing', API, '              "maxValues": {"type": "integer"},\n', ''),
    ('api-field-of-a-question-about-reach-no-longer-required', API, '''every namespace that is read."
              }
            },
            "required": ["format", "domain", "source", "subject"],''', '''every namespace that is read."
              }
            },
            "required": ["format", "domain", "source"],'''),
    ('api-field-of-a-question-about-steps-no-longer-required', API, '''                "required": ["kind", "nativeId"],
                "additionalProperties": false
              }
            },
            "required": ["format", "domain", "source", "subject"],''', '''                "required": ["kind", "nativeId"],
                "additionalProperties": false
              }
            },
            "required": ["format", "domain", "source"],'''),
    ('api-answer-of-steps-is-another', API, 'schemas/access-steps-evaluation-1.schema.json', 'schemas/access-reach-evaluation-1.schema.json'),
    ('api-bound-of-chains-missing', API, '              "maxLength": {"type": "integer"},\n', ''),
    ('api-domain-of-chains-missing', API, '"enum": ["kubernetes-rbac", "postgresql-privileges"]}},\n              "maxLength"', '"enum": ["kubernetes-rbac"]}},\n              "maxLength"'),
    ('api-answer-of-reach-is-another', API, 'schemas/access-reach-evaluation-1.schema.json', 'schemas/access-evaluation-1.schema.json'),
]]
