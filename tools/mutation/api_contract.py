"""NFR-018 and NFR-016: deliberate differences between the code, the pages of the API and M1.5, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/api_contract.py 3 -pl apps/core-app,apps/approval-authority-app -am verify \
      -Dtest=AnswerShapeTest '-Dit.test=ApiRoutesIT,ApprovalRoutesIT,AdminApiCompatibilityIT'

Needs Docker. The rule of compatibility allows an addition, but every answer is also compared with the OpenAPI description:
an addition that is not described there is detected by that comparison alone.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/'
SESSION, LEDGER, IDENTITY = C + 'api/AdminSessionController.java', C + 'api/LedgerController.java', C + 'api/IdentityController.java'
IDENTITIES, PROJECTION = C + 'identity/IdentityDocuments.java', C + 'projection/ProjectionDocuments.java'
RUNS = C + 'api/ObservationRunAdministrationController.java'
CHANNEL = 'apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/channel/ChannelController.java'
PAGE, AUTHORITY = '../docs/api-reference.md', '../docs/approval-authority-addresses.md'
SESSION_ROW = '| `GET /api/v1/admin/session` | | The caller:'
WORK_ROW = '| `GET /service/v1/work` | An executor |'
NEW = '    @org.springframework.web.bind.annotation.GetMapping("%s")\n    String more() {\n        return "";\n    }\n\n'
READ = 'audit.recordSuccess(token, "admin.session.read"'
NEEDED = 'if (request.getParameter("reason") == null) {\n            throw new InvalidRequestException("reason");\n        }\n        '

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # Code and page
    ('page-without-a-route', PAGE, SESSION_ROW, '| The caller:'),
    ('page-with-an-invented-route', PAGE, SESSION_ROW, '| `GET /api/v1/admin/sessions` | | Every session |\n' + SESSION_ROW),
    ('page-with-another-method', PAGE, '| `GET /api/v1/admin/session` |', '| `POST /api/v1/admin/session` |'),
    ('page-without-a-parameter', PAGE, '`after` (sequence, default 0), ', ''),
    ('page-with-an-invented-parameter', PAGE, '| `GET /api/v1/admin/identity/summary` | |', '| `GET /api/v1/admin/identity/summary` | `at` |'),
    ('post-with-a-parameter-not-in-the-page', RUNS, 'abandon(@PathVariable String run, ',
     'abandon(@PathVariable String run, @org.springframework.web.bind.annotation.RequestParam(required = false) String reason, '),
    ('code-with-a-new-route', SESSION, '    @GetMapping(PATH)\n', NEW % '/api/v1/admin/more' + '    @GetMapping(PATH)\n'),
    ('code-with-a-controller-that-is-off', SESSION, '@RestController\n',
     '@RestController\n' '@org.springframework.boot.autoconfigure.condition.ConditionalOnProperty("identivyr.not-set")\n'),
    ('authority-page-without-a-route', AUTHORITY, WORK_ROW, '| An executor |'),
    ('authority-page-with-an-invented-route', AUTHORITY, WORK_ROW, '| `GET /service/v1/grants` | An executor | Every grant |\n' + WORK_ROW),
    ('authority-code-with-a-new-route', CHANNEL, '    @GetMapping(WORK)\n', NEW % '/service/v1/more' + '    @GetMapping(WORK)\n'),
    # Today and M1.5
    ('route-moved', IDENTITY, '"/api/v1/admin/identity/summary"', '"/api/v1/admin/identity/overview"'),
    ('field-removed', IDENTITIES, '        m.put("employment", i.employment());\n', ''),
    ('field-renamed', PROJECTION, 'm.put("idleLimit"', 'm.put("limit"'),
    ('field-of-a-record-removed', LEDGER, '            String verifiedAt,\n            long eventCount,',
     '            @com.fasterxml.jackson.annotation.JsonIgnore String verifiedAt,\n            long eventCount,'),
    ('field-only-with-a-value', IDENTITIES, 'd.put("reason", s.reason());', 'if (s.reason() != null) {\n                d.put("reason", s.reason());\n            }'),
    ('type-changed', IDENTITIES, 'd.put("objectsScanned", s.objectsScanned());', 'd.put("objectsScanned", "" + s.objectsScanned());'),
    ('type-changed-to-a-list', PROJECTION, 'm.put("presence", o.presence());', 'm.put("presence", List.of("" + o.presence()));'),
    ('value-lost', PROJECTION, 'm.put("idleFor", text(o.idleFor()));', 'm.put("idleFor", null);'),
    ('new-mandatory-parameter', LEDGER, 'events(@RequestParam(required = false) String after,', 'events(@RequestParam String order, @RequestParam(required = false) String after,'),
    ('new-mandatory-parameter-read-by-hand', SESSION, READ, NEEDED + READ),
    ('parameter-made-mandatory', LEDGER, '@RequestParam(required = false) String after', '@RequestParam String after'),
    ('parameter-renamed', LEDGER, '@RequestParam(required = false) String after', '@RequestParam(name = "from", required = false) String after'),
    # Allowed by the rule of compatibility, but not in the OpenAPI description
    ('a-new-field', IDENTITIES, 'm.put("employment", i.employment());', 'm.put("employment", i.employment());\n        m.put("more", 1);'),
    ('a-new-field-of-a-record', LEDGER, 'long nextAfter, @JsonInclude(JsonInclude.Include.NON_NULL) SearchView search) {\n',
     'long nextAfter, @JsonInclude(JsonInclude.Include.NON_NULL) SearchView search) {\n        @com.fasterxml.jackson.annotation.JsonProperty\n        public int count() {\n            return events.size();\n        }\n'),
    ('a-new-optional-parameter', SESSION, READ, 'if ("x".equals(request.getParameter("reason"))) {\n            throw new InvalidRequestException("reason");\n        }\n        ' + READ),
]]
