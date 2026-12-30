"""NFR-018: deliberate differences between the approval authority and its OpenAPI description, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/api_description_authority.py 3 -pl apps/approval-authority-app -am verify \
      -Dtest=NONE '-Dit.test=ApprovalRoutesIT,ChannelIT,ApprovalPagesIT,ApprovalNoSessionIT' -Dfailsafe.skipAfterFailureCount=1

Needs Docker.
"""
A = 'apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/'
CHANNEL, PAGES = A + 'channel/ChannelController.java', A + 'web/ApprovalPages.java'
API = '../docs/reference/openapi/authority.openapi.json'
STATUS = 'record Status(UUID operationId, String digest, OperationView.State state, List<AttemptStatus> attempts) {\n'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('code-field-added', CHANNEL, STATUS, STATUS + '        @com.fasterxml.jackson.annotation.JsonProperty\n        int more() {\n            return 1;\n        }\n'),
    ('code-field-not-in-every-answer', CHANNEL, 'record AttemptStatus(int number, UUID grantId, AttemptOutcome outcome, Instant reportedAt)',
     'record AttemptStatus(int number, UUID grantId, AttemptOutcome outcome,\n            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL) Instant reportedAt)'),
    ('code-status-changed', PAGES, 'case UNVERIFIABLE -> HttpStatus.SERVICE_UNAVAILABLE;', 'case UNVERIFIABLE -> HttpStatus.BAD_GATEWAY;'),
    ('code-parameter-read-by-hand', CHANNEL, 'JsonNode body = body(request, Set.of("document", "impact", "ledger"));',
     'request.getParameter("more");\n        JsonNode body = body(request, Set.of("document", "impact", "ledger"));'),
    ('code-parameter-of-a-form', PAGES, 'ResponseEntity<String> halt(', 'ResponseEntity<String> halt(@RequestParam(required = false) String reason, '),
    ('code-route-added', PAGES, '    @PostMapping("/approval/halt")\n',
     '    @PostMapping("/approval/more")\n    String more() {\n        return "";\n    }\n\n    @PostMapping("/approval/halt")\n'),
    ('api-route-removed', API, '"/service/v1/work": {', '"/service/v1/works": {'),
    ('api-page-removed', API, '"/approval/resume": {', '"/approval/restart": {'),
    ('api-on-the-other-port', API, '"operationId": "work",\n        "tags": ["executor"],\n        "summary": "The operations that this executor may carry out",\n        "security": [{"serviceCertificate": []}]',
     '"operationId": "work",\n        "tags": ["executor"],\n        "summary": "The operations that this executor may carry out",\n        "security": [{"session": []}]'),
    ('api-status-missing', API, '          "201": {"description": "Submitted. A person decides on the pages. No body."},\n', ''),
    ('api-field-renamed', API, '"reportedAt": {', '"reported": {'),
    ('api-field-of-a-request-removed', API, '"required": ["sequence", "hash"]', '"required": ["sequence"]'),
    ('api-object-no-longer-closed', API, '"required": ["number", "grantId", "outcome", "reportedAt"],\n              "additionalProperties": false',
     '"required": ["number", "grantId", "outcome", "reportedAt"],\n              "additionalProperties": true'),
    ('api-error-code-missing', API, '"enum": ["checkpoint_rewound"]', '"enum": ["rewound"]'),
    ('api-name-of-a-list-invented', API, '"enum": ["APPLIED", ', '"enum": ["DONE", "APPLIED", '),
    ('api-sign-in-first-missing', API, '"x-sign-in-first"', '"x-sign-in"'),
    ('api-sign-in-first-elsewhere', API, '"location": "/approval/sign-in/authority', '"location": "/approval/sign-on/authority'),
    ('api-limit-of-a-parameter', API, '"schema": {"type": "integer", "minimum": 1, "maximum": 9007199254740991}', '"schema": {"type": "integer", "minimum": 1, "maximum": 1}'),
]]
