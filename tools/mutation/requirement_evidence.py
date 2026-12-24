"""DR-004, DR-005, DR-012, FR-011, SR-004, VR-004: what is recorded and who may read it, broken on purpose, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/requirement_evidence.py 3 -pl apps/core-app -am verify \
      -Dtest=NONE '-Dit.test=ObservationIngestIT#runIsPublished*,GovernanceHistoryIT#anEvaluationIsRecorded,AdminApiTokenValidationIT,RemediationApiIT'

Needs Docker.
"""
C = 'apps/core-app/src/main/java/io/identivyr/app/core/'
STORE, HISTORY, ROUTES = C + 'observation/JdbcObservationStore.java', C + 'governance/GovernanceHistory.java', C + 'security/AdminApiSecurityConfiguration.java'
ROLE = '.hasRole(AdminAuthoritiesConverter.PLATFORM_ADMIN)'
LEDGER = '.requestMatchers(HttpMethod.GET, LedgerController.VERIFICATION_PATH)\n                                '
ONE = '.requestMatchers(HttpMethod.GET, RemediationController.PATH, RemediationController.ONE_MATCHER)\n                                ' + ROLE

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    ('time-of-an-object-moved', STORE, 'utc(o.observedAt())', 'utc(o.observedAt().plusSeconds(3600))'),
    ('time-of-a-relationship-moved', STORE, 'utc(r.observedAt())', 'utc(r.observedAt().plusSeconds(3600))'),
    ('time-of-an-object-of-the-server', STORE, 'utc(o.observedAt())', 'utc(Instant.now())'),
    ('time-of-a-relationship-of-the-server', STORE, 'utc(r.observedAt())', 'utc(Instant.now())'),
    ('time-of-a-published-object-moved', STORE, 'o.native_id, o.run_id, o.observed_at, o.run_id, o.observed_at,"',
     'o.native_id, o.run_id, o.observed_at, o.run_id, o.observed_at + interval \'1 hour\',"'),
    ('time-of-a-version-moved', STORE, '"   o.observed_at, ? FROM', '"   o.observed_at + interval \'1 hour\', ? FROM'),
    ('time-of-a-published-relationship-moved', STORE, 'r.run_id, r.observed_at, r.run_id, r.observed_at,',
     'r.run_id, r.observed_at, r.run_id, r.observed_at + interval \'1 hour\','),
    ('place-of-an-object-lost', STORE, 'o.locator().value()', '"x"'),
    ('place-of-a-relationship-lost', STORE, 'r.locator().value()', '"x"'),
    ('version-of-the-connector-changed', STORE, 'insert.setString(5, start.connectorVersion());', 'insert.setString(5, start.connectorVersion() + "9");'),
    ('version-of-the-declarations-changed', HISTORY, 'now.declarationsVersion(), now.declarationsDigest()', 'now.declarationsVersion() + 1, now.declarationsDigest()'),
    ('version-of-the-declarations-fixed', HISTORY, 'now.declarationsVersion(), now.declarationsDigest()', '1, now.declarationsDigest()'),
    ('name-of-the-declarations-changed', HISTORY, 'now.rulesVersion(), now.declarationsId(),', 'now.rulesVersion(), now.declarationsId() + "x",'),
    ('ledger-verification-for-anyone-signed-in', ROUTES, LEDGER + ROLE, LEDGER + '.authenticated()'),
    ('one-remediation-for-anyone-signed-in', ROUTES, ONE, ONE.replace(', RemediationController.ONE_MATCHER', '')
     + '\n                        .requestMatchers(HttpMethod.GET, RemediationController.ONE_MATCHER).authenticated()'),
]]
