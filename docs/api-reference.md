# API reference

The interfaces of the core in this source tree. The approval authority has pages for people and a port for services: see [the architecture overview](architecture.md#approval-authority) and [its addresses](approval-authority-addresses.md).

The test `ApiRoutesIT` reads the routes that the running core registers and compares them with the tables below, method and path, in both directions. It also compares the names of the query parameters that a method under `/api/v1/admin` declares. The words of this page, its limits and its defaults are kept by hand: where it differs from the description below, the description holds.

**For programs:** [`core.openapi.json`](reference/openapi/core.openapi.json) describes the same routes with every parameter, field, limit and status, in OpenAPI 3.1. [Its page](reference/openapi/README.md) says how it is checked and what it does not say.

The core has two separate interfaces. Both answer on loopback unless configured otherwise.

| Interface | Address by default | Who calls it | Authentication |
| --- | --- | --- | --- |
| Administration | `http://127.0.0.1:8080` | The console, or an administrator's client | Bearer token of the admin realm, with second factor and a role that gives the route: see [Roles](#roles) |
| Observation ingest | `https://127.0.0.1:8443`, off by default | Read planes | TLS client certificate with a configured service identity |

A path that is not listed is refused, whatever the role. Only the probes `/actuator/health`, `/actuator/health/liveness` and `/actuator/health/readiness` need no authentication.

## Administration

Every successful call is written to the audit ledger **before** the answer. If it cannot be written, the answer is 503 and carries no data. A failure of a permitted call is recorded when possible. An `X-Correlation-Id` sent by the client is kept if it is valid and replaced otherwise.

### Roles

| Routes | Roles |
| --- | --- |
| `session` | `platform-viewer`, `platform-operator`, `platform-auditor`, `platform-admin` |
| `audit-events`, `ledger/verification` | `platform-auditor`, `platform-admin` |
| `POST observation-runs/{run}/abandonment`, `POST remediations` | `platform-operator`, `platform-admin`. Refused to who also has `platform-auditor` |
| All the others | `platform-viewer`, `platform-operator`, `platform-admin` |

Who should have which: [administrative roles](administrative-roles.md).

### Routes

| Method and path | Parameters | Answer |
| --- | --- | --- |
| `GET /api/v1/sign-in` | | Needs no token. `issuer`: where people sign in, exactly as in the tokens that the core accepts. Never stored |
| `GET /api/v1/admin/session` | | The caller: `subject`, `username`, `roles`, `authenticationLevel`, `authenticatedAt`, `expiresAt` |
| `GET /api/v1/admin/audit-events` | `after` (sequence, default 0), `limit` (1–100, default 50); for a search `recordClass`, `eventType`, `outcome`, `actorId`, `targetType`, `targetId`, `correlationId`, `occurredFrom`, `occurredBefore`, and for who looked at an account `objectSource`, `objectType` and `objectNativeId` together, or `objectIdentity` alone | `events`, oldest first, and `nextAfter` for the next page. The answer to a search also says in `search` how far it looked: see below |
| `GET /api/v1/admin/ledger/verification` | `checkpointSequence` with `checkpointHash`, or neither | Verification of the whole chain: `status`, counts, `findings`, `limitations` |
| `GET /api/v1/admin/projection/sources` | | `context`, `sources`: state of each source |
| `GET /api/v1/admin/projection/sources/{source}` | | One source and its `coverage` |
| `GET /api/v1/admin/projection/sources/{source}/objects` | `limit` (1–500, default 100), `cursor` | A page of `objects`, with `epoch` and `next` |
| `GET /api/v1/admin/projection/sources/{source}/relationships` | `limit` (1–500, default 100), `cursor` | A page of `relationships` |
| `GET /api/v1/admin/projection/sources/{source}/neighbours` | `type` and `nativeId`, required; `direction` (out or in), `relationshipType`, `limit` (1–200, default 50), `cursor` | The relationships that name one object, in both directions, with how many are left and whether others may be unknown. No name of a person, and no access: see [The neighbours of an object](#the-neighbours-of-an-object) |
| `GET /api/v1/admin/identity/summary` | | Context, sources and counts of one correlation |
| `GET /api/v1/admin/identity/inventory` | | Every identity, principal and reference of one correlation |
| `GET /api/v1/admin/identity/principal` | `source`, `type`, `nativeId`, all required | One account, with its association |
| `GET /api/v1/admin/identity/identity` | `id`, required | One identity, with its accounts |
| `GET /api/v1/admin/identity/history` | `id`, required, `limit` (1–200, default 50), `cursor` | How the HR data of one identity changed, as the discoveries saw it, newest first. No name and no title. See [History of an identity](#history-of-an-identity) |
| `POST /api/v1/admin/observation-runs/{run}/abandonment` | | Closes an open discovery without publishing it. Needs a sign-in at most 5 minutes old |
| `GET /api/v1/admin/access/capabilities` | | What can be asked: sources, subjects, actions, hypotheses. A domain with its own `evaluationFormat` answers in that one, and not in the general one |
| `POST /api/v1/admin/access/evaluations` | One question, as JSON | One answer: `CONFIRMED`, `DENIED`, `POTENTIAL` or `UNKNOWN`, with its reasons and limits. For the domain `postgresql-rows` the answer is another document, `row-access-evaluation/1`, and never `POTENTIAL`: see [The rows of a PostgreSQL relation](#the-rows-of-a-postgresql-relation). A `POTENTIAL` says in `directAccess` what is known of the access without the step. See [Questions about access](#questions-about-access) |
| `POST /api/v1/admin/access/inverse-evaluations` | The same question without a subject. Not for `postgresql-rows`: 422, `inverse-not-supported` | Who has the access. See [Who has this access](#who-has-this-access) |
| `POST /api/v1/admin/access/reach-evaluations` | A Kubernetes ServiceAccount, and optionally one namespace; a PostgreSQL role, and optionally one database or schema; or an account, computer or group of Active Directory | What it reaches directly, and whether something can be missing. Of a ServiceAccount its rules as they are written (`access-reach-evaluation/1`), of a role its privileges (`role-reach-evaluation/1`), of a principal of the directory its groups, and not what they permit (`membership-reach-evaluation/1`). See [What an account reaches](#what-an-account-reaches) |
| `POST /api/v1/admin/access/step-chains` | A Kubernetes ServiceAccount or a PostgreSQL role. Not for a directory: 422, `steps-not-supported` | Whom it could become by up to six steps of its own, every line `POTENTIAL`, with what each step needs and nobody observed. See [Chains of steps](#chains-of-steps) |
| `GET /api/v1/admin/access/credentials` | `source`, `system`, `passwordExpiry`, `accountExpiry`, `persistent`, `type` with `nativeId` and `source`, `list` (`credentials` by default, `missing`), `limit` (1–200, default 50), `cursor` | A page of the credentials that the sources say exist: whose, and what is known of their dates, never a value. What was not read comes before the list. 409 if a source changes between two pages; refusals as for a question about access. See [its guide](credentials-report.md) |
| `GET /api/v1/admin/governance/findings` | `rule`, `severity`, `state` (`open` by default, `closed`, `all`), `source`, `limit` (up to 200), `cursor` | A page of findings, by severity. |
| `GET /api/v1/admin/governance/findings/{id}` | | One finding, with its history |
| `GET /api/v1/admin/governance/evaluations/latest` | | The last evaluation: controls, and what could not be evaluated |
| `GET /api/v1/admin/governance/evaluations` | `limit` (1–200, default 50), `cursor` | The recorded evaluations, newest first, and `latestSequence`. One that an older version recorded without controls has `readable: false` |
| `GET /api/v1/admin/governance/evaluations/{sequence}` | `limit` (1–200, default 50), `cursor`, for its events | One recorded evaluation: whether it is the latest, its controls, and what it said of each finding |
| `GET /api/v1/admin/governance/attempts` | `limit` (1–200, default 50), `cursor` | Every attempt to evaluate, newest first, also those that were refused, failed or never finished. A page can be short or empty and still have `next`: the list ends when `next` is `null` |
| `GET /api/v1/admin/governance/non-human-identities` | `source`, `type`, `outcome`, `owner` (`declared`, `not-declared`), `name`, `limit` (1–200, default 50), `cursor` | The service accounts, computers and PostgreSQL roles that rule G02 looks at, and who is declared to answer for each, as one evaluation saw them. `register` says which one and whether it is still the present. Without one, `register` and `identities` are `null`. See [Who answers for what](reports.md#the-same-register-through-the-administration-api) |
| `GET /api/v1/admin/governance/changes` | `finding`, `limit` (1–200, default 50), `cursor` | Changes of RoleBindings, and whether the removal path made them. See [Observed changes](#observed-changes) |
| `POST /api/v1/admin/remediations` | `{"finding": key}` | 201: the proposed remediation. Off by default: then these three answer 404. Needs a sign-in at most 5 minutes old. See [Proposing a removal](#proposing-a-removal) |
| `GET /api/v1/admin/remediations` | | The latest 100 |
| `GET /api/v1/admin/remediations/{operation}` | | One, with document, questions, events and evidence |

**Pages of the projection.** `next` is null on the last page. A cursor lasts 10 minutes. If the source changes between two pages, the answer is 409: start again from the first page. The pages of one listing are not one snapshot of the database. For the findings, the 409 comes after another evaluation: two evaluations are never mixed. The list of the evaluations, the events of one, and the history of an identity never give 409: what is recorded does not change, and what is recorded later is not added to a list already begun.

**Search in the ledger.** Any of these parameters makes the request a search, and all of them have to match. Values are compared whole, and the content of an event is not searched. `recordClass` is `AUDIT` unless `EVIDENCE` is asked for: no answer has both. The times are in UTC, `occurredFrom` included and `occurredBefore` excluded, and are those that the events declare. One request examines at most 25,000 records, whatever they are. **No event in the answer means that none matches up to `through`**: go on with `nextAfter` until `complete` is true. `filters` names the parameters that were applied, without `recordClass`, which has a field of its own. In a search, an unknown parameter is a 400, and so is a value that is empty, malformed or repeated. If the last event is missing the answer is a 503; events missing in the middle, and one that cannot be read and does not match, are found only by the verification of the chain. The core records the search with the names of its parameters, never their values. **The values are in the address of the request**: a proxy in front of the core that logs addresses keeps them, and an actor can be a person.

**Who looked at an account.** `objectSource`, `objectType` and `objectNativeId` go together, or `objectIdentity` alone, and neither with `targetType` or `targetId`. `search` then has two more numbers, `otherKeys` and `unnamed`: the readings, in the part examined, that may be of this account and cannot be told. **Without a result, "nobody looked" is never the conclusion** ([guide](who-looked-at-an-account.md)). On the routes that show one principal, one identity or the neighbours of one object, also a 404, 409 or 422 waits for its record in the ledger: without the record the answer is 503.

**Limits of the correlation.** An answer that would exceed the configured number of entries is refused whole, never cut.

| Status | Meaning |
| --- | --- |
| 400 | A parameter is missing or malformed, or the body is not the one expected |
| 401 | No token, a token that is not accepted, or a sign-in that is too old for this operation. `WWW-Authenticate` says which |
| 403 | The token is valid and the request is not permitted. The refusal is recorded in the audit ledger when possible. A failure of the core is never a 403 |
| 404 | The source, account, identity, run, finding or evaluation is not known |
| 406 | The `Accept` header permits no JSON, the only format of the answers. The request was handled all the same, so one that changes something may have been carried out |
| 409 | The projection, or the last evaluation, changed between two pages, the run is already closed or being published, or the remediation is refused |
| 422 | The answer would exceed a configured limit, or the evaluation was recorded by an older version without its controls and can never be shown |
| 429 | With `{"error":"request-limit"}`: this caller [sent too many requests](request-limits.md), on any route but `sign-in`. Otherwise: too many correlations, or the turn of this access evaluation did not come. Nothing was done |
| 500 | An unexpected error in the core. The log has it under the `X-Correlation-Id` of the answer. Read again before repeating an operation: it may have been done |
| 503 | With `Retry-After`: the signing keys of the identity provider cannot be read now. Otherwise: database, audit ledger or identity provider not available, an identity configuration that does not match the sources, or an identity history that does not agree with the recorded state. Nothing was done |

Errors have no body, with three exceptions: a refused question about an access (`access-refusal/1`), a refused remediation (`{"error": code}`) and too many requests (`{"error":"request-limit"}`). The codes are listed below. A rejected token never says which check failed.

## Questions about access

```
POST /api/v1/admin/access/evaluations
Authorization: Bearer <token of a platform-viewer, platform-operator or platform-admin>
Content-Type: application/json

{
  "format": "access-question/1",
  "domain": "kubernetes-rbac",
  "source": "k8s-lab",
  "subject": { "kind": "user", "name": "system:serviceaccount:a:builder" },
  "request": { "verb": "get", "apiGroup": "", "resource": "secrets", "namespace": "a" }
}
```

| Field | Rule |
| --- | --- |
| `subject` | `kind` is `user`, `name` is the user name as the API server sees it. The name of a ServiceAccount is `system:serviceaccount:<namespace>:<name>`. `person` is refused |
| `request` | either `verb`, `apiGroup`, `resource` and optionally `subresource`, `namespace`, `name`; or `verb` and `url`. The core API group is `""` and has to be written. It has to be a request that Kubernetes can receive |
| `hypotheses.declaredGroups` | optional, at most 200 names. Absent or `null`: not declared. `[]`: "no other group", which is another question |
| any other field | refused, a time included |

For PostgreSQL the subject, the request and the hypotheses are different:

```
"domain": "postgresql-privileges",
"subject": { "kind": "role", "nativeId": "16390" },
"request": { "privilege": "SELECT", "type": "pg.relation", "nativeId": "schema:app.s/5.17000" }
```

| Field | Rule |
| --- | --- |
| `subject.nativeId` | the OID of the role, as text. `PUBLIC` is not a role |
| `request.type`, `request.privilege` | `pg.role`, `pg.database`, `pg.schema`, `pg.relation` or `pg.column`, and one privilege of the list the capabilities give for that type |
| `request.nativeId` | role or database: the OID. Schema: `database:<name>/<database oid>.<oid>`. Relation: `schema:<database>.<schema>/<database oid>.<oid>`. Column: the same with `/<number>`. The first part is the partition and the second the native id, as the projection API gives both |
| `hypotheses` | none: absent, `null` or `{}` |

A DENIED about PostgreSQL always has `indirect-paths-not-modelled` among its reasons, and says there if a change of role that is not evaluated could lead to the privilege. **Show the reasons with the outcome.**

For the rows of a PostgreSQL relation the question is what the role can do **when it logs in as itself**:

```
"domain": "postgresql-rows",
"subject": { "kind": "role", "nativeId": "16390" },
"request": { "command": "READ_ROWS", "type": "pg.relation", "nativeId": "schema:app.s/5.17000" },
"hypotheses": { "login": "admitted-with-password" }
```

| Field | Rule |
| --- | --- |
| `subject.nativeId`, `request.nativeId` | as for the privileges. `request.type` is always `pg.relation` |
| `request.command` | `READ_ROWS`, `INSERT_ROWS`, `UPDATE_ROWS` or `DELETE_ROWS` |
| `hypotheses.login` | what the question supposes about the login, because nothing observes it: `admitted-with-password`, which `VALID UNTIL` can end, or `admitted-without-password`. Absent, `null` and `{}` are the same question: nothing is supposed, and the answer is never CONFIRMED |

For Active Directory the question is membership of a group, direct or through other groups:

```
"domain": "active-directory-membership",
"subject": { "kind": "account", "type": "ad.user", "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2" },
"request": { "action": "member", "type": "ad.group", "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b" }
```

| Field | Rule |
| --- | --- |
| `subject`, an account | `type` is one of `subjects.accountTypes` of the capabilities, groups included; `nativeId` is the `objectGUID` in lower case. About a foreign principal or a contact the answer is always UNKNOWN |
| `subject`, a person | `{ "kind": "person", "identityId": "idv-identity:v1:…" }`, as the identity API gives it |
| `request` | the only action is `member`, of an `ad.group` |
| `hypotheses` | none: absent, `null` or `{}` |

- What a connector before 0.2.0 read decides nothing: the answer is UNKNOWN with `evidence-from-superseded-connector` among its reasons, until 0.2.0 has completed a discovery.
- **An answer about a person speaks of one account**, named in `association` with the basis and the qualifications of the link. `definitive` is about that account. Show the account next to the outcome.
- A person without exactly one definitive account in the source has no answer: 422 `person-not-associated`, and `why` says which case it is.

**Who has this access?** `POST /api/v1/admin/access/inverse-evaluations`, with the same `domain`, `source` and `request`, and without `subject` and `hypotheses`:

```
{
  "format": "inverse-access-question/1",
  "domain": "postgresql-privileges",
  "source": "pg-lab",
  "request": { "privilege": "SELECT", "type": "pg.relation", "nativeId": "schema:app.s/5.17000" }
}
```

Real answers: [Kubernetes](../backend/apps/core-app/src/test/resources/access-api/inverse-kubernetes.json), [PostgreSQL](../backend/apps/core-app/src/test/resources/access-api/inverse-postgresql.json), [Active Directory](../backend/apps/core-app/src/test/resources/access-api/inverse-directory.json), [read by an old connector](../backend/apps/core-app/src/test/resources/access-api/inverse-directory-old.json). Not over HTTP, but by the same code on the same database with a smaller bound: [work limit reached](../backend/apps/core-app/src/test/resources/access-api/inverse-work-limit.json). How to show them:

1. **Show `subjectSet` with every list.** If `enumerable` is `false`, somebody who is not in a list may have the access.
2. **Show `unknown` with `confirmed`.** Those subjects are not without access: nobody can tell.
3. `counts.DENIED` is a number without names. `deniedReasons` tells what those denials leave open.
4. **Show `notEvaluated` if it is not empty.** The work ran out before those subjects: nothing is known about them. `subjectSet` then has the reason `work-limit-reached`.
5. A line has no path. Ask the forward question about that subject. Where `askedAs` is not `null` the subject is a Kubernetes group, and no forward question about it exists. Nor about `PUBLIC` of PostgreSQL, a subject of type `pg.public`: what it holds, every role holds.

`GET /api/v1/admin/access/capabilities` gives the domains, the sources that can be asked about, the verbs, the hypotheses, the limits and the paths that are not modelled.

**How to read an answer.** `definitive` says whether the outcome is an established fact: do not compute it. `limits` and `reasons` belong next to every outcome. An answer with a `conditionalOn` that is not empty is about a hypothesis. Text from the source is data, never markup. The [JSON Schema](../backend/apps/core-app/src/main/resources/schemas/access-evaluation-1.schema.json) describes the format, and the [test resources](../backend/apps/core-app/src/test/resources/access-api) hold recorded examples.

**A refusal is not an outcome.** It has `format: access-refusal/1` and no `outcome`: nothing was concluded.

| Status | When | Codes |
| --- | --- | --- |
| 400 | the body is not one JSON object | `not-json` |
| 413 | more than 64 KiB | `question-too-large` |
| 415 | not `application/json` | `not-json-media-type` |
| 422 | not a question of the format, or not one that can be asked | `unknown-format`, `unknown-domain`, `unknown-field`, `question-in-url`, `invalid-question`, `person-not-supported`, `person-not-associated`, `unknown-source`, `source-of-another-domain`, `source-not-configured` |
| 422 | a bound was exceeded | `too-many-items`, `too-many-coverage-entries`, `time-limit`, `work-limit`, the maximum number of steps of each evaluator, and `identity-…` for a bound of the identity evaluation |
| 429 | other evaluations are running and the turn of this one did not come; `Retry-After: 5` | `evaluation-running` |
| 500 | a defect | `evaluation-failed` |
| 503 | the source could not be read, or the identity configuration does not match the sources | `source-not-loadable`, `identities-not-available` |

**Turns.** One evaluation runs in an instance. Up to 8 requests wait for their turn, one for each account, for at most 30 seconds each ([settings](configuration.md)). Set the timeout of a client above 30 seconds plus the time of an evaluation. Closing the connection gives the turn to the next one.

### The subject could take the access

**A `POTENTIAL` is not an access, and it does not say that there is none.** The subject may make one step of its own that leads to an identity which has the access. Nobody saw the step, and the answer never says that it would succeed. `definitive` is always `false`.

| Domain | Steps (`steps` in the capabilities) |
| --- | --- |
| `kubernetes-rbac` | `create-pod-as`: run a pod as a ServiceAccount. `impersonate-service-account` |
| `postgresql-privileges` | `set-role`. `admin-self-grant`: grant itself a role that it administers |
| `active-directory-membership` | none: this domain never answers `POTENTIAL` |

Show together: `path` with the step (the entry whose `kind` is `IDENTITY_SWITCH`), `residualConditions` (what has to hold for the step to work), and `directAccess`:

| `directAccess.outcome` | Meaning | Never say |
| --- | --- | --- |
| `DENIED` | the direct access is excluded, as far as its own `reasons` allow | that the subject cannot get it |
| `UNKNOWN` | **the subject may have the access already.** Its `reasons` say what is missing | "not an access now" |

One step is looked for, and one is told although there can be more. The work of a question is bounded. Beyond the bound the answer is the refusal `work-limit`, never a `DENIED`. A long chain of PostgreSQL roles can reach it.

### Who has this access

`POST /api/v1/admin/access/inverse-evaluations` takes the same `domain`, `source` and `request`, without `subject` and `hypotheses`:

```
{
  "format": "inverse-access-question/1",
  "domain": "postgresql-privileges",
  "source": "pg-lab",
  "request": { "privilege": "SELECT", "type": "pg.relation", "nativeId": "schema:app.s/5.17000" }
}
```

1. **Show `subjectSet` with every list.** If `enumerable` is `false`, somebody who is not in a list may have the access. For Kubernetes and Active Directory it is always `false`.
2. **Show `unknown` with `confirmed`.** Those subjects are not without access: nobody can tell.
3. `counts.DENIED` is a number without names. `deniedReasons` tells what those denials leave open.
4. **Show `notEvaluated` if it is not empty.** The work of the question ran out before those subjects: nothing is known about them. Asking again gives the same answer. Ask the forward question about one of them.
5. A line has no path: the forward question about that subject gives it. Where `askedAs` is not `null`, the subject is a Kubernetes group, and no forward question about it exists. Nor about `PUBLIC` of PostgreSQL.

6. **This question does not look for steps.** A subject that it counts as denied, or lists as unknown, can have a `POTENTIAL` in the forward question.

More than 25,000 candidates are refused with `inverse-max-candidates` (1,000 in v1.0). In a large source many of them can end in `notEvaluated`: for Active Directory most. The refusals and the one place for a running evaluation are those of the forward question. The [JSON Schema](../backend/apps/core-app/src/main/resources/schemas/inverse-access-evaluation-1.schema.json) describes the format.

### The rows of a PostgreSQL relation

The answer is `row-access-evaluation/1`, with its own [schema](../backend/apps/core-app/src/main/resources/schemas/row-access-evaluation-1.schema.json). It puts together the privileges, the row security and the login.

| Field | What it holds |
| --- | --- |
| `outcome`, `currency`, `definitive`, `conditionalOn` | of the whole, which is never more than its weakest layer. There is no POTENTIAL |
| `causes` | why it is DENIED. Empty for any other outcome |
| `layers.privileges`, `layers.rowSecurity`, `layers.login` | L1, L2 and L3, each with the fields of an answer of one layer: `reasons`, then `path`, `coverage` or `residualConditions`, `provenance` and `digests` |
| `privileges` | the three that L1 is made of, each with its own derivation and with `privilege` and `on`: `CONNECT` on the database, `USAGE` on the schema, and the one on the relation |
| `limits` | what no answer covers |

1. **Show the first of the `limits` with every answer.** Settings of a role or a database (`ALTER ROLE … SET role`, `default_transaction_read_only`) are not observed. Where there is one, CONFIRMED can be wrong: the role may start as one that has less, or only be able to read. In the 28 generated clusters that were given such settings, 632 of 2,334 CONFIRMED were wrong, 530 for `role` and 102 for `default_transaction_read_only`; in the 160 without them, none of 11,052 ([results](../infra/postgresql-lab/privileges/results/row-answers.tsv)). A DENIED cannot: if a session of the role could begin as one that is not refused, the answer is UNKNOWN with `role-settings-not-observed`, and `detail` names that role, or is `pg.role/any`.
2. **A CONFIRMED holds if the login is admitted as supposed.** The value is in `question.hypotheses.login`. It is never definitive.
3. **For a DENIED read `causes`, not `conditionalOn`.** The assumption is among the conditions of every DENIED of a question that has one, also when the login has nothing to do with it.
4. **`no-policy-lets-a-row-through` alone is no error of the server, if the layers `privileges` and `login` are CONFIRMED.** Then reading, changing and deleting work and find no row; only an INSERT fails, unless a setting that is not observed makes the server refuse (point 1). If one of them is UNKNOWN, the statement or the login may also be refused: with SELECT on single columns only, `SELECT *` ends in "permission denied". With other causes beside it, do not say that the server refuses: a session that begins as a role with the privilege gets no error and no row.
5. **A DENIED does not say that the data is out of reach.** `role-change-available` and `owner-can-change-row-security` among the reasons of a layer name who can get further. So does `identity-switch-available`, where the login or `CONNECT` refuses or the other role lacks another part.
6. **Do not conclude from `privileges` to the layer.** Where a privilege may be held on every single column, its entry is DENIED and the layer UNKNOWN. `causes` leaves such a privilege out, unlike the evaluator; it is the only difference between the two.
7. **`on.nativeId` of the schema is an OID, unless the schema was not found** or its name is ambiguous. Then it is `database:<database>/<schema>`.
8. **A policy that applies gives UNKNOWN**, and so do views, materialized views and foreign tables.

Who can reach the rows is not evaluated: the inverse question is refused with `inverse-not-supported`. The three privileges and the layers share the work of one question (`maxWork`). The metrics count these questions with those about privileges, under `domain="postgresql"`.

Recorded over HTTP, in [`rows/`](../backend/apps/core-app/src/test/resources/access-api/rows): CONFIRMED [with](../backend/apps/core-app/src/test/resources/access-api/rows/confirmed-with-password.json) and [without](../backend/apps/core-app/src/test/resources/access-api/rows/confirmed-without-password.json) a password, [nothing supposed](../backend/apps/core-app/src/test/resources/access-api/rows/unknown-no-assumption.json), a DENIED for each kind of cause and [for several](../backend/apps/core-app/src/test/resources/access-api/rows/denied-many-causes.json), and an UNKNOWN for a policy, a view, columns, [the settings of the role](../backend/apps/core-app/src/test/resources/access-api/rows/unknown-role-settings.json) and a schema that was not observed.

### What an account reaches

`POST /api/v1/admin/access/reach-evaluations`, for a Kubernetes ServiceAccount:

```
{
  "format": "access-reach-question/1",
  "domain": "kubernetes-rbac",
  "source": "k8s-lab",
  "subject": { "kind": "user", "name": "system:serviceaccount:a:builder" },
  "within": "a"
}
```

`within` is a namespace; what holds in the whole cluster is always included. `null`, or no `within`: every namespace that is read. Another subject is refused with `subject-not-supported`, a domain without this question with `reach-not-supported`, a list that would be too long with `reach-max-lines` or `reach-max-values`.

Real answers: [an ordinary account](../backend/apps/core-app/src/test/resources/access-api/reach-kubernetes.json), [a rule for one name](../backend/apps/core-app/src/test/resources/access-api/reach-impersonate.json), [an account that nobody observed](../backend/apps/core-app/src/test/resources/access-api/reach-not-observed.json). Not over HTTP: [work limit reached](../backend/apps/core-app/src/test/resources/access-api/reach-work-limit.json), by the same code with a smaller bound, and [one with every part](../backend/apps/core-app/src/test/resources/access-api/built/reach.json), made from the result model. How to show them:

1. **Show `complete` and `why` with every list,** also with an empty one. If `complete` is `false`, the account may reach more. `only-configured-namespaces` is there for every question without `within` if the source reads chosen namespaces: the others were not read.
2. **Show `subjectObserved` before the lines** if it is `false`. The name may be wrong. An empty list then says nothing about a real account.
3. **A line is a rule as it is written,** not a list of permissions. Show `notGranted` and `undecided` with it: `notGranted` is what of the rule the account does not get through this binding, `undecided` is what nobody can tell. A line without them reads as more than it is.
   **Show `uncertain` too:** what the line gives, but on something that nobody observed. It is the reason why the currency of the line is `UNCERTAIN`. `resource-scope-not-observed`: the line holds if the resource is in a namespace, and nobody observed whether it is. `not-a-standard-http-method`: no client normally sends it.
   **One resource can be in `notGranted` and in `uncertain`.** `resource-of-the-whole-cluster` speaks only of those among the named resources that belong to the whole cluster. For `nodes` in every API group (`*`) through a RoleBinding, the nodes of Kubernetes are not given; a resource of that name in another group could be in the namespace, and is given if it is. Show the reason with the resource, never the resource alone.
4. **A line with the outcome `UNKNOWN` is not an access,** and not a missing one. `reasons` say what is open.
5. `names` empty: whatever the name. A `""` among the names is a name: it covers a request that is sent without one.
6. **Show `notEvaluated` if it is not empty.** Nothing is known about those bindings.
7. `WITHOUT_EFFECT` is a number of rules that give nothing where they are bound.
8. The list is about direct access. For one permission and its path, or for a step to more, ask the forward question.
9. **Rules, not objects.** A rule on Secrets says that they can be read, not that there are any. The list is about the last reading of the source. A role that a binding names and that was not found makes the list incomplete.

Kubernetes users other than ServiceAccounts are not covered: their groups are not observed. The list was compared with the forward question over generated clusters, and with what two real API servers (Kubernetes 1.36.8 and 1.37.0) told 1,200 times each of an account's own rules: no difference ([1.37.0](../infra/kubernetes-lab/results/fr-049-reach-1.37.0.json), [1.36.8](../infra/kubernetes-lab/results/fr-049-reach-1.36.8.json)). The server names the rules, not what they give. The [JSON Schema](../backend/apps/core-app/src/main/resources/schemas/access-reach-evaluation-1.schema.json) describes the format.

**For a PostgreSQL role** (`"domain": "postgresql-privileges"`, `"subject": { "kind": "role", "nativeId": "16390" }`) `within` is a database, `database:<name>`, or a schema, `schema:<database>.<name>`, as the projection API gives the partition; what contains it is always included. The answer is `role-reach-evaluation/1`. Real answers: [a role](../backend/apps/core-app/src/test/resources/access-api/lists/role.json), [in one schema](../backend/apps/core-app/src/test/resources/access-api/lists/role-in-a-schema.json), [with `pg_read_all_data`](../backend/apps/core-app/src/test/resources/access-api/lists/role-read-all-data.json), [a superuser](../backend/apps/core-app/src/test/resources/access-api/lists/role-superuser.json), [memberships in doubt](../backend/apps/core-app/src/test/resources/access-api/lists/role-in-doubt.json), [a role that nobody observed](../backend/apps/core-app/src/test/resources/access-api/lists/role-not-observed.json).

1. **Show `superuser`, `complete` and `why` first,** then `everywhere`: what a rule gives on every object of a type is not repeated in the lines. An entry with the outcome `UNKNOWN` is a rule that the role could have.
2. **Show `partitions` with the lines.** What is on no line is not held only if `why` of its partition says nothing about that privilege. `unreadable` and `notEvaluated` are objects about which nothing is known.
3. **`ownedAs` is not a privilege.** An owner can grant itself again what it took away, also where `privileges` is empty.
4. **`otherwise` counts objects on which the role holds the privilege without the rule too.** Who takes the rule away does not take those away.
5. **`otherRoles`** are roles that the subject can switch to. What they have is in no line: ask about each one.

**For an Active Directory principal** (`"domain": "active-directory-membership"`, `"subject": { "kind": "account", "type": "ad.user", "nativeId": "<objectGUID>" }`, or `ad.computer` or `ad.group`) there is no `within`. The answer is `membership-reach-evaluation/1`. Real answers: [the groups of an account](../backend/apps/core-app/src/test/resources/access-api/lists/membership.json), [with groups that cannot be decided](../backend/apps/core-app/src/test/resources/access-api/lists/membership-undecided.json). A person is refused with `person-not-supported`: ask about each account.

1. **Show `elsewhere` first:** what these groups permit, in the directory or in other systems, is not observed.
2. **`complete` is always `false`,** because a group outside the subtrees that are read can have any member.
3. **Show `groups.undecided` and `groups.causes`.** The account is certainly not a member only of the groups that are read, on no line and not undecided. If `onlyCounted` is `true`, they are too many to be named.
4. `how` is `direct`, `nested` or `primary-group`, and `through` names the groups on the way.

**Compared with the real systems.** Over generated sources each list was also compared with the question about one object, in both directions (`PostgresqlReachPropertiesTest`, `DirectoryReachPropertiesTest`): no difference, but one that is accepted. Where the version of the server is not known, the question about `MAINTAIN` is UNKNOWN even for a superuser, while `everywhere` says that a superuser has every privilege.

**Real PostgreSQL servers** (`infra/postgresql-lab/privileges/privileges.sh reach SEED SAMPLES`). Generated roles, memberships, owners, default and explicit privileges and columns are made on the server, read by the unmodified connector, and each list is compared with `has_*_privilege` for every object and privilege, on 16, 17, 18 and 19.

| Servers | Lists | Decisions compared | Privileges held | Differences |
| --- | --- | --- | --- | --- |
| [16 to 19, 40 samples each](../infra/postgresql-lab/privileges/results/reach.tsv) | 2,680 | 1,069,290 | 158,464 | **0** |

- 108,525 decisions are UNKNOWN in the list, only in databases that could not be read; the server's answer is not used for those.
- **Control:** with one line taken away from each list the comparison finds 645 differences and fails (seed 7, one sample on each server).

**A real domain controller** (`infra/reach-lab/directory-reach.sh`; Samba, 386 principals, [output](../infra/reach-lab/results/directory-reach.txt)). Each list is compared with the closure of the memberships that the controller holds, and with the `tokenGroups` that it works out.

| State of the source | Differences |
| --- | --- |
| Everything can be read: 54,271 pairs of a principal and a group, 31,741 also against `tokenGroups` | **0** |
| One group hidden from the reader | **0** |
| A principal of another domain in a group | **0** |
| A group outside the subtrees that are read | **0** |
| An organizational unit and a primary group that the reader cannot open | **0** |

- **Control:** with one line taken away from each list the comparison finds 565 differences.
- **Not tried:** a Windows domain controller, several domains, and trusts.

**Limits of these two lists:**

1. **Direct access only,** also here. That includes the privileges inherited from other roles and those of PUBLIC, and leaves out what needs `SET ROLE`: `otherRoles` names the roles that a role can switch to, and the [chains](#chains-of-steps) are another question.
2. **PostgreSQL: databases, schemas, relations and columns.** Functions, types, languages, tablespaces, parameters, large objects and foreign servers are not observed. Nor are the system catalogs listed. **The columns of a sequence are not observed either:** `GRANT SELECT(last_value) ON a_sequence` lets the role read it, and the list does not say so, also where `complete` is `true`. The answer names this among its limits. Row security is the question of [the rows](#the-rows-of-a-postgresql-relation).
3. **One way for each privilege or group,** the best: taking it away can leave another. The answer says so.
4. **Active Directory: membership, not what it permits.** The groups of an account outside the subtrees that are read are never known, so `complete` is always `false`.
5. **A role that inherits from hundreds of others, each of which inherits from hundreds,** can spend the work before every object is examined. The list then says which objects were not.
6. **`otherwise` counts grants and ownership, not another rule.** A member of both `pg_read_all_data` and `pg_write_all_data` has USAGE on the schemas by both, with `otherwise` 0 in each: taking away one of the two does not take USAGE away.
7. **`complete` can be `true` with a line that is UNKNOWN.** It says that nothing is missing from the list, not that every line is certain.
8. **In the console the lists are on the page [Access](architecture.md#access-api-and-console-page),** without a search.

### Chains of steps

Whom an identity could become, by up to six steps of its own, one after the other. One step is [potential access](#the-subject-could-take-the-access).

```
POST /api/v1/admin/access/step-chains
{
  "format": "access-steps-question/1",
  "domain": "postgresql-privileges",
  "source": "pg-lab",
  "subject": { "kind": "role", "nativeId": "16390" }
}
```

A Kubernetes subject is `{ "kind": "user", "name": "system:serviceaccount:<namespace>:<name>" }`. Real answers: [Kubernetes](../backend/apps/core-app/src/test/resources/access-api/lists/steps-kubernetes.json), [with an impersonation](../backend/apps/core-app/src/test/resources/access-api/lists/steps-kubernetes-impersonation.json), [PostgreSQL](../backend/apps/core-app/src/test/resources/access-api/lists/steps-postgresql.json), [with a step in doubt](../backend/apps/core-app/src/test/resources/access-api/lists/steps-postgresql-undecided.json), and [the refusal for a directory](../backend/apps/core-app/src/test/resources/access-api/lists/refusal-steps-not-supported.json).

1. **Show `complete`, `why`, `undecided` and `notSought` with the lines.** An empty list with `complete` `false` is not "nobody".
2. **A chain is read backwards:** `before` is the place in the list of the line that this one starts from, and `null` the subject itself. It needs the `residualConditions` of every one of its lines.
3. **No line says that something happened or that it works.** The permissions allow the step; nobody tried it.
4. **In Kubernetes, a line without `account`** is about every account of the namespace: `observed` says how many there are, `onlyNamed` how many more are only named by a binding, and `gaps` why there can be others.
5. **In PostgreSQL, look at `reachesSuperuser` first.** A superuser is already whoever it wants, so nothing is listed beyond one.
6. **What the identity can do** is another question: ask what it reaches, for each one that matters.

**Where a list stops,** the same in both domains: whoever is reached with the sixth step is listed, but not examined. So a list with chains of five steps can be complete, and one with a chain of six is not and says `chain-max-length`. The exceptions are a sixth step to a superuser, where the list is not complete for that reason instead, and in Kubernetes one to somebody already examined.

**Compared with a complete search,** written for the test, over 700 generated clusters and 2,500 generated sets of roles: no difference. The generated chains have at most five steps; the stop at the sixth was seen on the real servers.

**Real PostgreSQL servers** (`infra/postgresql-lab/privileges/privileges.sh chains SEED SAMPLES`). Every chain is made statement by statement in a session of the subject. Then every `SET ROLE` and every `GRANT` is tried, until nothing changes.

| Servers | Chains made | Longest | Steps tried | Statements at random | Differences |
| --- | --- | --- | --- | --- | --- |
| [16 to 19, 25 samples each](../infra/postgresql-lab/privileges/results/chains.tsv) | 2,596 | 6 | 218,441 | 602,879 | **0** |

- On a chain of eight roles made by hand the lists stop where the rule above says.
- For a role that cannot log in, a superuser gives the session to it first (`SET SESSION AUTHORIZATION`). Such a role has chains too, and `canLogin` is `false`.
- **Control:** with one line taken away from each list the comparison finds 843 differences and fails (seed 7, one sample on each server).

**Real Kubernetes API servers** (`infra/kubernetes-lab/k8s_step_chains.py` with `apiserver-lab.sh`). Each step is a real request with the token of the account that takes it. To repeat it, with the class path that the script describes: `python3 -I k8s_step_chains.py --classpath PATH --java JAVA --kubeconfig FILE --samples N --seed N`.

| Kubernetes | Lists | Real requests | Chains made | Differences |
| --- | --- | --- | --- | --- |
| [1.37.0](../infra/kubernetes-lab/results/k8s_step_chains-v1.37.0.json) | 203 | 136,552 | 596 | **0** |
| [1.36.8](../infra/kubernetes-lab/results/k8s_step_chains-v1.36.8.json) | 123 | 66,267 | 295 | **0** |

- **No pod ran.** There is no kubelet, so no pod ever starts. Creating the pod is a request with `dryRun`, and the token that the pod would have is asked for by the administrator. That a pod really starts and its token can be used depends on the conditions that the line leaves open.
- A binding can name an account that does not exist. The line has the open condition `service-account-exists`, so the server is asked twice: as it is, and after those accounts were created.
- On chains of five, six and seven steps made by hand the lists stop where the rule above says.
- **Control:** with one line taken away, the comparison finds 6 differences.

**Limits:**

1. **Two steps for each domain.** `notSought` names the others, such as `escalate`, a command in a running pod or `CREATEROLE`. `complete` is about the two steps alone.
2. **At most six steps** (where a list stops is said above), and one chain, the shortest, for each identity: taking away one of its steps can leave another chain.
3. **No steps in Active Directory,** and none from one system to another. The access control lists of directory objects are not read.
4. **Conditions are named, not checked:** admission of pods, quotas, whether an account exists, whether somebody can open a session.
5. **Kubernetes ServiceAccounts only:** the groups of another user are not observed.
6. **PostgreSQL 16 to 19, unmodified.** Extensions that change the checks are not known.
7. **In the console the lists are on the page [Access](architecture.md#access-api-and-console-page),** without a search. The page makes the map of the chains easier to read, for whoever may use the console.

**Risks of the lists and of the chains.** Both risks are described here and **not accepted.** Nobody has decided about them yet.

1. **The chains are a map for an attacker.** They show the shortest ways from a weak identity to a strong one. A `platform-viewer`, a `platform-operator` or a `platform-admin` can ask ([roles](administrative-roles.md)), each question is in the audit ledger before it is answered, and there is no export. **The separate roles made this wider:** until then only a `platform-admin` could ask, and now also somebody who only reads. Whoever steals a session of one of them can still ask about one identity after another.
2. **`complete` can be read as "there is no other way".** It is about the two steps of each domain and the last reading of the source. `notSought` and `limits` say so in every answer, but a reader can skip them.

**Personal data:** native identifiers only, no names of people and no attributes. They were already in the inventory. What is new is that they are gathered around one identity: whom it could become here, its roles and groups in [what it reaches](#what-an-account-reaches). Nothing is stored, and the ledger has the digest of the question, not its subject.

## The neighbours of an object

The relationships that were observed around one object, in both directions. The console [draws them](architecture.md#graph). **They are not accesses.** A path between an account and a resource does not say that the account can use it, and no path does not say that it cannot: for that, [ask about the access](#questions-about-access).

`GET /api/v1/admin/projection/sources/{source}/neighbours?type=…&nativeId=…`, for a `platform-viewer`, `platform-operator` or `platform-admin` ([roles](administrative-roles.md)). The fields and the refusals are in the OpenAPI description (`core.openapi.json`, linked above).

- `out` means that the object is the `from` of the relationship, `in` that it is the `to`. For example, the members of a group are `in`, with the type `ad.member-of`.
- `counts` is about the whole object, whatever the filters: with it a page can offer groups to open instead of 2,500 nodes.
- `before + returned + remaining = matching`, always. **An answer is never cut in silence:** what is not on this page is in `remaining`, and `next` is there as long as something remains.
- A page that would mix two publications of the source is refused with 409; start again.
- An object that a relationship names, and that was never read itself, has `observed: false`. An object that nothing names has 404.
- `notObserved` counts the relationships that a complete reading did not find again. They stay in the list and in the total, and they say so. It is not a proof that they were deleted.

**"No relationship", or "not read"?** An empty list alone says nothing. `reading` says what was looked for:

- **`types`** names every relationship type that the source is configured to read, and whether its reading is complete: in every partition the last attempt was complete, is recent, and no other run has the same instant. This is the rule that the product already uses for absences. A type that is not configured is not in the list, and nothing is known about it.
- **`reasons`** is about the object or the source: `source-not-configured`, `identity-in-question`, `object-never-observed`, `object-not-contemporary`, `no-relationship-type-configured`.
- **`complete`** is `true` when there is no reason and every type is complete.

**`complete` is about the configured parts of the source only.** Partitions are configured one by one, and nothing in the answer says that there are others. A ServiceAccount of the namespace `app` can be a subject of a RoleBinding in a namespace that is not configured: `k8s.has-subject` is complete, and that relationship is missing. The same is true of a group of Active Directory outside the subtrees that are read.

**Never call an object "isolated".** With no neighbour and complete types, the correct sentence is "no relationship observed, for these types, in the configured parts of the source", with the names of the types.

**For Kubernetes `complete` is usually `false`,** also right after a perfect reading: `k8s.in-namespace`, `k8s.binds-role` and `k8s.subject-service-account` join two lists that are read one after the other, and they are always `FUZZY`. The other types can be complete, and `types` shows them one by one.

**What is left out:**

1. **Calculated or possible accesses.** Neither the answer nor the page suggests one.
2. **The link between an account and a person.** The correlation rules derive it; it is not a relationship that was observed. The page takes it from the identity routes and draws it in another way. Only the observed HR record of the authoritative source has an `identityId` here.
3. **Names and other facts of an object.** An object is given by its type, source and identifier. Around them there are the partition where it is read, how certain and how old it is, and the times and identifiers of the collections. In Active Directory the partition is the distinguished name of a subtree, so it can have the name of an organizational unit. A test puts recognisable values into every fact of the objects and looks for them in the answers.
4. **Paths, searches, a second step.** One request is about one object of one source.
5. **A group that is a member of itself.** The model has no relationship of an object with itself. The connector reports `active-directory.member-of-itself` instead.

**Personal data and risk.**

| Data | Where it was already | Who can read it | Kept |
| --- | --- | --- | --- |
| Identifiers of accounts, groups and HR records, and the relationships between them. **The identifier of an HR record is the employee number** | `/objects` and `/relationships` of the projection | Whoever reads the projection: `platform-viewer`, `platform-operator` or `platform-admin` | Nothing new is stored |
| The partition where an object is read, which can have the name of an organizational unit | the same, and `/sources/{source}` | the same | Nothing new is stored |

**A risk, described and not accepted.** Nothing new can be read, but it is easier to read it: someone with the role gets quickly to everything that is linked to one person. The audit event says who asked, when, about which source, how many relationships were returned, and **which object, under a name made with a key**: whoever audits can look for an account they know ([guide](who-looked-at-an-account.md)). Whoever follows a person now leaves a trace. The neighbours that a page shows are not named one by one, and the lists of the projection name no object. **The separate roles made this wider:** until then only a `platform-admin` could do it, and now also somebody who only reads.

**Compared with `/relationships`** over generated sources, each relationship from both ends (`NeighboursIT`, `NeighbourApiIT`).

**Against real sources** ([laboratory](../infra/identity-graph-lab/README.md), [results](../infra/identity-graph-lab/results/2026-12-27.md)): **0 differences** from both ends.

| Source | Relationships of the source | Neighbours found | Compared with |
| --- | --- | --- | --- |
| Kubernetes 1.37.0 | 621 | 1,242 | `kubectl` |
| PostgreSQL 16.16 and 18.7 | 120 each | 240 each | the catalogs |
| Samba 4.22.11 (Active Directory) | 1,083 | 2,166 | the directory's database |

**Time** (`NeighbourPerformanceIT`, `-Didentivyr.neighbours.performance=true`): four sources, each with 25,100 objects and 50,000 relationships, and one group with 2,500 members; core with a heap of 512 MiB, 4 logical CPUs, over HTTP. The range is that of the two moments measured: right after the first publication, when PostgreSQL has no statistics of it, and after a second collection.

| Request | Median, ms | 95%, ms |
| --- | --- | --- |
| Members of the group, 20 of one type | 25-28 | 32-41 |
| Members of the group, 50 | 35-41 | 47-66 |
| Members of the group, 200 | 68-69 | 86-92 |
| Group of 25,000 members, 50 | 36-46 | 46-59 |
| The groups of one account | 20-22 | 23-30 |
| Four requests at once, 200 members each | 127-136 | 160-202 |

The longest request took 267 ms.

**Limits:**

1. **Times are of one run on one host.** Nothing was measured on a source of hundreds of thousands of objects.
2. **The real sources were small,** and did not change while they were read. The directory is Samba, not Windows.
3. **One source at a time.** The same person in two sources is two objects, and only the correlation says so.
4. **Only the configured partitions** (see above). A relationship in another one is missing, and no reason says so. This follows from the code; the laboratory has such a RoleBinding, and leaves it out of the comparison.
5. **The graph is as old as the last reading** of the source; each relationship has its age.

## Observed changes

`GET /api/v1/admin/governance/changes`, newest first, compares consecutive evaluations. It covers RoleBindings that are or were a finding of rule G03. `finding` limits it to one of them.

| `path.verdict` | It says |
| --- | --- |
| `THROUGH_REMEDIATION` | The executor deleted this very binding. `operation` is its number |
| `OUTSIDE_REMEDIATION` | The cluster changed, and the removal path did not do it. Who did is not known: `madeBy` is `NOT_OBSERVED` |
| `NO_CHANGE_OBSERVED` | The binding is as it was. What changed is what the organization declared |
| `NOT_DETERMINABLE` | The records do not prove any of the others. `path.reason` says why |

- The change happened between `after` and `evaluatedAt`. `after` is `null` when no record gives it.
- `THROUGH_REMEDIATION` rests on what the executor reported. The time used is when the authority was told, not when the cluster deleted. If the cluster is restored after the deletion, a discovery sees the binding again and only then the executor reports, a later deletion by hand is shown as `THROUGH_REMEDIATION`.
- An empty list is "no change" only if `evaluation` is not `null` and `clustersNotEvaluable` is empty.
- An approved binding that somebody deletes by hand never had a finding, and is not in the list. A binding changed and changed back between two evaluations shows nothing.

## History of an identity

`GET /api/v1/admin/identity/history?id=…` shows how the HR data of one person changed, as the discoveries saw it. It reads what the core already keeps and writes only the audit event. The console does not show it. It is the history of the observed HR data, not of the whole life of an identity.

| Field | Meaning |
| --- | --- |
| `identityId`, `source` | The identity, and the authoritative HR source |
| `presence` | Now: `OBSERVED`, or `NOT_OBSERVED_IN_COMPLETE_RUN` |
| `entries` | The steps, newest first |
| `next` | The cursor of the next page, or null |
| `limitations` | Codes of what the history does not know |

| Field of an entry | Meaning |
| --- | --- |
| `change` | `FIRST_OBSERVED`, `CHANGED`, `NOT_OBSERVED` or `OBSERVED_AGAIN` |
| `observedAt` | When the connector read the person. Null for `NOT_OBSERVED`: nobody observes an absence |
| `version` | The version of the data. Null for `NOT_OBSERVED` |
| `run` | The discovery: `id` and `finishedAt` |
| `changed` | Names of the data that differ from the version before. An `OBSERVED_AGAIN` can have some too |
| `values` | `employment_status`, `hire_date` and `termination_date`, those that HR gave. Null for `NOT_OBSERVED` |

**Personal data.** For `display_name` and `title` the answer says that they changed, never the old or the new value. Any other changed item appears as `other`. The audit event `admin.identity.read` has the identity and the number of entries, and no value. The log has neither.

- **The date is the one of the observation,** not the one of the change. The order is the one in which the core published the discoveries: the dates come from the connector, and can go back if its clock does. The order of the publications follows the clock of the core. If that clock goes back between two publications, the answer for the people they concern can stay 503.
- **Not observed is not deleted,** and it does not say that the person left.
- **Only published discoveries count.** One that failed, was refused or was abandoned adds nothing. A partial one can show a person, and never an absence.
- **Past absences are derived when the page is read.** The database keeps only the present state. The reader goes through the published discoveries with the conditions that the core uses to record an absence: a complete discovery, of the same connector instance, with the same perimeter and the same identity of the source as the last one that saw the person.
- **The result is checked.** If the last step does not give the presence and version that the core recorded, read in the same snapshot, the answer is 503 and the log says so without naming the person. The audit ledger records the refusal, `history-disagrees-with-recorded-state`.
- **The correlation is not used.** A limit exceeded by another source does not stop the history. The request takes one of the `identity.api.max-concurrent-evaluations`, and is refused with 429 if none is free.
- An unknown identity and one of another source are the same 404: the identifier is a digest.

**What it does not know** (`limitations`):

| Code | Meaning |
| --- | --- |
| `dates-are-of-observation-not-of-the-change` | See above |
| `changes-between-runs-not-visible` | A change made and undone between two discoveries leaves no trace |
| `nothing-before-the-first-run` | `FIRST_OBSERVED` is not the hire |
| `org-unit-and-manager-not-included` | They are relationships. The core keeps their presence, not their versions |
| `employee-number-reuse-not-detectable` | If a number is given to another person, two people appear as one history |
| `not-observed-is-not-deleted` | See above |
| `no-historical-reconstruction` | Which accounts were associated with the person in the past is not reconstructed |

Nothing limits how long these data are kept. This view makes that visible.

An absence that the core recorded before migration V3, with rules that no longer exist, is not derived: for that person the answer is 503. Every public release has V6 or later.

## Proposing a removal

The path must be [enabled](configuration.md#removal-and-verification). A refusal is `{"error": code}`:

| Code | HTTP | Meaning | What to do |
| --- | --- | --- | --- |
| `no-remediable-finding` | 404 | The last evaluation has no such open G03 finding on a binding | Look at the finding again |
| `source-not-configured` | 409 | This cluster has no executor in the core's configuration | Configure it |
| `binding-not-current` | 409 | The binding is not in the latest complete and fresh discovery | Run a discovery |
| `not-one-service-account` | 409 | The binding has another subject, or several | Correct it by hand |
| `finding-outdated` | 409 | The binding has another subject than when it was judged | Run `governance-evaluate` |
| `not-expressible` | 409 | A name is not printable ASCII | Correct it by hand |
| `already-open` | 409 | This binding has an open remediation | Follow that one |
| `decision-expired` | 503 | The authorization of the request ran out meanwhile | Try again |

**How to read an answer.** `outcome` is what the executor reported. **`conclusion` is the result.** They are not the same thing: `FOUND_ABSENT` means that the binding is gone, not that this operation removed it. `authority` is the address of the authority's page, for a link.

`detail` in an event, when present, says why:

| `detail` | Meaning |
| --- | --- |
| `unknown-to-authority`, `other-document`, `unexpected-state`, `unexpected-outcome` | The authority contradicts the core. The remediation stays open: a person has to look at both ledgers |
| `timed-out` | The verification ended with what it had |
| another code with `NOT_ACCEPTED` | The authority's own reason, for example `not_covered` or `checkpoint_rewound` |

`verification` in the last event is the evidence: the three conditions, `countsFrom` (nothing older was used), the discovery run with its beginning, how many permissions were allowed, denied and unanswered, `gaps` (why the questions do not cover the role) and `stillGivenBy` (the bindings that still give the access).

| `gaps` | Meaning |
| --- | --- |
| `NAMED_ACCESS_LEFT` | Another binding gives the ServiceAccount a part of the role on objects by name. The cluster answers "no" to the question without a name, and the account still reaches those objects. `stillGivenBy` names the binding |
| `OTHER_BINDINGS_UNKNOWN` | The discovery did not completely read what the other bindings give, so the reason above cannot be excluded. With a read plane that may not read ClusterRoleBindings this is always so |
| `WILDCARD` | A rule has `*`: it also stands for names that nobody can list |
| `TOO_MANY` | More than 50 permissions |
| `NOT_EXPRESSIBLE` | A value that cannot be asked |
| `NOTHING_TO_ASK` | The role gives nothing inside a namespace |
| `RULES_UNKNOWN`, `RULES_CHANGED` | The role was not completely observed, or is not the same any more |

## Observation ingest

Bodies are JSON with a declared length, 4 MiB at most by default. Each request may be repeated: an identical one is answered 200 instead of 201.

| Method and path | Content |
| --- | --- |
| `PUT /service/v1/observation-runs/{run}` | Start of a discovery: instance, source, type, mode and planned coverage |
| `PUT /service/v1/observation-runs/{run}/batches/{sequence}` | One batch of observed objects and relationships |
| `PUT /service/v1/observation-runs/{run}/completion` | End and coverage. 202 while the run is being published: ask again with the same body |

With remediation enabled, the same port also answers the access verifier, and only its identity:

| Method and path | Content |
| --- | --- |
| `GET /service/v1/access-reviews` | The questions to ask the clusters |
| `PUT /service/v1/access-reviews/{operation}` | All the answers for one remediation |

Errors are `{"error": code}`. The core checks each request against its own policy for that connector instance. What the connector declares about itself gives it no right.

## Compatibility with the previous release

The administration API is `v1`. A new path, optional parameter or answer field needs no new version, so a client must ignore fields that it does not know. Removing or renaming one, changing its meaning, type or unit, or requiring a new parameter needs a new version. `AdminApiCompatibilityIT` checks part of this against the previous release.

[`m1.5.json`](../backend/apps/core-app/src/test/resources/admin-api/m1.5.json) describes the 12 administration routes of M1.5, an earlier public release that the test still compares with: method, path, parameters, whether each is required, and the fields of the answers with their types. It was not written by hand: the code of that release answered the requests of `AdminApiCompatibilityIT` on a synthetic history. The test sends the same requests to the application of today, on the same history.

| It fails for | It does not notice |
| --- | --- |
| A route that is gone or has another path or method | **Another meaning** of a field or parameter, or another unit |
| A parameter that is no longer read | A value that a field did not have before, for example a new code or state |
| A new mandatory parameter: a request that M1.5 answered is refused | The format inside a string, for example of a time |
| A field that is gone, renamed, or missing in some answers | Status codes and headers of refusals, limits and defaults |
| A field with another type, or null where it never was | The type of what was always null, or in a list always empty, on this history |

New routes, optional parameters and fields pass. A meaning is reviewed by a person: no test here can see it.

**To describe a release again,** in this repository at its commit. Copy `AdminApiCompatibilityIT.java` and `AnswerShape.java` into the same directory of that source tree, then:

```bash
cd backend && ./mvnw -pl apps/core-app -am verify -Dtest=NONE -Dit.test=AdminApiCompatibilityIT \
  -Dsurefire.failIfNoSpecifiedTests=false -Dfailsafe.failIfNoSpecifiedTests=false \
  -Didentivyr.admin-api.record="M1.5@$(git rev-parse HEAD)"
```

The result is `apps/core-app/target/admin-api.json`. Two runs give the same file. After the next release, its description takes the place of this one. **An incompatible change is never solved by editing the description.**

The other contracts are not compared with the previous release. There is no period of support for an old version.
