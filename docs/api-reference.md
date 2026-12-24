# API reference

The interfaces of the core in this source tree. The approval authority has pages for people and a port for services: see [the architecture overview](architecture.md#approval-authority) and [its addresses](approval-authority-addresses.md).

The test `ApiRoutesIT` reads the routes that the running core registers and compares them with the tables below, method and path, in both directions. It also compares the names of the query parameters that a method under `/api/v1/admin` declares. **It does not check** the parameters of `findings` and `changes`, which are read from the request, nor limits, defaults, bodies, fields and status codes: those are kept by hand.

The core has two separate interfaces. Both answer on loopback unless configured otherwise.

| Interface | Address by default | Who calls it | Authentication |
| --- | --- | --- | --- |
| Administration | `http://127.0.0.1:8080` | The console, or an administrator's client | Bearer token of the admin realm, with second factor and the role `platform-admin` |
| Observation ingest | `https://127.0.0.1:8443`, off by default | Read planes | TLS client certificate with a configured service identity |

A path that is not listed is refused, whatever the role. Only the probes `/actuator/health`, `/actuator/health/liveness` and `/actuator/health/readiness` need no authentication.

## Administration

Every successful call is written to the audit ledger **before** the answer. If it cannot be written, the answer is 503 and carries no data. A failure of a permitted call is recorded when possible. An `X-Correlation-Id` sent by the client is kept if it is valid and replaced otherwise.

| Method and path | Parameters | Answer |
| --- | --- | --- |
| `GET /api/v1/admin/session` | | The caller: `subject`, `username`, `roles`, `authenticationLevel`, `authenticatedAt`, `expiresAt` |
| `GET /api/v1/admin/audit-events` | `after` (sequence, default 0), `limit` (1–100, default 50) | `events`, oldest first, and `nextAfter` for the next page |
| `GET /api/v1/admin/ledger/verification` | `checkpointSequence` with `checkpointHash`, or neither | Verification of the whole chain: `status`, counts, `findings`, `limitations` |
| `GET /api/v1/admin/projection/sources` | | `context`, `sources`: state of each source |
| `GET /api/v1/admin/projection/sources/{source}` | | One source and its `coverage` |
| `GET /api/v1/admin/projection/sources/{source}/objects` | `limit` (1–500, default 100), `cursor` | A page of `objects`, with `epoch` and `next` |
| `GET /api/v1/admin/projection/sources/{source}/relationships` | `limit` (1–500, default 100), `cursor` | A page of `relationships` |
| `GET /api/v1/admin/identity/summary` | | Context, sources and counts of one correlation |
| `GET /api/v1/admin/identity/inventory` | | Every identity, principal and reference of one correlation |
| `GET /api/v1/admin/identity/principal` | `source`, `type`, `nativeId`, all required | One account, with its association |
| `GET /api/v1/admin/identity/identity` | `id`, required | One identity, with its accounts |
| `POST /api/v1/admin/observation-runs/{run}/abandonment` | | Closes an open discovery without publishing it. Needs a sign-in at most 5 minutes old |
| `GET /api/v1/admin/access/capabilities` | | What can be asked: sources, subjects, actions, hypotheses |
| `POST /api/v1/admin/access/evaluations` | One question, as JSON | One answer: `CONFIRMED`, `DENIED`, `POTENTIAL` or `UNKNOWN`, with its reasons and limits. A `POTENTIAL` says in `directAccess` what is known of the access without the step. See [Questions about access](#questions-about-access) |
| `POST /api/v1/admin/access/inverse-evaluations` | The same question without a subject | Who has the access. See [Who has this access](#who-has-this-access) |
| `GET /api/v1/admin/governance/findings` | `rule`, `severity`, `state` (`open` by default, `closed`, `all`), `source`, `limit` (up to 200), `cursor` | A page of findings, by severity. |
| `GET /api/v1/admin/governance/findings/{id}` | | One finding, with its history |
| `GET /api/v1/admin/governance/evaluations/latest` | | The last evaluation: controls, and what could not be evaluated |
| `GET /api/v1/admin/governance/evaluations` | `limit` (1–200, default 50), `cursor` | The recorded evaluations, newest first, and `latestSequence`. One that an older version recorded without controls has `readable: false` |
| `GET /api/v1/admin/governance/evaluations/{sequence}` | `limit` (1–200, default 50), `cursor`, for its events | One recorded evaluation: whether it is the latest, its controls, and what it said of each finding |
| `GET /api/v1/admin/governance/changes` | `finding`, `limit` (1–200, default 50), `cursor` | Changes of RoleBindings, and whether the removal path made them. See [Observed changes](#observed-changes) |
| `POST /api/v1/admin/remediations` | `{"finding": key}` | 201: the proposed remediation. Off by default: then these three answer 404. Needs a sign-in at most 5 minutes old. See [Proposing a removal](#proposing-a-removal) |
| `GET /api/v1/admin/remediations` | | The latest 100 |
| `GET /api/v1/admin/remediations/{operation}` | | One, with document, questions, events and evidence |

**Pages of the projection.** `next` is null on the last page. A cursor lasts 10 minutes. If the source changes between two pages, the answer is 409: start again from the first page. The pages of one listing are not one snapshot of the database. For the findings, the 409 comes after another evaluation: two evaluations are never mixed. The list of the evaluations, and the events of one, never give 409: what is recorded does not change, and a newer evaluation is not added to a list already begun.

**Limits of the correlation.** An answer that would exceed the configured number of entries is refused whole, never cut.

| Status | Meaning |
| --- | --- |
| 400 | A parameter is missing or malformed |
| 401 | No token, a token that is not accepted, or a sign-in that is too old for this operation. `WWW-Authenticate` says which |
| 403 | The token is valid and the request is not permitted |
| 404 | The source, account, identity, run, finding or evaluation is not known |
| 409 | The projection, or the last evaluation, changed between two pages, the run is already closed or being published, or the remediation is refused |
| 422 | The answer would exceed a configured limit, or the evaluation was recorded by an older version without its controls and can never be shown |
| 429 | Too many correlations, or the turn of this access evaluation did not come |
| 503 | Database, audit ledger or identity provider not available, or an identity configuration that does not match the sources. Nothing was done |

Errors have no body, with two exceptions: a refused question about an access (`access-refusal/1`) and a refused remediation (`{"error": code}`). The codes are listed below. A rejected token never says which check failed.

## Questions about access

```
POST /api/v1/admin/access/evaluations
Authorization: Bearer <platform-admin>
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

`GET /api/v1/admin/access/capabilities` gives the domains, sources, verbs, hypotheses, limits and the paths that are not modelled.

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

More than 1,000 candidates are refused with `inverse-max-candidates`. The refusals and the one place for a running evaluation are those of the forward question. The [JSON Schema](../backend/apps/core-app/src/main/resources/schemas/inverse-access-evaluation-1.schema.json) describes the format.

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

[`m1.5.json`](../backend/apps/core-app/src/test/resources/admin-api/m1.5.json) describes the 12 administration routes of M1.5, the last public release: method, path, parameters, whether each is required, and the fields of the answers with their types. It was not written by hand: the code of that release answered the requests of `AdminApiCompatibilityIT` on a synthetic history. The test sends the same requests to the application of today, on the same history.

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
