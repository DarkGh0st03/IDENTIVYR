# IDENTIVYR architecture overview

IDENTIVYR is an early-stage identity security project. Its long-term direction is a hybrid identity security platform that governs human and non-human identities across heterogeneous systems. **What exists today is a foundation, run only in a reproducible local laboratory with synthetic data.** This overview describes what is implemented in this repository and what is not. It is not a specification of future capabilities and claims no production readiness.

## How the parts fit together

IDENTIVYR reads who and what can act on a few systems, compares one part of it with a declared approved state, removes one kind of unapproved permission after two people have agreed, and checks whether the access is gone.

```mermaid
flowchart LR
  T[(HR, Kubernetes,<br>PostgreSQL, Active Directory)] -->|read-only identities| R[Read plane]
  R -->|mutual TLS| C[Core]
  D[Declared approved state] --> C
  C --> F[Findings]
  C -->|proposal, no right| A[Approval Authority]
  P((Two people)) -->|second factor| A
  A -->|signed grant,<br>one attempt, 60 s| E[Executor]
  E -->|delete one RoleBinding| K[(Kubernetes)]
  V[Access verifier] -->|is it still allowed?| K
  V -->|answers| C
```

The [demonstration](demo.md) shows the whole path. The proposal is sent from the console. If the console is not running, a script sends it for the person who signs in, and says so.

### Why there are five programs

| Program | Can | Cannot |
| --- | --- | --- |
| Read plane | Read the targets | Change a target; publish without the core's authorization |
| Core | Store what was observed, evaluate, propose | Approve; reach a target |
| Approval Authority | Record the decisions of two people, sign a grant | Reach a target |
| Executor | Delete one approved RoleBinding | Make a grant; create or change anything; delete a protected object |
| Access verifier | Ask the cluster whether an access is allowed | Read or change any object of the cluster |

Each has its own service identity and credentials. Core, authority and executor each have a database server of their own. In the laboratory all of them run on one host, and whoever administers that host is above every one of these boundaries.

### Three rules that explain the rest

1. **What is not known is said.** A source that could not be read, or was read long ago, never makes something compliant and never closes a finding.
2. **A proposal is not a permission.** Only the authority, after two different accounts have confirmed and approved the exact document, issues a grant.
3. **A deleted object is not a removed access.** Another permission may still give the same access. The last question is put to the target, about the access.

## Implemented today

### Runtimes and modules

The backend (`backend/`) is a Maven reactor on Java 25 and Spring Boot. It is a modular monolith with separate runtimes for separate trust boundaries:

| Runtime | Role today |
| --- | --- |
| `core-app` | The core: authenticated administrative API, platform database access, evidence ledger, observation ingestion, the run lifecycle, the current-state projection, the identity derivation, access questions, governance, and the [proposal and conclusion of a removal](#proposal-and-verification) |
| `read-plane-app` | The read plane: runs read-only discovery connectors against a target and delivers observations to the core over mutual TLS |
| `approval-authority-app` | The [approval authority](#approval-authority): people confirm, approve or stop one kind of operation on its own pages. It has its own database and signs the grants |
| `executor-app` | The [Kubernetes executor](#kubernetes-executor): a command that deletes one approved RoleBinding |
| `access-verifier-app` | The [access verifier](#proposal-and-verification): a command that asks the cluster, after a deletion, whether the access is gone |

| Module | State |
| --- | --- |
| `observation`, `connector-spi` | Framework-free observation model and the read-only connector SPI |
| `evidence` | Evidence-ledger contracts |
| `identity` | Framework-free identity derivation over the current-state projection (read-only, nothing persisted); depends only on `model` and `observation` |
| `access` | Framework-free [access result model](#access-result-model): query, result, evidence and composition. Evaluators for [single Kubernetes requests](#kubernetes-permissions), [PostgreSQL privileges and rows](#postgresql-privileges) and [Active Directory group membership](#active-directory-membership), [inverse questions](#inverse-questions), [what an identity reaches and whom it could become](#what-an-identity-reaches), and [access in one step](#access-in-one-step). The [access API](#access-api-and-console-page) uses them all; steps exist for Kubernetes and PostgreSQL only |
| `approval`, `remediation` | [Contracts of one remediation](#contracts-of-a-remediation): the canonical operation, the signed single-attempt grant, the attempt states and the verification rules. The approval authority uses `approval`, the executor and the core use both |
| `governance` | Framework-free [governance rules](#governance-rules) and their findings. The core applies them to discovered data, on command |
| `model`, `authz` | Contracts only; no behaviour yet |
| `platform/security-baseline`, `platform/test-support` | Shared runtime hardening and test support |

Module boundaries are declared in each module's POM and enforced by `backend/architecture-tests` and a CI probe that fails the build on a forbidden dependency (for example the token or persistence stack in a runtime that must not have it).

The frontend (`frontend/`) is an Angular console with administrative sign-in and a read-only [identity inventory](#identity-inventory-console), a page for [access questions](#access-api-and-console-page), pages for the [findings](#findings-in-the-console), the [removals](#removals-in-the-console), the [relations](#graph), the [credentials and the non-human identities](#lists-of-credentials-and-of-non-human-identities), and the [audit events](#audit-events-in-the-console).

### Administrative plane

- A dedicated admin Keycloak and admin PostgreSQL, run with Docker Compose (`infra/admin-plane/`). The realm is defined as code; MFA (TOTP) is required.
- The console signs in with the OAuth 2.0 Authorization Code flow with PKCE. The core is an OAuth 2.0 resource server: authorization is server-side and deny-by-default, with [separate roles](administrative-roles.md) for who reads (`platform-viewer`), who acts (`platform-operator`) and who reads the audit record (`platform-auditor`), and the authentication-context claim is verified on the server.
- `platform-admin`, the only role of v1.0, still exists and holds all these rights. Who has it acts and reads the record of it, until somebody takes it away.
- **The channels between the programs, the databases and Keycloak are encrypted, and both ends are checked; the browser speaks HTTP** with the console, the core and the approval authority, on the same computer only: the programs refuse another address. See [Channels](channels.md).
- **Requests are limited** for each person and address, at the core and at the authority. How often one halts or revokes is not limited; about seven accounts together can still take the places kept for it. See [Limits on requests](request-limits.md).
- The two administrative mutations (abandoning an observation run, proposing a removal) require recent step-up authentication, confirmed with the identity provider, and are recorded in the evidence ledger in the same transaction.

### Platform database and evidence ledger

- `platform-db` is a dedicated PostgreSQL with separate owner, migration and runtime roles. The schema is managed by Flyway migrations `V1` to `V17` (there is no `V11`) in `backend/apps/core-app/src/main/resources/db/migration/`.

- The core, the authority and the executor reach their databases with TLS and accept one certificate only. They never send the password itself. Backups, that of Keycloak included, the replacement of credentials and the metrics are in [Hardening, backup and recovery](hardening.md).

#### Evidence ledger

The ledger is append-only and SHA-256 hash-chained. It audits the admin API fail-closed and has authenticated read and verification endpoints. Its documented limits: a compromised runtime can append fabricated events; privileged database roles can rewrite the ledger; verification cannot detect a full rewrite or the truncation of the newest events without an external checkpoint. Independent checkpoint anchoring is required before any security-critical evidence relies on it.

#### Audit events in the console

The page lists the audit events of the core, 50 at a time and oldest first, with the content and the hashes as they were recorded. On request it verifies the chain, also against a position that somebody wrote down earlier outside the database.

- **The list is not everything that was done.** Of a removal it shows only the proposal. Approvals are in the authority's ledger, which has [pages of its own](approval-authority-addresses.md) for the people who sign in there. Deletions are in the executor's, which no page shows. The page says so.
- **An intact chain is not true events.** A compromised core can record false events in an intact chain. Without a position written down elsewhere, the chain is compared only with itself. The page says both.
- **Who sees it:** `platform-auditor` and `platform-admin`.
- **Who looked at an account, a group or a person** can be asked. The ledger names what was looked at with a digest made with a key. "Nobody looked" is never the answer: see [the guide](who-looked-at-an-account.md).
- **Changes made in Keycloak and the comparison with the authority's record** are here too, if somebody runs [the checks](administrative-roles.md#3-check-it-periodically).
- **Limits:** a [search](api-reference.md) compares whole values, such as the actor, the outcome or the time, and one request examines at most 25,000 records. The content of an event is not searched, and there is no export. Every reading is itself recorded as an event. Finding the latest events reads the whole ledger. No real screen reader was used.

### Observation and discovery

- **Observation model:** observation runs, coverage with explicit boundaries (`source`, `cluster`, `namespace:`, `database:`, `schema:`, `subtree:` partitions), consistency classes, provenance and uncertainty, versioned facts, and explicitly unsupported capabilities. Nothing is deleted implicitly. A negative observation ("not seen") is recorded only from a complete run of an equivalent scope, and never as proof of deletion.
- **Ingestion:** the read plane delivers to a separate core listener over mutual TLS 1.3 with exact service identities. The core authorizes every connector instance (source, type, modes, partitions, object types, capabilities, consistency, pinned source identity) and revalidates on every batch and on completion.
- **Asynchronous completion** (design record ADR-047): the core stores the completion of a run and answers `202`, received and not yet published. A worker of the core then publishes the whole run in one transaction, after checking the authorization again. The connector repeats the request until it reads the outcome, and reports success only for a published run. If its wait ends first, it says that the outcome is pending (exit status 7); the run may still be published. Update the read plane before the core: an earlier read plane reports a failure when it receives `202`.
- **Read-only connectors:** `hr-csv` (HR export), `kubernetes` (namespaces, service accounts, roles, bindings), `postgresql` (roles, memberships, ownership, ACLs, default privileges, row-level security metadata), `active-directory` (users, computers, groups, OUs and memberships, against Samba AD), [`keycloak`](enterprise-keycloak.md) (a realm of the organization, not the one of the administrators) and [`midpoint`](midpoint.md) (people, roles and assignments, for one directory).
- **Off by default:** the [workloads](kubernetes-workloads.md) of Kubernetes, with who runs as each ServiceAccount; the dates of the directory accounts, for the [list of the credentials](credentials-report.md); whom a Keycloak realm trusts, its accounts and its clients. Each guide says what the setting shows and to whom, before how to turn it on.
- **Run lifecycle:** failed, rejected, interrupted and abandoned runs are told apart; an unauthorized request never terminates or changes a valid run; closed runs are immutable.
- **Applicability view:** a read-only view separates currently observed relationships from unknown ones and from references to endpoints no longer observed. It is an intermediate view; consumers use the current-state projection (below).

### Laboratory

All environments are disposable and synthetic. `tools/synthetic-org/` generates a deterministic fictional organization. The labs (`infra/admin-plane/`, `infra/kubernetes-lab/`, `infra/postgresql-lab/`, `infra/active-directory-lab/`, `infra/enterprise-keycloak-lab/`, `infra/midpoint-lab/`) create, verify, discover and tear down their targets, including checks that forbidden operations are denied by the target. See the [lab guides](lab/).

### Continuous integration

Twelve CI jobs build and test the backend and frontend, probe module boundaries, run every lab lifecycle, scan dependencies (OSV-Scanner), container images (Trivy, with the [exception process](security/container-image-findings.md)) and secrets (Gitleaks), and produce CycloneDX SBOMs. See [development setup](development-setup.md#5-continuous-integration).

## Current-state projection

Accepted with M1.4b (design record ADR-042). The current-state projection is a read-only evaluation of what the observation history supports now, and of what it does not:

- **Computed at read time** by framework-free rules in the `observation` module (`CurrentStateProjection`, `ProjectionRules`), in one `REPEATABLE READ, READ ONLY` database transaction per evaluation. It adds no migration, no materialized state and no cache.
- **Four dimensions kept apart** per source, object and relationship: discovery health, freshness, coverage and identity confidence, each with stable reason codes and run provenance. There is no Boolean "current" flag and no score.
- **Applicability** of objects and relationships: `CONTEMPORARY`, `UNCERTAIN`, `UNKNOWN`, `NOT_OBSERVED_IN_COMPLETE_RUN` or `HISTORICAL_ONLY`. A relationship's endpoints are evaluated; a relationship whose endpoints come from different consistency scopes is `UNCERTAIN`; a fuzzy observation is never promoted. A negative observation is still recorded only by the existing conservative policy and is never proof of deletion.
- **Item evidence:** an item's own age and the consistency of its own observation come from the run that last observed it (or that recorded its negative observation), reported apart from later coverage of its entry. A historical negative observation keeps its own age.
- **Bounded history:** the number of runs listed per source is a presentation bound only; identity confirmation, conflicts and unsuccessful attempts are selected from the whole history. Runs with tied times are reported (`run-order-ambiguous`) and resolved towards the weaker conclusion: an item observed by one of several runs tied at its entry's latest coverage is at most `UNCERTAIN`. A `FAILED` run that reports the accepted source identity confirms the identity and refreshes nothing.
- **Freshness** is measured on the core's clock from the receipt of the run's start, so a delayed publication never looks new. Thresholds are configurable per connector type and per source (`identivyr.projection.freshness`); the built-in values are lab defaults.
- **Read surfaces:** four read-only, audited `GET` endpoints of the admin API under `/api/v1/admin/projection/sources` (for the [roles](administrative-roles.md) that read), and the `projection-report` command used by the lab lifecycles (see the [admin plane guide](lab/admin-plane.md#current-state-projection-checks)).
- **Pagination:** HMAC-protected, bounded keyset cursors. Pages are separate transactions, not one snapshot: a continuation re-evaluates the latest evidence at the first page's evaluation time, and is accepted only while the evidence epoch (closed runs and configuration) is unchanged; otherwise it is refused (`409`). Open runs do not affect items. No historical reconstruction of a past database state is provided.

**Validation in this tree:** an independent expected-results matrix (`backend/apps/core-app/src/test/resources/projection/expected-results.csv`, checked by `CurrentStateProjectionIT` against a real PostgreSQL), guarantee and API integration tests, unit tests of the rules, configuration and cursors, and the projection checks of the four lab lifecycles. Performance measurements are opt-in (`ProjectionPerformanceIT`, `-Didentivyr.projection.performance=small,medium,large`) and indicative for the measuring host only.

**Known limitations of the projection:**

- Projection-only measurements do not establish end-to-end support at larger scales. Publishing a large run is slow: with the real Kubernetes connector at the Medium profile (at least 12,500 objects and 50,000 relationships), a publication took between 31 and 79 seconds in six discoveries on one workstation. The connector no longer waits for it in one request, and all six ended correctly. [Later measurements](#load-that-was-measured) had up to eight sources of this size at the same time. For the Large profile see [Large sources](#large-sources).
- Each page looks once at the coverage of every run that the source ever had, so its time grows with the number of discoveries: with a generated Kubernetes source of 20 namespaces, from 0.05 seconds after one discovery to 0.36 after 1,000; with 40, 0.40 seconds after 500. More discoveries were not measured. A read that exceeds the statement timeout fails and reports nothing.
- The projection reports evidence and its limits; it does not correlate identities across sources (the identity derivation does, above) and does not analyse effective permissions. Stale, fuzzy, unavailable or unresolved evidence is never definitive evidence of an authorization.
- Freshness thresholds are lab defaults, not production guidance; there is no observation retention policy.

M1.4b also includes a narrow correction of the run-abandonment lifecycle: when a database lock or statement timeout derived from the administrative decision's remaining lifetime fires before the JVM clock reaches the deadline, the request is classified as an expired authorization decision rather than a store failure. Other database failures are unchanged.

## Identity derivation

Accepted with M1.4c (design record ADR-043). The identity derivation is a read-only, query-time evaluation over one current-state projection session, by framework-free rules in the `identity` module (which depends only on `model` and `observation`; the module boundary checks enforce it). Nothing is persisted: it adds no migration, no materialized state and no cache.

- **Entities kept apart:** *organizational identities*, anchored on the configured authoritative HR source (one per employee record); *principals*, the accounts and roles that systems report (Active Directory users, computers and groups; PostgreSQL roles; Kubernetes service accounts); and Kubernetes binding subjects, kept as *reference occurrences* and never merged into a principal.
- **Association, not ownership:** an association says that a principal is the account of an organizational identity, on stated evidence. Ownership (who is responsible for an account, in particular a non-human one) is a different relationship and is not derived. An ownership declaration is not, by itself, independent evidence of account-to-person identity association.
- **Two dimensions per association:** an outcome (`CONFIRMED`, `CANDIDATE`, `AMBIGUOUS`, `UNRESOLVED`, `UNSUPPORTED`, `NOT_APPLICABLE`) and the evidence currency taken from the projection (`CONTEMPORARY`, `UNCERTAIN`, `UNKNOWN`, `HISTORICAL`), with reason codes. There is no score and no tie-breaker. Only `CONFIRMED` × `CONTEMPORARY` is definitive (`definitiveCurrent`); a confirmed association on older or uncertain evidence is reported as such, never as current.
- **Correlation rules are configuration.** A *trusted binding* names the directory source, the HR source and the supported identifier attributes, and carries a non-secret approval reference, recorded as a decision rather than as proof. It is a laboratory-only trust assumption and is disabled by default. A *candidate rule* on the same attributes yields `CANDIDATE` at most. With no rule enabled, directory users are `UNSUPPORTED`. `CONFIRMED` therefore means an association derived under an explicitly configured authority assumption, not an independently verified fact.
- **Ambiguity is preserved.** Contradicting identifiers, contradicting rules, and an identifier claimed by several potentially current principals of one source give `AMBIGUOUS`, with every claimant listed. A set of principals sharing one identifier is represented once, as a shared claimant group, so it is never resolved by picking one.
- **Unique-claimant residual risk.** An account that is the only claimant of an existing person's identifier carries the same evidence as that person's own account, and is `CONFIRMED` under a trusted binding. The evaluator cannot detect such a spoof from the evidence it reads. The laboratory measures this case separately, against an independent ground truth (see the [admin plane guide](lab/admin-plane.md#identity-derivation-over-hr-and-active-directory)).
- **Identifiers:** identity identifiers are a canonical encoding of the HR anchor (versioned, SHA-256, Base32), not an anonymization. Results carry an evaluation context (the enabled rules and their approval references, from which the configuration digest can be recomputed; bounds are not part of it), a semantic digest and a content digest.
- **Kubernetes references** keep every observed link of a binding subject to a ServiceAccount object (for example after the ServiceAccount was deleted and re-created with a new UID), each with its own state (current, uncertain, historical, unresolved). None is selected, and no link establishes a principal.
- **Bounded query-time evaluation:** sources, objects, relationships, anchors, principals, claims, result size (nested entries included), nested evidence per entry, evaluation time and concurrent API evaluations are bounded. Nested sizes are checked before they are built. The time bound is checked through correlation and digest construction; a database query in progress is bounded by the runtime database role's statement timeout instead. An evaluation or a response that would exceed a bound is refused as a whole, never returned partially. The defaults are laboratory configuration (for example 2 concurrent API evaluations and an inventory listing of at most 5,000 entries), not capacity statements.
- **Read-only administrative API:** four audited `GET` endpoints under `/api/v1/admin/identity/` (`summary`, `inventory`, `principal`, `identity`; for the [roles](administrative-roles.md) that read), and the `identity-report` command used by the identity lab. There is no write endpoint and no manual decision. No display name, directory account name, distinguished name or e-mail address is returned; a Kubernetes binding subject's kind, name and namespace are, as they are its only identity.

**Supported today:** Active Directory users correlated with HR employees by an AD-asserted employee identifier (`employee_id`, `employee_number`), under a trusted binding or a candidate rule; Active Directory computers and groups, PostgreSQL roles and Kubernetes service accounts classified as principals; Kubernetes binding subjects as references.

**Not supported:** correlation of PostgreSQL and Kubernetes principals; detection of employee-number reuse in HR; non-human identity ownership, credentials and resources; outcome history and manual correlation decisions; any other identifier or matching technique (no names, no fuzzy matching).

**Validation in this tree:** an independent expected-results matrix (`backend/apps/core-app/src/test/resources/identity/correlation-expected-results.csv`, checked by `CorrelationExpectedResultsIT` against a real PostgreSQL), unit tests of the rules, identifiers, configuration, bounds and mutations, and API tests of authorization, audit and refusals. The combined HR and Active Directory laboratory (below) is run locally, not in CI. Its results are controlled laboratory measurements on synthetic data: they show how the evaluator behaves on seeded cases and against a ground truth, and are not accuracy figures for real directories. Performance measurements are opt-in (`IdentityPerformanceIT`) and use larger stress fixtures than the synthetic organization (see the lab guide); they are indicative for the measuring host only and are not scalability guarantees.

## Access result model

Design records ADR-044, ADR-045 and ADR-046. The `access` module defines what an answer to "can this principal perform this action on this resource?" may say. **The evaluators below each answer one question about one source. None says alone that somebody can or cannot reach data.**

- **Outcomes cannot be mixed up.** Each outcome is its own type, with the evidence it needs. An outcome of access carries a *witness*, an ordered derivation from the subject to the resource. An absence of access can be stated only when the coverage it relies on is complete enough; otherwise the answer is unknown.
- **Three layers** are evaluated apart and composed. A layer that was not evaluated is unknown; it cannot be left out.
- **The type is not the proof.** It guarantees the shape of a derivation, not that a rule of the target was applied correctly. Every evaluator must demonstrate that. A kit of property tests with deliberately broken evaluators (test code) is there for that purpose.
- **Loading of facts:** `SourceLoader` in the core reads whole sources in one projection session, within configured bounds (`identivyr.access.loading`), or refuses. For the evaluation of the rules it leaves out the largest sources until the rest is within them, and names what it left out. The defaults are laboratory values.

### Kubernetes permissions

Design record ADR-048. The evaluator answers whether a user name or ServiceAccount may make one request, according to the RBAC objects that were observed. A local command, `access-report`, asks it one question.

- `CONFIRMED` carries the derivation through binding and role. `DENIED` needs complete coverage of everything that could grant. A question that no API server can receive is refused.
- No decided answer is better than `UNCERTAIN`, because roles and bindings are read at different moments.
- The groups of a user are not observed. A negative answer about a person needs declared groups, and is conditional on them.
- **Compared with a real API server.** For generated roles and bindings, the evaluator and Kubernetes were asked the same questions, on 1.37.0 and on 1.36.8. Where all groups were known, there was no disagreement in 59,453 and 60,208 questions; 7,225 and 7,473 of them were confirmed. In about one sample in fifty the facts came through the real connector and the core. Deliberate mistakes in the rules and in the connector show that the comparison can see an error. The tools and results are in `infra/kubernetes-lab/` (`k8s_differential.py`, `results/`).
- **What that does not show.** The questions use a small vocabulary, without custom resources, and most answers were denials. The API server had no nodes and no webhook. The comparison is run by hand, not in the CI.
- **Limits.** Webhooks, admission control, `bind` and `escalate` are not evaluated.

#### Access in one step

Design record ADR-055. A second evaluator answers `POTENTIAL` when a subject does not have the access, but could get it in one step: by creating a pod that runs as a ServiceAccount, or by impersonating a ServiceAccount. The [access API](#access-api-and-console-page) asks it together with the direct evaluator, and tells what is known of the access without the step.

- The steps were really taken on a disposable cluster, Kubernetes 1.37.0: 30 cases by hand, and 3,000 questions on generated permissions without a wrong answer. The comparison is run by hand.
- **Limits.** One step only, inside one cluster. A namespace that would refuse the pod still gives `POTENTIAL`. Whoever may create a token for a ServiceAccount can act as it: this is named among the limits of the answer, not evaluated.

### PostgreSQL privileges

Design record ADR-049. The evaluator answers whether a role holds one privilege on a database, schema, relation, sequence or column, through ownership, grants, inherited roles, `PUBLIC` or predefined roles. The [access API](#access-api-and-console-page) offers it.

- **It is about the privilege, not the rows.** `CONFIRMED` on `SELECT` does not say that the role can log in, use the schema or pass row security. `DENIED` does not say that the data is out of reach: each one lists what it leaves open, such as a possible switch to another role.
- It was compared with PostgreSQL 16 to 19 on generated clusters, without disagreement in 619,764 decided questions. That is no proof: a generator finds only what it can generate. The comparison is run by hand, not in CI.
- **Limits.** Functions, types, foreign servers and large objects are not evaluated. A database that discovery cannot enter gives `UNKNOWN`.

**Access in one step.** Another evaluator answers `POTENTIAL` when a role does not have the privilege, but could get it by one `SET ROLE` or by granting itself a role that it administers. The API asks it, like [the one for Kubernetes](#access-in-one-step). Every step was really run on PostgreSQL 16 to 19: no wrong answer in 1,299,070 decided questions on generated clusters. It is about the privilege alone, and one step only.

**Rows.** A second evaluator asks whether a role, logged in as itself, can read, insert, update or delete rows of a relation. It answers for three layers apart: the privileges, row security, and the login. The [access API and the console page](#access-api-and-console-page) ask it.

- `CONFIRMED` always rests on an assumption about how the login is admitted, so it is never definitive.
- A policy that applies, a view, a materialized view and a grant on single columns give `UNKNOWN`: their content is not evaluated.
- It was compared with PostgreSQL 16 to 19: every statement was run by the role itself. There was no disagreement in 48,517 decided questions out of 107,168 asked. The comparison is run by hand.
- **It can be wrong** where a role or a database has settings of its own, such as `ALTER ROLE … SET role`, or on a server in recovery: these are not observed.

### Active Directory membership

Design record ADR-050. The evaluator answers whether a user, computer or group is a member of a group of the same domain, directly or through other groups, primary group included. The answer is about the stored membership: not about the token of a logon, nor about access to anything. The [access API](#access-api-and-console-page) offers it.

- `CONFIRMED` carries the shortest derivation. `DENIED` needs complete coverage of every group that can lead to the target. Everything else is `UNKNOWN`, with what is open.
- **A denied read is not an absence.** The connector (since version 0.2.0) checks in the security descriptors whether its identity may read what the server did not return. What it cannot prove readable makes the run partial, and the answer `UNKNOWN`. What an earlier version recorded decides nothing until a new discovery is published.
- One list, account or container that cannot be read makes the run partial, and then no `DENIED` is given for it.
- **A member from another domain** is recorded, but not who is behind it (connector since 0.3.0). Nobody is denied about its group, or about the groups above it. The other groups are not affected.
- **Limits.** Compared with one Samba domain controller and synthetic data only. Trusts, SID history, time-limited memberships and groups the server computes are not evaluated.

### Inverse questions

Design record ADR-055. "Which observed subjects have this access to this resource", for one source. The [access API](#access-api-and-console-page) and a local command, `inverse-access-report`, ask it, and so does the console. It does not look for access in one step. It tries every subject that it knows with the evaluator above.

- **The list is not everybody.** When somebody who is not in the list could have the access, the answer says so before the list. For Kubernetes and Active Directory this is always the case.
- A source with more than 25,000 candidates is refused, and gets no partial list (1,000 in v1.0).
- **The work for one question is limited.** When it is spent, everybody who was not evaluated is named as such, and never counted as denied. **For Active Directory this is most of them in a large source:** in a directory with 10,000 candidates 9,325 were not evaluated. Ask about one subject to know more.

### What an identity reaches

Two lists that start from the identity. Both are asked through the [access API](#access-api-and-console-page), and are about what the last discoveries saw.

- **[What it reaches](api-reference.md#what-an-account-reaches):** of a Kubernetes ServiceAccount the rules, of a PostgreSQL role the privileges, of an account of Active Directory the groups, and not what they permit. Direct access only.
- **[Whom it could become](api-reference.md#chains-of-steps):** up to six steps of its own, for Kubernetes and PostgreSQL. Every line is possible and nobody tried it.
- Each answer says whether something can be missing, and why. For Active Directory the list is never complete.
- **The chains are a map for an attacker.** Whoever may read the console can ask for them. This risk is described and nobody has accepted it.

### Access API and console page

Design record ADR-056. Administrators can ask one forward question about Kubernetes, PostgreSQL privileges or Active Directory membership: `POST /api/v1/admin/access/evaluations`. `GET /api/v1/admin/access/capabilities` says which sources, questions and limits exist. The console page asks all the questions of this section. `POST /api/v1/admin/access/inverse-evaluations` asks an [inverse question](#inverse-questions). More questions exist: [what a role can do with the rows of a PostgreSQL relation](api-reference.md#the-rows-of-a-postgresql-relation), and [what an identity reaches or could become](#what-an-identity-reaches).

- **Every answer carries its reasons, its limits and where the evidence comes from.** `definitive` says whether the outcome is an established fact. For Kubernetes it is always `false`.
- **A refusal is not an answer.** It has its own format and says that nothing was concluded.
- Nothing is saved or exported. The audit records that a question was asked, with a digest and not its content. The console keeps the question in memory only.
- One evaluation runs at a time in an instance. Eight more wait for their turn, one for each account and at most 30 seconds; the others get 429.
- **A question about a person** needs exactly one definitive account in the source. That needs a trusted identity rule, which only the synthetic laboratory may have.

**Limits:** no real screen reader was used in the tests of the page. `POTENTIAL` is about one step, for Kubernetes and PostgreSQL privileges only; longer chains are a question of their own. A long list is written 200 lines at a time. An answer is as good as its evaluator and its last discovery.

## Governance rules

Design record ADR-051. The `governance` module compares what was observed with a declared desired state, one JSON file kept under version control. The core's command `governance-evaluate` applies it to the last published discoveries and stores the result. It runs when somebody starts it, or [at an interval](#at-an-interval). Eight read-only endpoints under `/api/v1/admin/governance/` show the findings, one finding with its history, the last evaluation, every recorded evaluation, one of them as it was then, every attempt to evaluate, also those that failed, [who made a change](#changes-outside-the-removal-path), and [who answers for the non-human identities](#lists-of-credentials-and-of-non-human-identities). The console has [pages for the findings](#findings-in-the-console). Ten rules exist. The new parts of G02, G03 and G04, and the rules from G06 on, look only at what the declarations list:

| Rule | Finds |
| --- | --- |
| G01 | An account still enabled in Active Directory whose holder has left, according to HR |
| G02 | A non-human identity without a declared, valid owner; on the PostgreSQL servers listed, also a login role that nobody answers for, or whose declared person has left |
| G03 | A Kubernetes RoleBinding that differs from the declared ones; in the clusters listed in full, also a ClusterRoleBinding, and a declared binding that is not there |
| G04 | A member of a privileged Active Directory group that is not declared; of the groups listed in full, also a declared member who is not there |
| G05 | Objects or sources that the other rules could not evaluate |
| G06 | An enabled directory account that leads to no person in the HR data |
| G07 | A person in two groups declared incompatible. With real data it lists whom it cannot judge, and accuses nobody |
| G08 | A membership or privilege of a PostgreSQL server that differs from the declared ones |
| G09 | A membership of a directory group, entrusted to midPoint, that midPoint did not decide, or that it decided and is not there ([midPoint](midpoint.md)) |
| G10 | A password or an account that is expired, about to expire, too old or without an expiry, against the declared policy |

- **Uncertain evidence is never compliant.** Every object gets an outcome. Only current evidence gives a violation or a compliant one; otherwise the object is `NOT_EVALUABLE`, and G05 counts it. So is a source that [exceeds a limit](using-governance-and-remediation.md#a-source-that-exceeds-a-limit); the others are judged.
- **A rule can be disabled or given another severity** in the declarations, with a reason and an approver. A disabled rule closes nothing: its open findings become `NOT_VERIFIABLE`, and every answer counts its controls among those that could not judge. G05 cannot be disabled.
- **Exceptions** cover one condition of one finding until they expire. G05 accepts none.
- **An append-only history.** Each evaluation adds its findings and what changed; the state of a finding is derived from it. The database refuses changes and deletions, also by the owner of the tables. A database superuser can still disable that; the evidence ledger then disagrees.
- **A finding closes only on evidence.** After a failed, partial or old discovery it stays open, as `NOT_VERIFIABLE`. "Closed because absent" means no longer in the perimeter that is read.
- **Every answer of the API says what could not be evaluated**, and which sources have changed since the evaluation: a short list is never "all is well".
- **G04 asks the membership evaluator**, so a member through another group is found too. What a connector before 0.2.0 read decides nothing: run a new discovery first. A foreign member or a contact in a privileged group keeps the rule not evaluable. It is meant for a few, small groups.
- **Tested** in a laboratory with HR, Samba Active Directory and Kubernetes: 14 of 14 seeded violations found, no false positive. The laboratory is run by hand (`admin-plane.sh governance-lifecycle`), not in the CI. G08, G09 and G10 were tried on real PostgreSQL servers, on a Samba directory and on midPoint 4.11.2.
- **Limits.** There is no retention: the history grows with every evaluation. [How much memory](configuration.md#memory-of-governance-evaluate) the command needs was measured with 7,500 people, on one machine. ClusterRoleBindings are examined only for a cluster whose bindings are all declared. An account that cannot be associated with a person is reported only for a directory listed for G06. G03 compares the kind and name of a role, not the permissions it grants. G08 does not see privileges on single columns, functions and types. G09 believes what midPoint says of itself. G10 has no default policy.

### At an interval

`infra/admin-plane/periodic.py PLAN` repeats a cycle: the discovery of each source, then the evaluation. It is a program outside the core, and holds no credential. A discovery that fails closes no finding, and a cycle never overlaps the one before. An evaluation that left something out because a source exceeded a limit is `incomplete` in the journal, and the program then ends with status 1. `periodic.py --help` lists the fields of the plan.

**Limits:** it needs Linux or WSL. Nothing starts it at boot, and the program itself tells nobody when a cycle fails: the journal shows it, and [the watch](watch.md) can turn it into an alarm. It does not renew a credential that expires, such as the Kubernetes token of the lab after ten minutes.

### Findings in the console

Three read-only pages show the findings with their filters, one finding with its history, and the last evaluation.

- **"No open finding" always comes with what could not be evaluated.** Before the first evaluation the pages say that there was none, and show no count.
- An answer that contradicts itself is shown with a warning, never made to look consistent.
- **Limits:** the pages change nothing. From a finding of G03 one can [propose a removal](#removals-in-the-console). No real screen reader was used in the tests.

### Posture

The page **Posture** puts together four readings of the API: the open findings by rule, what could not be evaluated, the age of the sources, and the corrections. It gives no score and no overall judgement.

- **"Not read" is not zero:** a part that cannot be read says so, and the others stay.
- **"No open finding among what could be evaluated"** speaks only of what was evaluated.
- **"At least 200"** means that the rule has more open findings than one answer holds.
- **A rule that the console does not know** is counted and listed by its number. Update the console together with the core.
- **Limits:** it does not count the identities, and it is no measure of risk. Corrections beyond the latest 100 are not counted.

### Reports

Commands of the core write reports from the last discoveries: [who answers for each non-human identity](reports.md#who-answers-for-what), [who holds a privileged access](reports.md#who-holds-a-privileged-access) in Kubernetes, PostgreSQL and Active Directory, [which credentials exist and when they expire](credentials-report.md), [which workloads run as each ServiceAccount](kubernetes-workloads.md), and [whom a Keycloak realm trusts](enterprise-keycloak.md). A command leaves no trace in the audit record.

### Lists of credentials and of non-human identities

Design record ADR-066. Two pages of the console and the API behind them.

- **Credentials:** what was observed about passwords and Secrets, whose they are and when they end. Never a password, a hash or a key: the core does not have them. A Secret that an account names is not read, and may not exist.
- **Non-human identities:** who is declared to answer for each service account, computer and PostgreSQL role, as the last recorded evaluation saw them. The page says first of which evaluation the list is, and what makes it old. Nobody verified the declarations.
- **What was not read comes before the list.** An empty list is never "no credentials", and "nobody is declared" is not a violation by itself.
- **Limits:** no judgement, no export and no automatic refresh. A realm of Keycloak is named as not covered. The name that somebody searches is in the address of the request to the core: a proxy that logs addresses keeps it. Each reading is in the audit record.
- **Risks that nobody has accepted:** the list of the passwords that are old or never expire helps an attacker too. The register keeps the identifier of a person who was taken out of the declarations until the next evaluation that succeeds, and the name of a PostgreSQL role, which can be a person's, for as long as the source shows it. It proves nothing against somebody who controls the database.

### Graph

The page **Relations** draws the relations that were observed around an object, in both directions, and opens one object after another. The [API](api-reference.md#the-neighbours-of-an-object) gives one step at a time.

- **A line is not an access.** A path does not say that an account can use a resource, and no path does not say that it cannot.
- **"No relation" always comes with what was read.** For Kubernetes the page almost always says that none cannot be concluded.
- The list says the same as the drawing, and everything can be done from it with the keyboard.
- **Limits:** 60 objects in view, no search and no path between two objects. The address of the page holds the identifiers of the objects that were opened, and stays in the history of the browser. The page makes it quick to see everything that is linked to one person: this risk is described and nobody has accepted it.

### Changes outside the removal path

The API compares consecutive evaluations and says for each changed RoleBinding whether the executor deleted it, whether the cluster changed in another way, or that the records do not prove either. It covers only bindings that are or were a finding of G03. Who made a change outside the path is never known: IDENTIVYR does not read the audit log of the cluster. See [the API reference](api-reference.md#observed-changes).

## Contracts of a remediation

The modules `approval` and `remediation` fix what the core, the [approval authority](#approval-authority) and the [executor](#kubernetes-executor) must share.

- **One operation only:** the deletion of a Kubernetes RoleBinding that has one ServiceAccount as its one subject. Its document has one canonical form, and its SHA-256 digest identifies it.
- **Grant:** a permission for one attempt of one operation by one executor, for at most 60 seconds, signed with Ed25519 (JDK implementation) as a compact JSON Web Signature. The verifier does not know whether a grant was already used: the executor records that in its own ledger before it acts.
- **Outcome is not verification.** An attempt whose answer was lost is unknown until the target has been observed. Whether the access is gone is established only by observations made after the attempt.

## Approval authority

Design record ADR-052. `approval-authority-app` is the only place where an operation is confirmed, approved, revoked or halted, and the only issuer of grants. The core is treated as hostile: it may propose, and nothing else.

- **Two people.** The requester signs in at the authority and confirms the request, so the core cannot name someone else. Another person, with the approver role, decides. Nobody approves their own request, even with both roles.
- **Its own pages**, on their own host name, without scripts. No token of the console is accepted. Every decision needs multi-factor authentication not older than five minutes, and Keycloak confirms the session, the account and the role at that moment.
- **Its own database server** (`approval-db`), with its own roles and hash-chained ledger. The database checks the essential rules again.
- **Grants on request.** The executor asks over mutual TLS; this port is off by default. One grant is one attempt, for at most 60 seconds, and at most three attempts. A new attempt needs the outcome of the one before.
- **Stopping is easier than approving.** A revocation or a halt works while Keycloak is down. A grant already issued stays usable until it expires.
- **What may be granted is the authority's own configuration.** Without configured targets, every operation is refused.

Commands: `migrate` applies its migrations, and `verify-ledger` checks its ledger. To run it, see the [laboratory guide](lab/admin-plane.md#the-approval-authority).

**Limits:**

- Only accounts of people whom an operator has declared (`people`) can take part in an approval, and the declaration is believed: one person declared as two can approve their own request.
- Whoever controls the authority's database server can rewrite decisions and ledger together. There is no independent copy.
- The signing key is a file. Whoever steals it can forge grants until the executors drop the key.
- One-time codes can be phished. Whoever controls Keycloak can create two people.
- The page shows what the operation is. It cannot prove that the permission is unauthorised, and the core's description of the impact may be false.

## Kubernetes executor

Design record ADR-053. `executor-app` holds the only credential that can change a target. Its `execute` command opens no port, does one pass and ends. Without a command it only answers health checks. It asks the authority for work and takes nothing from the core.

- **One deletion, exactly as approved.** It verifies the signed grant and the document, reads the binding, compares it, and deletes it with the UID and version just read. A binding that was recreated, changed or protected is not deleted.
- **A lost answer is never repeated blindly.** The attempt stays unknown until the cluster has been observed. If the binding is gone, the outcome is "found absent", not "applied by us".
- **Its own database** (`executor-db`) records each grant as used before anything is sent.
- **Few permissions.** In the lab: `get` and `delete` on RoleBindings of the covered namespaces, and `get` on `kube-system`. An admission policy of the cluster also refuses protected bindings.
- **Halt.** The authority's halt, and a local file.

Commands: `migrate`, `execute`, and `abandon` for a person who takes over an unknown attempt.

**Limits:**

- Its own laboratory uses a stand-in for the authority. The whole path was tried with the real one, on one Kubernetes version and one node.
- Whoever steals the cluster token can delete, without approval, ordinary RoleBindings of the covered namespaces while the token lasts (ten minutes in the lab).
- The admission policy depends on the cluster's administrator. The executor cannot see whether it is there.
- A process suspended just before it sends the request can still delete later, after a revocation or a halt. Only the approved binding can be deleted.
- Whether a workload needs the access is for the people who approve to judge.

## Proposal and verification

Design record ADR-054. The core writes the proposal, follows it at the authority, and says how it ended. It is off by default.

- **The request names a finding and nothing more.** The core writes the document from its last complete discovery. It refuses a binding that it no longer sees, that has another subject than one ServiceAccount, or that already has an open proposal.
- **A deletion is not a result.** The core concludes on three conditions: the binding is absent, it was not created again, and the cluster denies every permission that the role gave. Evidence that began less than 10 seconds after the outcome does not count.
- **The access verifier asks the cluster.** Its identity may create a `SubjectAccessReview`, and nothing else.
- **Conclusions:** `VERIFIED`; `NOT_SATISFIED`, with the bindings that still give the access, if they were found; `PARTIALLY_VERIFIED` when a part cannot be told, for example because the role has a wildcard; `UNKNOWN`. After 24 hours the core concludes with what it has.
- **A conclusion does not close the finding.** Only the next governance evaluation does.
- **Security tests of this path:** the catalogue of attacks and failures gave the expected results in the laboratory, on 24 December 2026 on the source of v1.0 and on 25 December on the first work after it, on the authority, the executor, the core and the verifier, on one Kubernetes version and one machine. See [the tests and what they leave open](security/remediation-tests.md). The project ran it itself: it was not an independent audit, and other attacks may exist.
- **What those tests leave open:** the end of the core's ledger can be cut without a trace, back to the last position that the authority was told of. A revocation just after the last check does not stop the deletion.
- **Tested** in a laboratory with Kind, Keycloak and the five programs, two people signing in with a second factor: seven bindings, each with its expected end. It is run by hand (`admin-plane.sh remediation-lifecycle`), not in the CI.

Interface: `POST` and `GET /api/v1/admin/remediations`. See [Governance, approval and removal](using-governance-and-remediation.md#3-propose).

**Limits:**

- Nothing starts the executor or the verifier by itself. Discovery and evaluation can run [at an interval](#at-an-interval).
- `VERIFIED` is about the permissions that the role gave in that namespace, at that moment. It does not say that the ServiceAccount has no other access.
- A compromised core can show a false result. It cannot approve or delete.
- Whoever steals the verifier's token can ask the cluster who may do what, while it lasts (ten minutes in the lab).
- What was already read or created with the access stays.
- Nothing is restored automatically.

### Removals in the console

From an open finding of rule G03 an administrator can propose the deletion of the binding. Two pages list the latest 100 proposals and show one, with its document, course and evidence. The proposal is the only request of the console that changes something. Approval stays on the authority's own pages.

- **Only `VERIFIED` looks like a success.** What the executor reports is labelled as such until the verification ends.
- The page works out the conclusion again from its evidence. If they disagree it says so. This does not find a core that lies consistently.
- A lost answer is not shown as a refusal, and nothing is sent twice by itself.
- **Limits:** no real screen reader was used. A script running in the console could send a false proposal, but not approve it.

## Comparison campaigns

`infra/m2-validation` asks the same generated questions to the evaluators and to the real systems, on one commit. In the campaign of 23 December 2026 no decided answer was wrong:

| Domain | Compared with | Decided answers |
| --- | --- | --- |
| Kubernetes, direct | API server 1.37.0 and 1.36.8, the same questions | 66,599 on each |
| Kubernetes, in one step | the same | 3,000 on each |
| PostgreSQL privileges | servers 16 to 19 | 779,381 |
| PostgreSQL, in one step | the same | 397,742 |
| PostgreSQL rows | the same | 67,265 |
| Active Directory membership | Samba, with everything observed | 89,200 |

82 deliberate faults, tried one at a time, all gave wrong answers in the comparison. **A generator finds only what it can make**, so this is no proof. Samba is not Windows. In the Kubernetes campaign the step is admitted by the API server and does not run. The campaign was made before the API answered `POTENTIAL`. A check of 24 December 2026 did that part, also without a wrong answer: 410,063 questions beside the direct evaluator, and every step named by 10,416 answers `POTENTIAL` tried on the real systems. It asks the domain of the API, not HTTP.

**Made again on 24 December 2026,** with the [command for all the measurements](reproducing-results.md), on the version before the last security correction: no decided answer was wrong, and all 82 faults were noticed. One campaign each for Kubernetes and Active Directory was then made on the source of v1.0, with the same outcome.

**A denial can stand beside a real step when a namespace is not observed.** In 15 of 10,000 answers of Kubernetes, all from a source that does not see one namespace, the answer was `DENIED` and the access was possible after one step. In 14 the answer names that step as not decided; in one it says only in general that something was not observed. Read the reasons, not the outcome alone. The [results of the check](../infra/m2-validation/results/forward.json) are apart. The [results](../infra/m2-validation/results/report.md) have the shares of `UNKNOWN` and the reasons.

## Load that was measured

On one host with 4 processors and 16 GB, shared by the core, its database and the clients, with generated sources of the Medium profile (27,560 objects and 49,980 relationships each), all of the Kubernetes kind:

- **Sources:** 8 delivered together. One is published after about 50 seconds, the last of eight after up to 5 minutes 10 seconds.
- **Questions:** one question about Kubernetes takes about 2.2 seconds in the median, 95% within 3.2 seconds. The target of 2 seconds for 95% was not reached.
- **Several people:** up to 9 accounts that ask together are served in turn. With 10 that ask without pauses, one can stay without an answer.
- **Memory and disk:** a heap of 512 MiB was enough. In another measurement, with one question at a time, it reached 507 MiB at its peak. Each discovery of such a source adds 65 to 80 MB to the database, and nothing is ever deleted.

The program is [`SustainedLoadIT`](../infra/m2-validation/load/SustainedLoadIT.java): [how to make the results again](reproducing-results.md).

These are times of one machine and no service levels, of v1.0 and not of this version. They were taken on 23 December 2026 and again on 24 December, also on the source of v1.0. Where the runs differ, the worse value is given. A load of hours and several sources of the other kinds were not measured. One Large source is [below](#large-sources). For many discoveries of one source see [the projection](#current-state-projection).

### Large sources

One Kubernetes source with 275,440 objects and 499,800 relationships, delivered by a program in the place of the connector unless a line says otherwise, on one host with 4 processors and 16 GB. The core had a heap of 512 MiB and its default settings.

- **Publication:** seven discoveries in a row were each published in 95 to 154 seconds, in two executions on two hosts, without getting slower. In v1.0 one between the fourth and the seventh took longer than the 10 minutes that the read plane waits. The core now reads the observations of a run in the order of their keys.
- **Reading:** a page of the projection takes about 0.05 seconds in the median. Everything takes up to 2.5 minutes for the objects and 5 minutes for the relationships.
- **Refused, not slow:** questions about access in such a source (`422 too-many-items`, more than 100,000 objects and relationships to read), and the correlation of more than 20,000 employees (`422 bound:max-anchors`). An evaluation of the rules reads at most 100,000 objects and relationships too, all sources together: beyond them it [leaves out the largest sources and says so](using-governance-and-remediation.md#a-source-that-exceeds-a-limit). This was tried with low limits, not at this size. In v1.0 questions about one account were answered up to 96,925 items.
- **With higher limits, slow:** one question at a time took 9 to 11 seconds in the median, with 512 MiB, also while the source was published again. **The target of 2 seconds is not reached.** Several questions together, identities included, need 1.5 GiB, and a question then took 23 seconds. [What to set](configuration.md#large-sources) says how. A higher limit without the memory is worse than a refusal: requests end with an error.
- **With a real read plane and a real API server** of this size, without nodes: 247 to 266 seconds from the start of a discovery to its publication, with 768 MiB for the read plane. With 512 MiB it ran out of memory. The database then held what the server held.
- **One discovery holds at most 40 namespaces**, whatever their size.

The program is [`ScaleIT`](../infra/m2-validation/load/ScaleIT.java), started by `infra/m2-validation/experiments.py run OUT --set scale`. Not measured: a cluster of this size in use, more than seven discoveries, sources of this size of the other kinds, and the same on the final code of this version. The first execution, on 25 December 2026, was on v1.0 with only the change of the publication. The second, on 26 December, was on everything that had come after v1.0 until then. The questions and the real API server were measured on 29 December. Their raw results are not published.

## Identity inventory console

Accepted with M1.5. The console shows what the read-only administrative API of the identity derivation and of the current-state projection returns: an overview of the evaluation, the organizational identities, the principals and the Kubernetes references with their associations, and the observed sources with their coverage. It has no write operation.

- **It adds no conclusion of its own.** Outcome and evidence currency are shown separately, as evaluated. Only a confirmed association on contemporary evidence is shown as definitive. An ambiguous association lists its candidates, and the console does not choose one. Ownership is shown as undetermined.
- **Absence is not inferred.** An object type is reported as absent only where its coverage can support absence. A refused evaluation is not shown as an empty inventory.
- **Sessions:** tokens are kept in memory only, so a reload signs the administrator out. Answers that arrive after a sign-out or a change of session are discarded.
- **It is not an authorization boundary.** The core authorizes every request.

**Limits:** no conformance with an accessibility standard is claimed, and no screen reader was used in the tests. There was no independent security review. Kubernetes principals and references appear only if a Kubernetes source was discovered.

## Not implemented

No ownership derivation or manual correlation decisions; no console page for the history of an identity, which only the API gives; no complete effective-permission analysis (only separate answers for single sources and layers); no steps in Active Directory; the realm of Keycloak is read, and the rules, the questions about access and the lists of the credentials do not look at it; no evaluation on events, and the [watch](watch.md) writes its alarms and sends nothing; no removal of anything other than one kind of RoleBinding, and no automatic restoration; no incremental discovery; no observation retention. Nothing in this repository should be used with real identities, real credentials or production systems.

The project has 219 mandatory requirements, kept in its private repository. By its own count of 30 December 2026, 114 are complete, 83 are partial and 22 are left for later. Some that were complete are partial now, because a new kind of source was added and they do not cover it: nothing that worked stopped working. Its final security gate asks for all of them, so this version does not meet it. This version has a narrower gate, for the one removal that it contains: see [the security tests](security/remediation-tests.md).

The residual risks are listed under the known limitations and in [Hardening](hardening.md#9-residual-risks). Listing them does not mean that anybody has accepted them.

## Known limitations

- The lab's service certificate authority is local and has no revocation.
- A compromised read plane is a residual risk: authorization of a connector does not establish the truthfulness of what it reports.
- Revocation of an administrative decision is bounded by a 10-second decision lifetime and is not instantaneous; Keycloak and PostgreSQL are not updated atomically together.
- Issued access tokens stay valid for their remaining lifetime; the pages for people are on HTTP, on the loopback only, and need a proxy with TLS before anybody reaches them from another machine; the browser authentication model will be reassessed before broader use.
- A restored authority makes approvals valid again that were revoked after the copy. The restore stops the executor until a person has looked. Copies are not encrypted by the tools, and whoever reads the copy of Keycloak's database can sign in as anybody. The other limits are in [Hardening](hardening.md#9-residual-risks).
- Built lab images upgrade packages at build time, so their contents depend on the build date (see [built images](security/container-image-findings.md#8-built-images)).
- An identity association is only as trustworthy as the HR source and the directory's assertion of the employee number. An account that is the only claimant of another person's number is confirmed, and the evaluator cannot detect it. Reuse of an employee number in HR is not detected either.
- Identity derivation is measured on small and medium synthetic data only. Large inventories and deep observation histories are not validated.
- A Kubernetes rule for a URL with thousands of `*` in the middle makes the questions about URLs slow; the answers stay right. Whoever writes such a rule needs the right to write a ClusterRole.
- A source of the Large profile was measured mostly with a program in the place of the connector, and at most seven discoveries of it ([Large sources](#large-sources)). The read plane waits 10 minutes for a publication unless `delivery.completion-timeout` says otherwise: it then ends with status 7, and the run is published shortly afterwards. By default questions about access in such a source are refused with `422`, and so is the correlation of more than 20,000 employees.
- **Each new part has risks of its own, which nobody has accepted.** Its guide describes them: [channels](channels.md#6-residual-risks-not-accepted), [limits on requests](request-limits.md#6-residual-risks-not-accepted), [roles](administrative-roles.md), [who looked at an account](who-looked-at-an-account.md), [workloads](kubernetes-workloads.md), [Keycloak](enterprise-keycloak.md), [midPoint](midpoint.md), [credentials](credentials-report.md), [watch](watch.md).
- Whoever sends invented returns from a sign-in without end can make a real one at the authority repeat its last step. No decision changes, and halting and revoking go on.
- A report command of the core that writes to standard output ends with status 1 if the output cannot be written to the end, for example because the disk is full or the pipe is closed. What came out before is then incomplete: see [commands](configuration.md).
- One defect of the console's appearance is known. On a screen 320 pixels wide, with the wider text spacing of WCAG 1.4.12, the overview and the pages of the evaluations scroll sideways by 6 to 13 pixels. No text is cut.
- The combined HR and Active Directory laboratory is run locally, not in CI.
- The report-only gate of the Kind node image is temporary ([decision and review date](security/kind-node-image.md)).

## Design records

Source comments and guides cite internal design records by identifier. The records themselves are not published; this table gives their subject.

| Identifier | Subject |
| --- | --- |
| ADR-031 | Technology version line (Java, Spring Boot, Angular, Node.js, Maven) |
| ADR-032 | Module structure and boundary enforcement |
| ADR-033 | Administrative plane infrastructure, including container-image vulnerability scanning |
| ADR-034 | Administrative authentication and API authorization |
| ADR-035 | Platform persistence and the evidence ledger |
| ADR-036 | Synthetic organization and lab lifecycle |
| ADR-037 | Observation model, connector SPI and ingestion |
| ADR-038 | Service identities and the observation ingest listener |
| ADR-039 | Kubernetes discovery, coverage boundaries and connector authorization |
| ADR-040 | Database and directory discovery |
| ADR-041 | Observation run lifecycle and administrative abandonment |
| ADR-042 | Current-state projection |
| ADR-043 | Unified identity model and correlation |
| ADR-044 | Access result model: outcome, layer, currency and witness |
| ADR-045 | Access evaluation at query time over one projection session |
| ADR-046 | Boundary of the `access` module |
| ADR-047 | Asynchronous completion of an observation run |
| ADR-048 | Kubernetes RBAC evaluation |
| ADR-049 | PostgreSQL privilege evaluation |
| ADR-050 | Active Directory membership closure |
| ADR-051 | Governance rules, declarations and findings |
| ADR-052 | Approval and execution authority |
| ADR-053 | Kubernetes executor |
| ADR-054 | Remediation in the core and verification at the cluster |
| ADR-055 | Inverse questions and potential access |
| ADR-056 | Access read API |
| ADR-061 | Discovery of an enterprise Keycloak |
| ADR-062 | Administrative roles and the auditor of the ledger |
| ADR-063 | midPoint as a source |
| ADR-064 | Channels and limits on requests |
| ADR-065 | The objects that were looked at, in the ledger |
| ADR-066 | The register of the owners and the reports in pages |

Milestone labels such as M0.2 or M1.3 in comments refer to the increment that introduced the code.
