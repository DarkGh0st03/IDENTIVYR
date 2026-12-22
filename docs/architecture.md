# IDENTIVYR architecture overview

IDENTIVYR is an early-stage identity security project. Its long-term direction is a hybrid identity security platform that governs human and non-human identities across heterogeneous systems. **What exists today is a foundation, run only in a reproducible local laboratory with synthetic data.** This overview describes what is implemented in this repository and what is not. It is not a specification of future capabilities and claims no production readiness.

## Implemented today

### Runtimes and modules

The backend (`backend/`) is a Maven reactor on Java 25 and Spring Boot. It is a modular monolith with separate runtimes for separate trust boundaries:

| Runtime | Role today |
| --- | --- |
| `core-app` | The core: authenticated administrative API, platform database access, evidence ledger, observation ingestion, the run lifecycle, the current-state projection and the identity derivation |
| `read-plane-app` | The read plane: runs read-only discovery connectors against a target and delivers observations to the core over mutual TLS |
| `executor-app`, `approval-authority-app` | Skeleton runtimes that only start; no behaviour yet |

| Module | State |
| --- | --- |
| `observation`, `connector-spi` | Framework-free observation model and the read-only connector SPI |
| `evidence` | Evidence-ledger contracts |
| `identity` | Framework-free identity derivation over the current-state projection (read-only, nothing persisted); depends only on `model` and `observation` |
| `model`, `access`, `approval`, `authz`, `governance`, `remediation` | Contracts only; no behaviour yet |
| `platform/security-baseline`, `platform/test-support` | Shared runtime hardening and test support |

Module boundaries are declared in each module's POM and enforced by `backend/architecture-tests` and a CI probe that fails the build on a forbidden dependency (for example the token or persistence stack outside the core).

The frontend (`frontend/`) is an Angular console with administrative sign-in and a read-only [identity inventory](#identity-inventory-console).

### Administrative plane

- A dedicated admin Keycloak and admin PostgreSQL, run with Docker Compose (`infra/admin-plane/`). The realm is defined as code; MFA (TOTP) is required.
- The console signs in with the OAuth 2.0 Authorization Code flow with PKCE. The core is an OAuth 2.0 resource server: authorization is server-side and deny-by-default, with a single `platform-admin` role, and the authentication-context claim is verified on the server.
- The one administrative mutation (abandoning an observation run) requires recent step-up authentication, confirmed with the identity provider, and is recorded in the evidence ledger in the same transaction.

### Platform database and evidence ledger

- `platform-db` is a dedicated PostgreSQL with separate owner, migration and runtime roles. The schema is managed by Flyway migrations `V1` to `V6` in `backend/apps/core-app/src/main/resources/db/migration/`.

#### Evidence ledger

The ledger is append-only and SHA-256 hash-chained. It audits the admin API fail-closed and has authenticated read and verification endpoints. Its documented limits: a compromised runtime can append fabricated events; privileged database roles can rewrite the ledger; verification cannot detect a full rewrite or the truncation of the newest events without an external checkpoint. Independent checkpoint anchoring is required before any security-critical evidence relies on it.

### Observation and discovery

- **Observation model:** observation runs, coverage with explicit boundaries (`source`, `cluster`, `namespace:`, `database:`, `schema:`, `subtree:` partitions), consistency classes, provenance and uncertainty, versioned facts, and explicitly unsupported capabilities. Nothing is deleted implicitly. A negative observation ("not seen") is recorded only from a complete run of an equivalent scope, and never as proof of deletion.
- **Ingestion:** the read plane delivers to a separate core listener over mutual TLS 1.3 with exact service identities. The core authorizes every connector instance (source, type, modes, partitions, object types, capabilities, consistency, pinned source identity) and revalidates on every batch and on completion.
- **Read-only connectors:** `hr-csv` (HR export), `kubernetes` (namespaces, service accounts, roles, bindings), `postgresql` (roles, memberships, ownership, ACLs, default privileges, row-level security metadata) and `active-directory` (users, computers, groups, OUs and memberships, against Samba AD).
- **Run lifecycle:** failed, rejected, interrupted and abandoned runs are told apart; an unauthorized request never terminates or changes a valid run; closed runs are immutable.
- **Applicability view:** a read-only view separates currently observed relationships from unknown ones and from references to endpoints no longer observed. It is an intermediate view; consumers use the current-state projection (below).

### Laboratory

All environments are disposable and synthetic. `tools/synthetic-org/` generates a deterministic fictional organization. The labs (`infra/admin-plane/`, `infra/kubernetes-lab/`, `infra/postgresql-lab/`, `infra/active-directory-lab/`) create, verify, discover and tear down their targets, including checks that forbidden operations are denied by the target. See the [lab guides](lab/).

### Continuous integration

Ten CI jobs build and test the backend and frontend, probe module boundaries, run every lab lifecycle, scan dependencies (OSV-Scanner), container images (Trivy, with the [exception process](security/container-image-findings.md)) and secrets (Gitleaks), and produce CycloneDX SBOMs. See [development setup](development-setup.md#5-continuous-integration).

## Current-state projection

Accepted with M1.4b (design record ADR-042). The current-state projection is a read-only evaluation of what the observation history supports now, and of what it does not:

- **Computed at read time** by framework-free rules in the `observation` module (`CurrentStateProjection`, `ProjectionRules`), in one `REPEATABLE READ, READ ONLY` database transaction per evaluation. No migration (`V1` to `V6` are unchanged), no materialized state, no cache.
- **Four dimensions kept apart** per source, object and relationship: discovery health, freshness, coverage and identity confidence, each with stable reason codes and run provenance. There is no Boolean "current" flag and no score.
- **Applicability** of objects and relationships: `CONTEMPORARY`, `UNCERTAIN`, `UNKNOWN`, `NOT_OBSERVED_IN_COMPLETE_RUN` or `HISTORICAL_ONLY`. A relationship's endpoints are evaluated; a relationship whose endpoints come from different consistency scopes is `UNCERTAIN`; a fuzzy observation is never promoted. A negative observation is still recorded only by the existing conservative policy and is never proof of deletion.
- **Item evidence:** an item's own age and the consistency of its own observation come from the run that last observed it (or that recorded its negative observation), reported apart from later coverage of its entry. A historical negative observation keeps its own age.
- **Bounded history:** the number of runs listed per source is a presentation bound only; identity confirmation, conflicts and unsuccessful attempts are selected from the whole history. Runs with tied times are reported (`run-order-ambiguous`) and resolved towards the weaker conclusion: an item observed by one of several runs tied at its entry's latest coverage is at most `UNCERTAIN`. A `FAILED` run that reports the accepted source identity confirms the identity and refreshes nothing.
- **Freshness** is measured on the core's clock from the receipt of the run's start, so a delayed publication never looks new. Thresholds are configurable per connector type and per source (`identivyr.projection.freshness`); the built-in values are lab defaults.
- **Read surfaces:** four read-only, audited `GET` endpoints of the admin API under `/api/v1/admin/projection/sources` (requires `platform-admin`), and the `projection-report` command used by the lab lifecycles (see the [admin plane guide](lab/admin-plane.md#current-state-projection-checks)).
- **Pagination:** HMAC-protected, bounded keyset cursors. Pages are separate transactions, not one snapshot: a continuation re-evaluates the latest evidence at the first page's evaluation time, and is accepted only while the evidence epoch (closed runs and configuration) is unchanged; otherwise it is refused (`409`). Open runs do not affect items. No historical reconstruction of a past database state is provided.

**Validation in this tree:** an independent expected-results matrix (`backend/apps/core-app/src/test/resources/projection/expected-results.csv`, checked by `CurrentStateProjectionIT` against a real PostgreSQL), guarantee and API integration tests, unit tests of the rules, configuration and cursors, and the projection checks of the four lab lifecycles. Performance measurements are opt-in (`ProjectionPerformanceIT`, `-Didentivyr.projection.performance=small,medium,large`) and indicative for the measuring host only.

**Known limitations of the projection:**

- Projection-only measurements do not establish end-to-end support at larger scales. Completing very large runs in the observation store currently exceeds the runtime database role's statement timeout; this ingestion limit is an open follow-up and is not solved by raising the timeout.
- Some evidence queries read the source's whole closed run history; their cost on deep histories (thousands of runs) has not been measured. A read that exceeds the statement timeout fails and reports nothing.
- The projection reports evidence and its limits; it does not correlate identities across sources (the identity derivation does, above) and does not analyse effective permissions. Stale, fuzzy, unavailable or unresolved evidence is never definitive evidence of an authorization.
- Freshness thresholds are lab defaults, not production guidance; there is no observation retention policy.

M1.4b also includes a narrow correction of the run-abandonment lifecycle: when a database lock or statement timeout derived from the administrative decision's remaining lifetime fires before the JVM clock reaches the deadline, the request is classified as an expired authorization decision rather than a store failure. Other database failures are unchanged.

## Identity derivation

Accepted with M1.4c (design record ADR-043). The identity derivation is a read-only, query-time evaluation over one current-state projection session, by framework-free rules in the `identity` module (which depends only on `model` and `observation`; the module boundary checks enforce it). Nothing is persisted: no migration (`V1` to `V6` are unchanged), no materialized state, no cache.

- **Entities kept apart:** *organizational identities*, anchored on the configured authoritative HR source (one per employee record); *principals*, the accounts and roles that systems report (Active Directory users, computers and groups; PostgreSQL roles; Kubernetes service accounts); and Kubernetes binding subjects, kept as *reference occurrences* and never merged into a principal.
- **Association, not ownership:** an association says that a principal is the account of an organizational identity, on stated evidence. Ownership (who is responsible for an account, in particular a non-human one) is a different relationship and is not derived. An ownership declaration is not, by itself, independent evidence of account-to-person identity association.
- **Two dimensions per association:** an outcome (`CONFIRMED`, `CANDIDATE`, `AMBIGUOUS`, `UNRESOLVED`, `UNSUPPORTED`, `NOT_APPLICABLE`) and the evidence currency taken from the projection (`CONTEMPORARY`, `UNCERTAIN`, `UNKNOWN`, `HISTORICAL`), with reason codes. There is no score and no tie-breaker. Only `CONFIRMED` × `CONTEMPORARY` is definitive (`definitiveCurrent`); a confirmed association on older or uncertain evidence is reported as such, never as current.
- **Correlation rules are configuration.** A *trusted binding* names the directory source, the HR source and the supported identifier attributes, and carries a non-secret approval reference, recorded as a decision rather than as proof. It is a laboratory-only trust assumption and is disabled by default. A *candidate rule* on the same attributes yields `CANDIDATE` at most. With no rule enabled, directory users are `UNSUPPORTED`. `CONFIRMED` therefore means an association derived under an explicitly configured authority assumption, not an independently verified fact.
- **Ambiguity is preserved.** Contradicting identifiers, contradicting rules, and an identifier claimed by several potentially current principals of one source give `AMBIGUOUS`, with every claimant listed. A set of principals sharing one identifier is represented once, as a shared claimant group, so it is never resolved by picking one.
- **Unique-claimant residual risk.** An account that is the only claimant of an existing person's identifier carries the same evidence as that person's own account, and is `CONFIRMED` under a trusted binding. The evaluator cannot detect such a spoof from the evidence it reads. The laboratory measures this case separately, against an independent ground truth (see the [admin plane guide](lab/admin-plane.md#identity-derivation-over-hr-and-active-directory)).
- **Identifiers:** identity identifiers are a canonical encoding of the HR anchor (versioned, SHA-256, Base32), not an anonymization. Results carry an evaluation context (the enabled rules and their approval references, from which the configuration digest can be recomputed; bounds are not part of it), a semantic digest and a content digest.
- **Kubernetes references** keep every observed link of a binding subject to a ServiceAccount object (for example after the ServiceAccount was deleted and re-created with a new UID), each with its own state (current, uncertain, historical, unresolved). None is selected, and no link establishes a principal.
- **Bounded query-time evaluation:** sources, objects, relationships, anchors, principals, claims, result size (nested entries included), nested evidence per entry, evaluation time and concurrent API evaluations are bounded. Nested sizes are checked before they are built. The time bound is checked through correlation and digest construction; a database query in progress is bounded by the runtime database role's statement timeout instead. An evaluation or a response that would exceed a bound is refused as a whole, never returned partially. The defaults are laboratory configuration (for example 2 concurrent API evaluations and an inventory listing of at most 5,000 entries), not capacity statements.
- **Read-only administrative API:** four audited `GET` endpoints under `/api/v1/admin/identity/` (`summary`, `inventory`, `principal`, `identity`; `platform-admin` required), and the `identity-report` command used by the identity lab. There is no write endpoint and no manual decision. No display name, directory account name, distinguished name or e-mail address is returned; a Kubernetes binding subject's kind, name and namespace are, as they are its only identity.

**Supported today:** Active Directory users correlated with HR employees by an AD-asserted employee identifier (`employee_id`, `employee_number`), under a trusted binding or a candidate rule; Active Directory computers and groups, PostgreSQL roles and Kubernetes service accounts classified as principals; Kubernetes binding subjects as references.

**Not supported:** correlation of PostgreSQL and Kubernetes principals; detection of employee-number reuse in HR; non-human identity ownership, credentials and resources; outcome history and manual correlation decisions; any other identifier or matching technique (no names, no fuzzy matching).

**Validation in this tree:** an independent expected-results matrix (`backend/apps/core-app/src/test/resources/identity/correlation-expected-results.csv`, checked by `CorrelationExpectedResultsIT` against a real PostgreSQL), unit tests of the rules, identifiers, configuration, bounds and mutations, and API tests of authorization, audit and refusals. The combined HR and Active Directory laboratory (below) is run locally, not in CI. Its results are controlled laboratory measurements on synthetic data: they show how the evaluator behaves on seeded cases and against a ground truth, and are not accuracy figures for real directories. Performance measurements are opt-in (`IdentityPerformanceIT`) and use larger stress fixtures than the synthetic organization (see the lab guide); they are indicative for the measuring host only and are not scalability guarantees.

## Identity inventory console

Accepted with M1.5. The console shows what the read-only administrative API of the identity derivation and of the current-state projection returns: an overview of the evaluation, the organizational identities, the principals and the Kubernetes references with their associations, and the observed sources with their coverage. It has no write operation.

- **It adds no conclusion of its own.** Outcome and evidence currency are shown separately, as evaluated. Only a confirmed association on contemporary evidence is shown as definitive. An ambiguous association lists its candidates, and the console does not choose one. Ownership is shown as undetermined.
- **Absence is not inferred.** An object type is reported as absent only where its coverage can support absence. A refused evaluation is not shown as an empty inventory.
- **Sessions:** tokens are kept in memory only, so a reload signs the administrator out. Answers that arrive after a sign-out or a change of session are discarded.
- **It is not an authorization boundary.** The core authorizes every request.

**Limits:** no conformance with an accessibility standard is claimed, and no screen reader was used in the tests. There was no independent security review. Kubernetes principals and references appear only if a Kubernetes source was discovered.

## Not implemented

No ownership derivation, manual correlation decisions or identity history; no effective-permission analysis; no governance, approval, remediation or write operation against any target; no incremental discovery; no observation retention. Nothing in this repository should be used with real identities, real credentials or production systems.

## Known limitations

- The lab's service certificate authority is local and has no revocation.
- A compromised read plane is a residual risk: authorization of a connector does not establish the truthfulness of what it reports.
- Revocation of an administrative decision is bounded by a 10-second decision lifetime and is not instantaneous; Keycloak and PostgreSQL are not updated atomically together.
- Issued access tokens stay valid for their remaining lifetime; JWKS fetch rate limiting is required before the admin API is exposed beyond the local lab; the browser authentication model will be reassessed before broader use.
- Built lab images upgrade packages at build time, so their contents depend on the build date (see [built images](security/container-image-findings.md#8-built-images)).
- An identity association is only as trustworthy as the HR source and the directory's assertion of the employee number. An account that is the only claimant of another person's number is confirmed, and the evaluator cannot detect it. Reuse of an employee number in HR is not detected either.
- Identity derivation is measured on small and medium synthetic data only. Large inventories and deep observation histories are not validated.
- The combined HR and Active Directory laboratory is run locally, not in CI.
- The container-image exceptions are temporary and expire on 2027-01-06.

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

Milestone labels such as M0.2 or M1.3 in comments refer to the increment that introduced the code.
