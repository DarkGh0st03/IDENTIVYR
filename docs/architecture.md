# IDENTIVYR architecture overview

IDENTIVYR is an early-stage identity security project. Its long-term direction is a hybrid identity security platform that governs human and non-human identities across heterogeneous systems. **What exists today is a foundation, run only in a reproducible local laboratory with synthetic data.** This overview describes what is implemented in this repository and what is not. It is not a specification of future capabilities and claims no production readiness.

## Implemented today

### Runtimes and modules

The backend (`backend/`) is a Maven reactor on Java 25 and Spring Boot. It is a modular monolith with separate runtimes for separate trust boundaries:

| Runtime | Role today |
| --- | --- |
| `core-app` | The core: authenticated administrative API, platform database access, evidence ledger, observation ingestion and the run lifecycle |
| `read-plane-app` | The read plane: runs read-only discovery connectors against a target and delivers observations to the core over mutual TLS |
| `executor-app`, `approval-authority-app` | Skeleton runtimes that only start; no behaviour yet |

| Module | State |
| --- | --- |
| `observation`, `connector-spi` | Framework-free observation model and the read-only connector SPI |
| `evidence` | Evidence-ledger contracts |
| `model`, `access`, `approval`, `authz`, `governance`, `remediation` | Contracts only; no behaviour yet |
| `platform/security-baseline`, `platform/test-support` | Shared runtime hardening and test support |

Module boundaries are declared in each module's POM and enforced by `backend/architecture-tests` and a CI probe that fails the build on a forbidden dependency (for example the token or persistence stack outside the core).

The frontend (`frontend/`) is an Angular shell with administrative sign-in.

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
- **Applicability view:** a read-only view separates currently observed relationships from unknown ones and from references to endpoints no longer observed. It is an intermediate view, not a current-state projection.

### Laboratory

All environments are disposable and synthetic. `tools/synthetic-org/` generates a deterministic fictional organization. The labs (`infra/admin-plane/`, `infra/kubernetes-lab/`, `infra/postgresql-lab/`, `infra/active-directory-lab/`) create, verify, discover and tear down their targets, including checks that forbidden operations are denied by the target. See the [lab guides](lab/).

### Continuous integration

Ten CI jobs build and test the backend and frontend, probe module boundaries, run every lab lifecycle, scan dependencies (OSV-Scanner), container images (Trivy, with the [exception process](security/container-image-findings.md)) and secrets (Gitleaks), and produce CycloneDX SBOMs. See [development setup](development-setup.md#5-continuous-integration).

## Not implemented

No unified identity model, correlation or derived identity; no current-state projection; no effective-permission analysis; no governance, approval, remediation or write operation against any target; no incremental discovery; no observation retention. Nothing in this repository should be used with real identities, real credentials or production systems.

## Known limitations

- The lab's service certificate authority is local and has no revocation.
- A compromised read plane is a residual risk: authorization of a connector does not establish the truthfulness of what it reports.
- Revocation of an administrative decision is bounded by a 10-second decision lifetime and is not instantaneous; Keycloak and PostgreSQL are not updated atomically together.
- Issued access tokens stay valid for their remaining lifetime; JWKS fetch rate limiting is required before the admin API is exposed beyond the local lab; the browser authentication model will be reassessed before broader use.
- Built lab images upgrade packages at build time, so their contents depend on the build date (see [built images](security/container-image-findings.md#8-built-images)).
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

Milestone labels such as M0.2 or M1.3 in comments refer to the increment that introduced the code.
