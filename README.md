# IDENTIVYR

IDENTIVYR is an early-stage identity security project. Its direction is a hybrid identity security platform for the governance and protection of human and non-human identities. Today it is a **foundation that runs in a reproducible local laboratory with synthetic data only**: it observes identity data from lab systems through read-only connectors and records it with provenance, coverage and uncertainty. It derives a read-only, laboratory-configured association of directory accounts with HR identities, and answers single questions about access. It finds some differences from a declared approved state, and can remove one kind of them after two people have agreed. It is **for study and demonstration only**: it is not production-ready, and it is not for the data of real people.

## What is in this repository

| Path | Content |
| --- | --- |
| [`backend/`](backend/) | Java 25 / Spring Boot Maven reactor: the core, read-plane, approval-authority, executor and access-verifier runtimes, domain modules, architecture tests |
| [`frontend/`](frontend/) | Angular administrative console: sign-in (Authorization Code with PKCE), a read-only identity inventory, access questions, relations, findings, credentials, non-human identities, the audit events of the core, and the proposal of a removal |
| [`infra/admin-plane/`](infra/admin-plane/) | Admin Keycloak, admin PostgreSQL, the platform database and the databases of the approval authority and of the executor in Docker Compose; lab lifecycle script; container image scan and its exception register |
| [`infra/kubernetes-lab/`](infra/kubernetes-lab/), [`infra/postgresql-lab/`](infra/postgresql-lab/), [`infra/active-directory-lab/`](infra/active-directory-lab/), [`infra/enterprise-keycloak-lab/`](infra/enterprise-keycloak-lab/), [`infra/midpoint-lab/`](infra/midpoint-lab/) | Disposable discovery targets: Kind, PostgreSQL, Samba AD, Keycloak, midPoint |
| [`infra/read-plane/`](infra/read-plane/) | Read-plane runtime image |
| [`infra/demo/`](infra/demo/) | Script of the demonstration |
| [`infra/m2-validation/`](infra/m2-validation/) | Campaign that compares the access evaluators with the real systems, and its results |
| [`infra/remediation-gate/`](infra/remediation-gate/) | Security tests of the verified removal |
| [`tools/synthetic-org/`](tools/synthetic-org/) | Deterministic generator of a fictional organization and its source-system fixtures |
| [`tools/validation/`](tools/validation/), [`tools/mutation/`](tools/mutation/) | Local runner of the CI's checks, and deliberate faults that the tests must detect |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | CI: twelve jobs covering build, tests, boundary probe, lab lifecycles, dependency, image and secret scans, SBOMs |
| [`docs/`](docs/) | Public documentation (below) |

## Implemented so far

- **Administrative plane:** Keycloak with MFA, an authenticated core API with server-side, deny-by-default authorization, step-up authentication for administrative mutations. [Separate roles](docs/administrative-roles.md) read, act and audit. The [channels](docs/channels.md) between the programs, the databases and Keycloak are encrypted; the browser speaks HTTP with them, on the same computer only. [Requests are limited](docs/request-limits.md).
- **Evidence ledger v0:** append-only, SHA-256 hash-chained audit of the admin API, with documented limits. A console page shows the events, verifies the chain and says [who looked at an account](docs/who-looked-at-an-account.md). See [audit events in the console](docs/architecture.md#audit-events-in-the-console).
- **Observation foundation:** observation runs, coverage boundaries, consistency classes, versioned facts, conservative negative observations, and a run lifecycle that tells failed, rejected, interrupted and abandoned runs apart.
- **Read-only discovery** of an HR export, Kubernetes RBAC, PostgreSQL privileges, Samba Active Directory, a [Keycloak realm](docs/enterprise-keycloak.md) and [midPoint](docs/midpoint.md), delivered to the core over mutual TLS and authorized per connector instance.
- **Current-state projection:** a read-only evaluation of what the observation history supports now (discovery health, freshness, coverage, identity confidence and applicability, each with reasons), without correlation or effective-permission analysis. See [current-state projection](docs/architecture.md#current-state-projection).
- **Identity derivation (M1.4c):** a read-only, query-time evaluation that keeps organizational identities, principals and references apart, associates Active Directory users with HR employees by an employee identifier under an explicitly configured laboratory trust assumption, preserves ambiguity and reports outcome and evidence currency separately. It derives no ownership. See [identity derivation](docs/architecture.md#identity-derivation).
- **Identity inventory console (M1.5):** read-only pages for the identities, principals, references and sources that the core reports, with outcome, evidence currency and reasons as evaluated. It shows no effective permission and no ownership, and changes nothing. See [identity inventory console](docs/architecture.md#identity-inventory-console).
- **Access questions:** may this Kubernetes user make this request, does this PostgreSQL role hold this privilege, is this account a member of this Active Directory group? A read-only API answers, and a console page asks it. It also tells who has an access, and whether a subject could take one in a single step. Both also say what a role can do with the rows of a PostgreSQL relation, and [what an identity reaches or could become](docs/architecture.md#what-an-identity-reaches). Answers are confirmed, potential, denied or unknown, with reasons and limits. See [access API and console page](docs/architecture.md#access-api-and-console-page).
- **Governance rules:** a command compares what was discovered with a declared approved state, and keeps the findings in an append-only history. A read-only API and pages of the console show them, with a page that puts the state together. Commands [report](docs/reports.md) who answers for each non-human identity, who holds a privileged access, and [which credentials exist and when they expire](docs/credentials-report.md). See [governance rules](docs/architecture.md#governance-rules).
- **Relations:** a page draws what the sources reported around an object, one step at a time. A line is not an access. See [the graph](docs/architecture.md#graph).
- **History of the HR data of an identity:** what changed and when it was observed, through the [API](docs/api-reference.md#history-of-an-identity) only.
- **One verified removal:** the deletion of an unapproved Kubernetes RoleBinding of a ServiceAccount. The core [proposes](docs/architecture.md#proposal-and-verification), two people decide at a separate [approval authority](docs/architecture.md#approval-authority), a separate [executor](docs/architecture.md#kubernetes-executor) deletes, and the cluster is asked whether the access is gone. The console proposes it and shows the result.

See the [architecture overview](docs/architecture.md) for details, what is not implemented, and the known limitations.

## Getting started

To see it at work, follow [Install from zero](docs/getting-started.md) and then the [demonstration](docs/demo.md), about 15 minutes. [Governance, approval and removal](docs/using-governance-and-remediation.md) explains how to do the same by hand, [Troubleshooting](docs/troubleshooting.md) lists the messages, [API reference](docs/api-reference.md) and [Configuration](docs/configuration.md) list the interfaces and settings, and [Hardening, backup and recovery](docs/hardening.md) covers copies, credentials and metrics. A [program that watches](docs/watch.md) an installation says when something is wrong.

To develop:

1. Install the toolchain: [development setup](docs/development-setup.md) (JDK 25, Node.js 24, Python 3.11+, Docker with Compose v2).
2. Build and test: `cd backend && ./mvnw verify` (needs Docker for the integration tests), then `cd frontend && npm ci && npm run build && npm test`.
3. Run a lab: [admin plane](docs/lab/admin-plane.md), [Kubernetes](docs/lab/kubernetes-lab.md), [PostgreSQL](docs/lab/postgresql-lab.md), [Active Directory](docs/lab/active-directory-lab.md).

Lab secrets are generated locally and never committed. Run the labs only on a machine without real credentials or data.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The state of the container images and the decisions on past exceptions are documented in [docs/security/](docs/security/).

## Contributing

This repository receives reviewed exports from a private development repository. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

No license has been chosen for this repository yet. Until one is added, the code is published for reference only and no license to use, copy, modify or distribute it is granted, beyond what GitHub's Terms of Service allow. Third-party files keep their own licenses: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
