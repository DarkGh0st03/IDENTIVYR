# IDENTIVYR

IDENTIVYR is an early-stage identity security project. Its direction is a hybrid identity security platform for the governance and protection of human and non-human identities. Today it is a **foundation that runs in a reproducible local laboratory with synthetic data only**: it observes identity data from lab systems through read-only connectors and records it with provenance, coverage and uncertainty. It derives a read-only, laboratory-configured association of directory accounts with HR identities, and does not yet analyse effective permissions, govern or change anything. It is **not production-ready**.

## What is in this repository

| Path | Content |
| --- | --- |
| [`backend/`](backend/) | Java 25 / Spring Boot Maven reactor: the core and read-plane runtimes, domain modules, architecture tests |
| [`frontend/`](frontend/) | Angular administrative console: sign-in (Authorization Code with PKCE) and a read-only identity inventory |
| [`infra/admin-plane/`](infra/admin-plane/) | Admin Keycloak, admin PostgreSQL and the platform database in Docker Compose; lab lifecycle script; container image scan and its exception register |
| [`infra/kubernetes-lab/`](infra/kubernetes-lab/), [`infra/postgresql-lab/`](infra/postgresql-lab/), [`infra/active-directory-lab/`](infra/active-directory-lab/) | Disposable discovery targets: Kind, PostgreSQL, Samba AD |
| [`infra/read-plane/`](infra/read-plane/) | Read-plane runtime image |
| [`tools/synthetic-org/`](tools/synthetic-org/) | Deterministic generator of a fictional organization and its source-system fixtures |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | CI: ten jobs covering build, tests, boundary probe, lab lifecycles, dependency, image and secret scans, SBOMs |
| [`docs/`](docs/) | Public documentation (below) |

## Implemented so far

- **Administrative plane:** Keycloak with MFA, an authenticated core API with server-side, deny-by-default authorization, step-up authentication for administrative mutations.
- **Evidence ledger v0:** append-only, SHA-256 hash-chained audit of the admin API, with documented limits.
- **Observation foundation:** observation runs, coverage boundaries, consistency classes, versioned facts, conservative negative observations, and a run lifecycle that tells failed, rejected, interrupted and abandoned runs apart.
- **Read-only discovery** of an HR export, Kubernetes RBAC, PostgreSQL privileges and Samba Active Directory, delivered to the core over mutual TLS and authorized per connector instance.
- **Current-state projection:** a read-only evaluation of what the observation history supports now (discovery health, freshness, coverage, identity confidence and applicability, each with reasons), without correlation or effective-permission analysis. See [current-state projection](docs/architecture.md#current-state-projection).
- **Identity derivation (M1.4c):** a read-only, query-time evaluation that keeps organizational identities, principals and references apart, associates Active Directory users with HR employees by an employee identifier under an explicitly configured laboratory trust assumption, preserves ambiguity and reports outcome and evidence currency separately. It derives no ownership. See [identity derivation](docs/architecture.md#identity-derivation).
- **Identity inventory console (M1.5):** read-only pages for the identities, principals, references and sources that the core reports, with outcome, evidence currency and reasons as evaluated. It shows no effective permission and no ownership, and changes nothing. See [identity inventory console](docs/architecture.md#identity-inventory-console).

See the [architecture overview](docs/architecture.md) for details, what is not implemented, and the known limitations.

## Getting started

1. Install the toolchain: [development setup](docs/development-setup.md) (JDK 25, Node.js 24, Python 3.11+, Docker with Compose v2).
2. Build and test: `cd backend && ./mvnw verify` (needs Docker for the integration tests), then `cd frontend && npm ci && npm run build && npm test`.
3. Run a lab: [admin plane](docs/lab/admin-plane.md), [Kubernetes](docs/lab/kubernetes-lab.md), [PostgreSQL](docs/lab/postgresql-lab.md), [Active Directory](docs/lab/active-directory-lab.md).

Lab secrets are generated locally and never committed. Run the labs only on a machine without real credentials or data.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The temporary container-image exceptions and their evidence are documented in [docs/security/](docs/security/).

## Contributing

This repository receives reviewed exports from a private development repository. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

No license has been chosen for this repository yet. Until one is added, the code is published for reference only and no license to use, copy, modify or distribute it is granted, beyond what GitHub's Terms of Service allow. Third-party files keep their own licenses: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
