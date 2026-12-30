# Development setup and baseline reproduction

This guide lets a developer build and test IDENTIVYR from a clean checkout. The tool versions are fixed by design record ADR-031 (see [design records](architecture.md#design-records)).

## 1. Prerequisites

| Tool | Required version | Notes |
| --- | --- | --- |
| Git | any recent version | On Windows, run `git config --global core.longpaths true` |
| JDK | **Temurin 25.0.5.1+2** (or a later 25.x security update) | `JAVA_HOME` must point to it. Maven is not needed: the Maven Wrapper downloads Maven 3.10.2 and verifies its SHA-256. Do not use 25.0.5+8 or older (CVE-2026-114938). |
| Node.js | **24 LTS** (24.23.0, see `frontend/.nvmrc`) | Angular 22 needs Node `^22.22.3`, `^24.15.0` or `>=26`. `npm` refuses other engines because `engine-strict=true`. |
| Bash | Linux, macOS, WSL 2 or Git Bash | Required only for the scripts in `backend/scripts`, `infra/` and `tools/` |
| Python | **3.11 or later**, standard library only | Required from M0.3 for the synthetic organization generator (`tools/synthetic-org/`) and the lab script's `seed` step |
| Docker | Engine with Compose v2 (verified: Docker Desktop, Engine 28.5.1, Compose 2.40.0) | **Required from M0.2:** the M0 lab runs in Compose ([M0 lab runbook](lab/admin-plane.md)), and `./mvnw verify` starts a real Keycloak and, from M0.3, a real PostgreSQL through Testcontainers. The build fails, rather than skipping those tests, when Docker is unavailable. |

The first build needs internet access to Maven Central and the npm registry. No credentials of any kind are needed.

### Side-by-side toolchains (no global changes)

The runtimes can be unpacked from the official archives without changing the system `PATH` or `JAVA_HOME`, so other projects keep their own versions. Verify each archive against the published SHA-256 before unpacking:

- Temurin: `OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip`, from the Adoptium release `jdk-25.0.5.1+2`.
- Node.js: `node-v24.23.0-win-x64.zip`, checked against nodejs.org `SHASUMS256.txt`.

The reference host keeps them in `%USERPROFILE%\.toolchains\`. Activate them per shell:

```powershell
$env:JAVA_HOME = "$env:USERPROFILE\.toolchains\jdk-25.0.5.1+2"
$env:Path = "$env:JAVA_HOME\bin;$env:USERPROFILE\.toolchains\node-v24.23.0-win-x64;$env:Path"
```

```bash
export JAVA_HOME="$HOME/.toolchains/jdk-25.0.5.1+2"
export PATH="$JAVA_HOME/bin:$HOME/.toolchains/node-v24.23.0-win-x64:$PATH"
```

## 2. Backend

```bash
cd backend
./mvnw -B -ntp verify
```

On Windows PowerShell, use `.\mvnw.cmd -B -ntp verify`.

`verify` runs the following, in order:

1. **Enforcer.** Checks the Java and Maven versions and the module boundary whitelist.
2. **Compile.**
3. **Unit tests** (`*Test`, Surefire).
4. **Integration tests** (`*IT`, Failsafe). Each runtime starts on a random port and the security baseline is checked against it.
5. **Architecture tests** (`architecture-tests`, ArchUnit).
6. **Aggregate SBOMs.** `backend/target/identivyr-backend.cdx.json` holds the shipped runtime dependencies. `backend/target/identivyr-backend-build.cdx.json` covers all scopes and is the input of the vulnerability scan. Both are byte-identical across clean builds.

To prove that an illegal module dependency fails the build, and that the token and persistence stacks are rejected outside the core:

```bash
backend/scripts/verify-boundary-enforcement.sh
```

To run a single runtime locally (from M0.3 the core needs the platform database: start the lab and run `migrate` first, see the [M0 lab runbook](lab/admin-plane.md)):

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/core-runtime \
IDENTIVYR_VIEWED_OBJECT_KEYS_FILE=infra/admin-plane/.secrets/core-viewed-objects/viewed_object_keys \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar
curl http://127.0.0.1:8080/actuator/health/readiness   # {"status":"UP"} (503 while the database is unreachable)
curl -i http://127.0.0.1:8080/api                      # 401
```

The read plane has no database and starts with `java -jar` alone. The executor is a command with a [database and configuration of its own](architecture.md#kubernetes-executor). The approval authority needs its own database, secrets and signing key: see [the approval authority](lab/admin-plane.md#the-approval-authority).

## 3. Frontend

```bash
cd frontend
npm ci
npm run build          # production build into dist/
npm test               # Vitest unit tests (headless, jsdom)
npm run sbom           # dist/sbom/identivyr-frontend.cdx.json
npm start              # dev server on http://localhost:4200
```

## 4. Configuration management

- Each runtime has one `application.yml` in `src/main/resources`. These files contain **no secrets** and never will.
- Defaults are restrictive. Every runtime binds to `127.0.0.1`, exposes only the health endpoints, and puts no messages or stack traces in errors.
- Environment variables override settings, using Spring Boot relaxed binding: for example, `SERVER_PORT` sets `server.port`. The variables defined so far are:

| Variable | Default | Applies to |
| --- | --- | --- |
| `IDENTIVYR_BIND_ADDRESS` | `127.0.0.1` | all runtimes; an address of this computer only |
| `IDENTIVYR_CORE_PORT` | `8080` | core-app |
| `IDENTIVYR_READ_PLANE_PORT` | `8081` | read-plane-app |
| `IDENTIVYR_EXECUTOR_PORT` | `8082` | executor-app |
| `IDENTIVYR_APPROVAL_AUTHORITY_PORT` | `8083` | approval-authority-app |
| `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` | `https://localhost:8180/realms/identivyr-admin` | core-app (M0.2): expected issuer of admin access tokens |
| `IDENTIVYR_ADMIN_OIDC_JWK_SET_URI` | issuer + `/protocol/openid-connect/certs` | core-app (M0.2): signing keys of the issuer |
| `IDENTIVYR_CORE_SECRETS_DIR` | `/run/secrets/identivyr-core` | core-app (M0.3): directory holding the files `identivyr_app_db_password` (Spring config tree) and `database_certificate.pem` |
| `IDENTIVYR_VIEWED_OBJECT_KEYS_FILE` | `/run/secrets/identivyr-viewed-objects/viewed_object_keys` | core-app: the keys with which the ledger names a viewed account ([guide](who-looked-at-an-account.md)). The core does not start without them |
| `IDENTIVYR_PLATFORM_DB_HOST`, `IDENTIVYR_PLATFORM_DB_PORT` | `127.0.0.1`, `15432` | core-app (M0.3): platform database |
| `IDENTIVYR_PLATFORM_DB_URL`, `IDENTIVYR_MIGRATION_SECRETS_DIR` | `jdbc:postgresql://127.0.0.1:15432/identivyr`, none | core-app `migrate` command only (M0.3) |

- The lab's secrets are generated by `infra/admin-plane/admin-plane.sh bootstrap` into `infra/admin-plane/.secrets/`, which git ignores. They are mounted into the containers as files, never as environment variables in `compose.yaml` (ADR-033).
- The core's only application secret (M0.3) is its database password. It is read from a file in `IDENTIVYR_CORE_SECRETS_DIR`, never from an environment variable or an argument. The migration role's password is in a separate directory that only the `migrate` step reads (ADR-035). The core validates tokens with the issuer's public keys and needs no client secret.
- `.env` files and key material are also ignored by git, and Gitleaks scans the whole history in CI.

### Running the CI's checks locally

`tools/validation/validate.py run` runs the checks of the CI, and the identity laboratory, on one commit, in parallel where that is safe: the labs run side by side, each with its own port numbers. It needs Linux, Docker and the tools pinned in `ci.yml`. A result applies to that exact tree and to the same tools; scans count only on the day they ran. `tools/validation/cloud.sh` prepares a disposable cloud container for it: it runs as root, starts Docker and adds a user, so do not use it on a workstation. A local run does not replace the CI.

## 5. Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, on pull requests, and on manual dispatch.

| Job | What it proves |
| --- | --- |
| Backend build and tests | Compile, unit, integration (including a real Keycloak and the real platform database through Testcontainers) and architecture tests, plus the backend SBOM (artifact `sbom-backend`) |
| Module boundary probe | An illegal module dependency fails the build, and so do the OAuth 2.0 / JOSE stack and the persistence stack (JDBC, connection pool, Flyway) in a runtime that must not have them |
| Admin plane (Compose) | Generator tests, then the full M0 lab lifecycle from freshly generated secrets: `bootstrap`, `up`, `migrate`, `seed`, `verify`, `smoke`, `reset` (same dataset id, empty ledger), `verify`, `teardown` (no volume left). `verify` covers health, issuer, exposure, the isolation and privileges of both databases, the schema, the dataset, and the absence of secrets from logs and `docker inspect`. The project's volumes are always removed at the end. |
| Frontend build and tests | `npm ci`, production build, Vitest, frontend SBOM (artifact `sbom-frontend`) |
| Dependency vulnerability scan | OSV-Scanner over the backend build SBOM (all scopes) and the npm lockfile (including dev tooling). Any known vulnerability fails the job. |
| Container image scan | Trivy over every distinct image in `infra/admin-plane/compose.yaml` (pinned by digest, or built here): OS packages and bundled libraries, full JSON reports (artifact `image-scan-reports`). A CRITICAL or HIGH finding with a fix fails the job, unless a validated exception in `infra/admin-plane/image-exceptions.json` matches it for that exact image digest, package version and location. Suppressed findings are printed. The exception validation and gate tests run in the same job. |
| Secret scan | Gitleaks over the full git history with the default rule set (`.gitleaks.toml`). Any finding fails the job; no rule, path or pattern is excluded, and no finding is suppressed. A future suppression would need its own justification and review. |

Security rules for the pipeline:

- The token is read-only.
- Actions are pinned by commit SHA.
- Third-party binaries are SHA-256 verified.
- No repository secrets are used.
- No step is allowed to fail silently.

If a vulnerability finding is a false positive or not exploitable, record it in an `osv-scanner.toml` ignore entry (dependencies) or `infra/admin-plane/image-exceptions.json` (container images; see the [admin-plane runbook](lab/admin-plane.md) §5) with a reason and an expiry date, in a reviewed pull request. Never disable the job.

### Dependency graph coverage

GitHub's dependency graph covers `frontend/package-lock.json` fully and the GitHub Actions in use. For Maven it parses only the POM declarations: direct dependencies whose versions come from the Spring Boot BOM appear without a version. The authoritative vulnerability check for the backend is therefore OSV-Scanner over the fully resolved build SBOM in CI.

### Dependency update policy

- Dependabot opens weekly version-update pull requests for Maven, npm and GitHub Actions. Every one of them must pass the full CI and be reviewed. None is merged automatically; see [CONTRIBUTING](../CONTRIBUTING.md) for how changes reach this repository.
- **TypeScript.** Angular 22 supports only TypeScript `>=6.0 <6.1`, so Dependabot ignores major and minor TypeScript updates and proposes only 6.0.x patches. Security updates and the OSV scan are not affected.
- **Angular major upgrade checklist.** When upgrading Angular to a new major version:
  1. Read the new `typescript` peer range of `@angular/build` and `@angular/compiler-cli`.
  2. Update `frontend/typescript-policy.json`, the `typescript` ignore rule in `.github/dependabot.yml`, and ADR-031, in the same pull request.

  The CI step "TypeScript compatibility policy" fails until this is done.
