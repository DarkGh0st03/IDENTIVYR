# Security policy

## Status

IDENTIVYR is an early-stage project that runs only in a local laboratory with synthetic data. It is **not production-ready** and must not be used with real identities, real credentials or production systems. There are no supported releases yet; only the latest commit on `main` is maintained.

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub's private vulnerability reporting for this repository (the "Report a vulnerability" button on the Security tab). Do not open a public issue, pull request or discussion for a suspected vulnerability.

Include the affected file or component, the commit, the steps to reproduce and the impact you expect. Reports are acknowledged on a best-effort basis; there is no bug bounty.

## Security controls in this repository

- **No secrets in the repository.** Lab secrets are generated locally into git-ignored `.secrets/` directories and passed to containers as files. Any credential-looking value in tests is a fabricated, truncated test value.
- **Secret scanning:** Gitleaks runs over the full history in CI with the default rules and no suppressions; GitHub secret scanning and push protection are enabled.
- **Dependency scanning:** OSV-Scanner over the backend SBOM and the npm lockfile; any known vulnerability fails CI.
- **Container image scanning:** Trivy with a failing gate. No exception is in force. An exception can only be temporary, bound to an exact image digest, package version and location, and documented in [docs/security/](docs/security/). The gate of the disposable Kind node image is report-only.
- **CI hardening:** read-only workflow token, actions pinned by commit SHA, third-party binaries verified by SHA-256, no repository secrets, standard GitHub-hosted runners. Workflows from first-time and external contributors need maintainer approval before they run.

## Scope

The lab deliberately runs privileged or vulnerable components where the documentation says so (for example the Kind node container). Findings that only restate a documented, accepted lab limitation are still welcome but may be closed with a reference to the documentation.
