# Contributing

Thank you for your interest. Please read this before opening a pull request.

## How this repository is maintained

Development happens in a separate private repository. This public repository receives reviewed exports of that work: each commit on `main` is an export of an accepted increment, and `candidate/*` branches may carry exports that are still under review. Exports are produced by a one-way process, so changes are never merged here directly.

Comments in the code sometimes name a design record (`ADR-…`) or an engineering page that is not here. Those documents stay in the private repository. What a reader needs is in [docs/](docs/architecture.md).

- **Issues** are welcome for bugs, questions and documentation problems. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
- **Pull requests**, including Dependabot pull requests, are treated as proposals. If a change is accepted, it is re-applied in the private repository and arrives here with a later export; the pull request is then closed with a reference to that export.
- Workflows on pull requests from external contributors run only after a maintainer approves them.

## Before proposing a change

- Build and test as described in [docs/development-setup.md](docs/development-setup.md).
- Do not add credentials, tokens, personal data or real organization data, not even in tests. Use the synthetic lab data.
- Do not weaken a CI check or add a vulnerability exception or secret-scan suppression to make a check pass.

No license has been chosen for this repository yet (see the [README](README.md#license)), so contributions may not be incorporated until one is.
