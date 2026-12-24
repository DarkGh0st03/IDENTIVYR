# Synthetic organization generator v0

Generates a fictional financial organization, "IDV Sample Bank", as source-system fixtures for the IDENTIVYR lab. Design and limits: ADR-036 (see [design records](../../docs/architecture.md#design-records)).

Requires Python 3.11 or later and uses the standard library only.

```bash
python3 tools/synthetic-org/generate.py generate --seed 42 --output /tmp/org-42             # Small profile
python3 tools/synthetic-org/generate.py generate --seed 42 --humans 250 --output /tmp/org-b  # size override
python3 tools/synthetic-org/generate.py validate /tmp/org-42
python3 tools/synthetic-org/generate.py export-hr /tmp/org-42 --output /tmp/org-42-hr   # HR source export (M1.1)
python3 tools/synthetic-org/generate.py export-kubernetes /tmp/org-42 --output /tmp/k8s-fixtures --evaluation /tmp/k8s-evaluation   # Kubernetes lab (M1.2)
python3 -m unittest discover -s tools/synthetic-org/tests -v
```

- **Deterministic.** The seed is mandatory. The same seed and configuration give byte-identical files.
- **Output.**
  - `organization.json`: source fixtures, the input for future connectors.
  - `ground-truth.json`: true owners and seeded scenarios, for evaluation only, never an input to discovery.
  - `manifest.json`: hashes and the `dataset_id`.
- **HR export (M1.1).** `export-hr` writes the HR source system as two CSV files, `org_units.csv` (`org_unit_id`, `name`, `parent_org_unit_id`, `head_employee_number`) and `employees.csv` (`employee_number`, `display_name`, `org_unit_id`, `title`, `manager_employee_number`, `employment_status`, `hire_date`, `termination_date`). Deterministic, read-only (mode 0444), UTF-8 with LF line endings. It contains no ground truth, no internal UUIDs, no e-mail addresses and no accounts: it is what an HR system would export, and the input of the read plane's `hr-csv` connector (ADR-037). It validates the dataset first and refuses to overwrite an export without `--force`, or a directory holding other files.
- **Kubernetes fixtures (M1.2).** `export-kubernetes` derives, from `organization.json` only, the objects of the Kubernetes lab: namespaces `idv-<namespace>` (four by default, `--namespaces`), service accounts from the dataset's Kubernetes non-human identities, roles and role bindings from its grants (core group, sub-resources, resourceNames, a wildcard role, a dangling roleRef), cluster roles with aggregation, cluster role bindings with User, Group and ServiceAccount subjects, a namespace `idv-outside` that discovery must never see, and a canary Secret. `--output` receives `fixtures.json` (a Kubernetes List applied by `infra/kubernetes-lab/kubernetes-lab.sh fixtures`); `--evaluation` receives `evaluation.json`, the expected observations for `infra/kubernetes-lab/compare.py`, which is never an input to discovery. The two directories must differ. See [the Kubernetes lab](../../docs/lab/kubernetes-lab.md).
- **PostgreSQL fixtures (M1.3a).** `export-postgresql DATASET --output DIR --evaluation DIR` derives, from `organization.json` only, the SQL fixtures of the PostgreSQL lab: the dataset's database accounts as roles, its tables as `finance.payments` relations, and its grants as ACL entries. It adds synthetic catalog cases: memberships with ADMIN, INHERIT, SET and grantors; NULL, empty and explicit ACLs; column and PUBLIC grants; default privileges; RLS policies; a database and a schema outside the boundary; canary values. The evaluation manifest is written to a separate directory and never given to discovery.
- **Active Directory fixtures (M1.3b).** `export-active-directory DATASET --output DIR --evaluation DIR` writes `fixtures.ldif` for the Samba lab. It contains the dataset's AD accounts (disabled ones and orphans without employee number) and groups, plus synthetic cases: department and nested groups, universal, distribution and domain-local groups, service and computer accounts, an empty group, a large group read in ranges, a member outside the subtree, and a changed primary group. `evaluation.json` goes to a separate directory. Fixture accounts have no password.
- **Governance scenario (M3-A).** `export-governance DATASET --output DIR --evaluation DIR` writes `observations.json` (what the HR, Active Directory and Kubernetes connectors would observe, reduced to what the governance rules read) and `declarations.json` (an example of the desired state). `evaluation.json`, in a separate directory, lists the violations really there and the objects no observation can settle. The dataset's leavers and orphan identities are kept; undeclared, changed and widened role bindings, unowned identities and non-admitted group members are seeded. The Small scenario of seed 20260919 is a test resource of the `governance` module, and a test keeps the two equal.
- **Exit status.** 0 success, 1 validation failure, 2 invalid configuration (nothing is written).
- **Fictional data only.** No real person, organization, address, credential or secret.

The lab runs it through `infra/admin-plane/admin-plane.sh seed` and `hr-export`.
