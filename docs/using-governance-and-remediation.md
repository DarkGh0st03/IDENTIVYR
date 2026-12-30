# Governance, approval and removal

How to declare the approved state, read the findings, propose and decide a removal, run the executor, and verify the result. The [demonstration](demo.md) shows all of it at work. This page is for whoever wants to do it by hand or change it.

## 1. Declare the approved state

The approved state is one JSON file. IDENTIVYR reads it and never writes it: keep it under version control and review its changes, because whoever can change it decides what is a violation.

`demo.py start` writes a complete example in `.lab-data/identivyr-admin/demo/declarations.json`. This is its shape, with one entry of each kind:

```json
{
  "schema": "identivyr.governance-declarations/v1",
  "id": "example",
  "version": 1,
  "people": "hr",
  "directories": ["corp-ad"],
  "clusters": ["k8s-lab"],
  "nonHumanOwners": [
    {"source": "k8s-lab", "type": "k8s.service-account", "namespace": "idv-ns-2", "name": "reports", "owner": "E000001"}
  ],
  "roleBindings": [
    {"source": "k8s-lab", "namespace": "idv-ns-2", "name": "reports-read",
     "roleRef": {"kind": "Role", "name": "reader"},
     "subjects": [{"kind": "ServiceAccount", "namespace": "idv-ns-2", "name": "reports"}]}
  ],
  "privilegedGroups": [
    {"source": "corp-ad", "name": "grp-admins", "members": [{"type": "ad.user", "name": "a.rossi"}]}
  ],
  "exceptions": []
}
```

- Every key of the example is required. The only optional ones are `rules`, `databaseServers`, `desiredDatabaseServers`, `desiredClusters`, `accountsWithoutPerson`, `incompatibleGroups`, `midpointGroups`, `credentialPolicy` and `resources` ([workloads](kubernetes-workloads.md)); the others are below, and, for a privileged group, `complete` and the `id` of a member. A repeated key is refused.
- `people`, `directories` and `clusters` are names of sources, as the core's configuration spells them. A source that was never read is refused: it would look clean.
- `owner` is an employee number.
- Increase `version` at every change. Each evaluation keeps the version and the digest of the file, not the file.

| Rule | Reports |
| --- | --- |
| G01 | An enabled directory account whose holder has left |
| G02 | A non-human identity without a valid owner; on the PostgreSQL servers you list, also a login role that nobody answers for, or that belongs to a person who left |
| G03 | A RoleBinding that is not declared, or differs from its declaration; of the clusters whose bindings you list in full, also a ClusterRoleBinding, and a declared binding that is not there |
| G04 | A member of a privileged group who is not declared; of the groups you mark as complete, also a declared member who is not in the group. Where the product cannot be sure of a membership, it says that it is not evaluable |
| G05 | What the other rules could not evaluate |
| G06 | An enabled directory account that leads to no person in the HR data, in the directories you list |
| G07 | A person in two groups that you declared incompatible |
| G08 | On the PostgreSQL servers whose privileges you list in full: a role membership or a privilege that is not declared, and a declared one that is not there |
| G09 | In the groups that you say a midPoint governs: a member whom midPoint did not give, somebody whom it gave and who is not there, and an account that is enabled or disabled against midPoint |
| G10 | Where you declare a `credentialPolicy` for a source and account type: an account or role that is past its expiry but still enabled, a required expiry that is missing, a password older than the maximum age, and an expiry inside the warning window. Never a secret value |

**Exceptions.** To accept one finding for a time, copy its `findingKey` and its `condition`, and add `reason`, `approvedBy` and `expiresAt` (UTC). It covers that condition only: if the problem changes, it is reported again. The finding stays visible with its exception. The product does not check that `approvedBy` is a real person.

**Stopping a rule, or changing its severity.** Add `rules` to the file:

```json
"rules": [
  {"rule": "G02", "enabled": false, "reason": "owners are being collected", "approvedBy": "E000001"},
  {"rule": "G03", "enabled": true, "severity": "MEDIUM", "reason": "laboratory cluster", "approvedBy": "E000001"}
]
```

`severity` may be left out: the rule then keeps its own. A stopped rule closes nothing: its open findings stay open, not verifiable, with the reason `rule-disabled`. It is stopped for all its sources. G05 cannot be stopped. The console shows it as "Switched off".

**Login roles of PostgreSQL.** To have them checked, list the server. Then give every role that can log in an owner, or declare that it is a person's:

```json
"databaseServers": [{"source": "pg-prod", "personalRoles": [{"name": "ann", "person": "E000002"}, "guest"]}],
"nonHumanOwners": [
  {"source": "pg-prod", "type": "pg.role", "namespace": "", "name": "billing", "owner": "E000001"}
]
```

- The first evaluation reports every login role that you have not declared. That includes the first superuser, usually `postgres`, and the role with which the connector reads. A role without `LOGIN` is never reported.
- Names are compared exactly: `Report` and `report` are two roles. A role deleted and created again with the same name inherits its declaration.
- **`personalRoles` is your statement, and nobody verifies it.** Write whose role it is in `person`, with the employee number: when that person leaves, or is not in the HR data, the role becomes a finding. An entry with the name alone still works, but nobody notices when that person leaves.
- A finding shows the OID of the role, not its name. To find the name, ask the server: `SELECT rolname FROM pg_roles WHERE oid = 16384;`
- An older version of the core refuses a file with `databaseServers`, and records nothing. Remove that part, and the `pg.role` owners, before you go back to one. A version that knows `databaseServers` and not `person` refuses the entries with a person: write them as plain names first. The next evaluation then closes their findings, although nobody has lost the access: note them down before.

**When the person of a role has left.** The finding is `HIGH` if the HR data say that the person left, also when their record is deleted later. It is `MEDIUM` if the number is not in the HR data, or is no longer there without a word about leaving: look first for a mistake in the number.

- **To close it,** take the login away on the server (`ALTER ROLE ann NOLOGIN;`), or drop the role, and discover the server again. If the role now belongs to somebody else, or to an application, correct the entry.
- **Do not correct it by going back to the plain name.** That closes the finding too, and nobody has lost the access. The history of the finding says that it ended with `declared-personal`.
- Only `LOGIN` counts. A role with a connection limit of 0, an expired password, no line in `pg_hba.conf` or no `CONNECT` still is a finding.
- **Without a complete and recent reading of the HR data nobody is reported**, and the role is listed as not evaluable. G01 is less strict: about the same person it can report the directory account while the role is "not evaluable".
- An HR file that is complete but wrong is believed: if half of the people are missing from it, their roles are findings. Only a file without anybody is recognised. Correct the file, and discover and evaluate again: the findings close.

**All the bindings of a cluster.** To have the ClusterRoleBindings checked too, and to hear of a declared binding that is no longer there, list the cluster with its ClusterRoleBindings:

```json
"desiredClusters": [
  {"source": "k8s-lab", "clusterRoleBindings": [
    {"name": "cluster-admin", "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
     "subjects": [{"kind": "Group", "namespace": "", "name": "system:masters"}]}]}
]
```

- Every binding must be in the list, also the dozens that Kubernetes makes by itself. The command below writes the entry of a cluster from what is in it. **Read that list before you use it: it approves everything there is, also a binding that is already wrong today.**
- A binding that is not there is a finding `LOW`, with the problem `MISSING`. If you removed it on purpose, take it out of the file: the next evaluation closes the finding.
- Take out the bindings of a namespace that you delete. Otherwise G03 is not evaluable for that whole cluster.
- These findings cannot be corrected from the product: you correct them in the cluster, or in the file.
- **After you remove a RoleBinding that differed from its declaration** (§3 to §5), the declared one is missing, and the next evaluation says so with a `LOW` finding. Create it again as declared, or take it out of the file.
- An older version of the core refuses a file with `desiredClusters`, and records nothing.

This command writes the entry of a cluster, here for a source named `k8s-lab`:

<!-- approve-cluster-bindings -->
```bash
kubectl get clusterrolebindings -o json | jq '{source: "k8s-lab", clusterRoleBindings: [.items[] | {name: .metadata.name,
  roleRef: {kind: .roleRef.kind, name: .roleRef.name}, subjects: ([.subjects[]? | {kind, name,
  namespace: (if .kind == "ServiceAccount" then .namespace else "" end)}] | unique)}]}'
```

**All the privileges of a PostgreSQL server.** To have the role memberships and the privileges on databases, schemas and tables checked, list the server a second time, with everything it should have:

```json
"databaseServers": [{"source": "pg-prod", "personalRoles": ["ann"]}],
"desiredDatabaseServers": [
  {"source": "pg-prod",
   "memberships": [{"role": "readers", "member": "ann", "admin": false, "inherit": true, "set": true}],
   "grants": [
     {"on": {"kind": "schema", "database": "shop", "name": "sales"}, "grantee": {"role": "readers"}, "privileges": ["USAGE"], "grantable": []},
     {"on": {"kind": "relation", "database": "shop", "schema": "sales", "name": "orders"}, "grantee": {"role": "readers"},
      "privileges": ["SELECT"], "grantable": []}]}
]
```

1. Write the first list from the server. The login of the discovery is enough:

   ```bash
   psql -X -A -t -v ON_ERROR_STOP=1 -v source=pg-prod -f tools/governance/postgresql-approvals.sql "host=… dbname=shop user=…"
   ```

2. Run it in every database that is discovered, and join the lists. The memberships and the privileges on the databases are the same each time: keep one copy, because a repeated entry is refused.
3. Take out the **relations** of the schemas that are not discovered: their approval could never be checked. Leave the entries of the schemas themselves, also of `pg_catalog` and `information_schema`. The discovery reads the privileges on every schema of a database, whatever its `schemas` setting says.
4. **Read the list before you use it: it approves everything there is, also what is already wrong today.** Look first at every membership with `admin`, at every `{"public": true}`, and at every `grantable`.

- Something that is there and not in the list is a finding `HIGH`. Something in the list that is not there is `LOW`: if you took it away on purpose, take it out of the file too, and the next evaluation closes the finding.
- **Another owner of a table.** If the role with too many privileges becomes the owner, its finding stays open, not verifiable: it can do more than before, and who owns an object is not judged. Approve the privileges, or give the table to somebody else. The findings about what the old owner had granted to other roles close and open again, because the server writes those privileges anew, in the name of the new owner. An exception for the old finding does not cover the new one.
- What an owner may do with its own objects needs no entry. Nor do `CONNECT` and `TEMPORARY`, which the server itself gives everybody on a new database.
- **Every table needs an entry of its own.** There is none for all the tables of a schema, so a privilege on a new table is a finding `HIGH` until you add it. The file may have at most 8 MiB.
- A change on the server is judged after the next discovery of it. An entry written before that can be a finding `LOW` although what it approves is already there.
- A role given to somebody by two others counts twice: both memberships must be within the entry. The query already joins them into one.
- Names count, not the objects behind them: a role or a table that is dropped and created again with the same name keeps its approval. After you drop a database, take its entries out. Until then the one of the database is a finding `LOW`, and those of its schemas and relations are not evaluable.
- The list holds the memberships that PostgreSQL makes by itself, such as those of `pg_monitor`. A new version of the server can add some.
- **What this rule does not see:** privileges on single columns, on functions and on types, default privileges, who owns an object, and attributes such as `SUPERUSER`. **Whoever grants `SELECT` on every column of a table, one by one, gives the whole table without a finding.** The question about access to the table does not show it either: it answers `DENIED`, with the limit `granted-on-columns`. Only a question about one column confirms the access.
- If somebody lets everybody create objects in a database or schema that is read, the discovery refuses to go on (`postgresql.over-privileged-identity`), and G08 says that it cannot see. It does not name the grant that caused it.
- All the servers listed here have a limit of their own, 100,000 objects and relationships together (`identivyr.governance.database-servers.max-items`). **Beyond it the largest server is left out**, and what it holds is not judged: the evaluation says so, with the limit `database-servers-too-many-items`. Raise the limit, or list fewer servers.
- **Every evaluation writes one row for each open finding.** With a long list of unapproved privileges the database grows at every evaluation: correct the list first, then evaluate periodically.
- The findings hold the names of roles, also of those that are a person's.
- If you take a server out of `desiredDatabaseServers`, its findings are not closed: they stay open and not verifiable.
- These findings cannot be corrected from the product. An older version of the core refuses a file with `desiredDatabaseServers`, and records nothing.

**All the members of a privileged group.** Add `"complete": true` to the group, and to each member its `id`, the `objectGUID` in lower case. A declared member who is not in the group, directly, through other groups or by the primary group, is then a finding `LOW`.

- An account that is not seen is never called missing: it may be deleted, or in a part of the directory that is not read. It is listed as not evaluable (`member-not-observed`). **If you deleted the account, take it out of the file**: nothing else closes the matter.
- An account made again with the same name is another account: it is a member who is not declared.

**Accounts that lead to nobody.** To look for them, list the directory. Under `allowed`, write the accounts that rightly belong to no person:

```json
"accountsWithoutPerson": [
  {"source": "corp-ad", "allowed": [{"name": "breakglass1", "reason": "Emergency access", "approvedBy": "ciso"}]}
]
```

- An account is reported if it has no employee number, if its number is not in the HR data, or if the person it leads to is no longer there. The finding does not say that the account is abusive. It says that nothing read so far shows whose it is.
- There are three ways to close it: write the right employee number in the directory, give the account an owner under `nonHumanOwners`, or add it to `allowed`. `allowed` never expires, so review it. Without the optional `id` (the `objectGUID`), a new account that takes the name takes the approval too.
- **An account can be compliant in two ways.** `held-by-a-person` means that the product is sure whose account it is. `leads-to-a-person-unconfirmed` means that its number is that of a person in the HR data, and nobody has confirmed that the account is really theirs. Whoever can write the number in the directory can therefore silence this rule.
- Without a complete reading of the HR data and of the directory nobody is reported. The same holds for a directory in which no account at all leads to a person, for example one that has only administrative accounts.

**Groups that nobody may have together.** Declare each pair:

```json
"incompatibleGroups": [
  {"id": "pay-and-approve",
   "groups": [{"source": "corp-ad", "name": "payments-create"}, {"source": "corp-ad", "name": "payments-approve"}],
   "reason": "Who creates a payment does not approve it", "approvedBy": "cfo"}
]
```

- A pair has exactly two groups, also of two directories. For three groups write the three pairs. The limit is 64.
- Nested groups and the primary group count. Disabled accounts do not.
- **Outside the laboratory this rule accuses nobody.** It needs to be sure whose each account is, and with real data the product only has candidates (as for G01). Whoever may be in both groups is then listed as not evaluable, and the control says so. Read that list: it is not an "all is well".
- **Two enabled accounts of one person in the same directory** are never told apart with certainty, in the laboratory either: both carry the same number. The rule answers "not evaluable" for that person if the accounts are in the groups. It finds a person with two accounts only if they are in two directories.
- It compares memberships, not what a group allows. **An account that leads to nobody may be anybody's**: if it is in one of the two groups, everybody in the other one is "not evaluable" until you settle whose it is. Switch on `accountsWithoutPerson` for the same directory: it reports the account, and says how to settle it. A service account in such a group needs an owner under `nonHumanOwners`.
- If you take a pair out of the file, or change its `id`, the next evaluation closes its findings, with the reason `pair-withdrawn`. It does not say that anybody left a group. To take out the last pair, leave an empty list: without `incompatibleGroups` the rule looks at nothing, and the findings stay open and not verifiable.

Both rules read Active Directory only, and neither proposes a correction. An older version of the core refuses a file that has one of these parts, and records nothing. Remove them before you go back to one.

**Groups that a midPoint governs.** If your organization decides memberships in midPoint, name each group, the midPoint, and the identifier of the role that gives it:

```json
"midpointGroups": [
  {"group": {"source": "corp-ad", "name": "payments-create"}, "midpoint": "corp-midpoint",
   "role": "5f0c1a52-8f0e-4b8e-9d3c-0a1b2c3d4e5f", "reason": "Governed by midPoint since June", "approvedBy": "ciso"}
]
```

- **Take a membership away in midPoint, not in Active Directory.** midPoint puts back what somebody else takes out.
- Read the directory first and midPoint after it. In the other order nothing is judged. What changed in midPoint in the last five minutes before the directory was read is not judged either.
- The product offers no correction. How to connect midPoint, what each finding means and what each "not evaluable" asks of you: [midPoint as a source](midpoint.md).
- If you take a group out of the list, its findings close with the reason `entrustment-withdrawn`. For the last one leave an empty list. An older version of the core refuses a file with this part.

**Credentials and their policy.** To be told of credentials that are expired, too old or without an expiry, say what you require for each source and account type:

```json
"credentialPolicy": [
  {"source": "corp-ad", "type": "ad.user", "expiryRequired": true, "maxAgeDays": 365, "warnBeforeDays": 14,
   "reason": "Passwords must expire and be rotated", "approvedBy": "ciso"}
]
```

- A policy names a source and one of its account types, and turns G10 on only for that pair; with no `credentialPolicy`, or with G10 disabled, nothing is judged and there is no default. `maxAgeDays`, `expiryRequired` and `warnBeforeDays` are each optional, but a field that is never valid for the type (for example `maxAgeDays` on an AD computer) is refused, and so is a pair that repeats, a source you did not declare, or a type that is not its own.
- `expiryRequired` is about the password, not the account. Removing only it leaves the entry and closes the missing-expiry finding as compliant; removing `maxAgeDays` or the whole entry leaves the findings open and not verifiable. An older version of the core refuses a file with this part.

**What the findings show about people.** A finding of G02 about a role that you declared to be of a person gives the HR identifier you wrote, the OID of the role and, if HR ever had a record of the person, the employment status in the last one. A finding of G08 gives the names of the roles, which can be the login names of people. One about a declared member who is not in a group gives the `objectGUID` of the account, not its name. A finding of G07 gives the HR identifier of the person, the identifiers of the accounts and of the two groups, and the memberships that prove it. A finding of G06 gives the identifier of the account, and the HR identifier of the owner only if the declared owner has left. A finding of G09 gives the identifiers of the account, of the group, and of the person and the role in midPoint. A finding of G10 gives the identifier of the account and the axis, its state (expired, expiring, over the maximum age) and the values of the policy it broke, but **no date** of the credential; still, the day the finding opened, together with the policy, lets a reader work out the expiry or the last change to within the time between two evaluations, and that history cannot be erased. No name, login name or employee number of an unknown person is shown. A `platform-viewer`, a `platform-operator` or a `platform-admin` can read them, a `platform-auditor` cannot, and each reading is recorded.

## 2. Evaluate

Evaluate after a discovery was published. This uses the files that the demonstration wrote. They are there only while it is running, because `demo.py stop` removes its secrets:

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/demo/core-runtime \
IDENTIVYR_GOVERNANCE_DECLARATIONS=.lab-data/identivyr-admin/demo/declarations.json \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar governance-evaluate \
  --spring.config.additional-location=file:.lab-data/identivyr-admin/demo/core.yml
```

It evaluates once, stores the result and ends. Exit status 0 means recorded. 4 means recorded, but [a source exceeded a limit](#a-source-that-exceeds-a-limit), and what depends on it was not judged. 3 means refused with nothing recorded, and the reason is a code on standard error. 1 means failed.

To repeat the discoveries and the evaluation at an interval, use [periodic.py](architecture.md#at-an-interval). It is a program beside the product. Your installation must start it, and must renew the credentials that expire, such as the token of the cluster.

### Who answers for what

`owners-report` lists every identity that G02 looks at, with its declared owner and the answer of G02. It takes the same variables and the same configuration, reads only, and stores nothing:

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/demo/core-runtime \
IDENTIVYR_GOVERNANCE_DECLARATIONS=.lab-data/identivyr-admin/demo/declarations.json \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar owners-report \
  --spring.config.additional-location=file:.lab-data/identivyr-admin/demo/core.yml \
  --identivyr.owners-report.format=text
```

Without `format` it is JSON. Add `--identivyr.owners-report.person=E000001` for what one person is declared to answer for, and the PostgreSQL roles that you declared to be theirs.

- **It is a register, not a proof.** The declarations say who answers, and nobody verified it.
- Read the sources at the top first. One that was not read completely, or that your declarations do not name, has identities that are missing below.
- An identity that is not evaluable is not one without an owner.
- The last part of the report lists what you declared and no identity has: a misspelt name, or an account that G02 does not look at.
- The report names people by their HR identifier, and it holds account names. **Reading it leaves no trace in the audit record.** Protect the file.

Exit status 0 means written, 3 refused with no report, and 1 failed. All the fields are in [Reports](reports.md#who-answers-for-what).

### Who holds a privileged access

`privileged-report` lists, across Kubernetes, PostgreSQL and Active Directory, who holds an access that is privileged by itself. It takes the same variables and configuration, reads only, and stores nothing. It uses the declarations for the privileged Active Directory groups:

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/demo/core-runtime \
IDENTIVYR_GOVERNANCE_DECLARATIONS=.lab-data/identivyr-admin/demo/declarations.json \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar privileged-report \
  --spring.config.additional-location=file:.lab-data/identivyr-admin/demo/core.yml \
  --identivyr.privileged-report.format=text
```

Without `format` it is JSON. Add `--identivyr.privileged-report.source=<key>` or `--identivyr.privileged-report.system=kubernetes|postgresql|directory` to keep one source or one system. An empty list is never "no privilege": the `missing` block says what was not read. Exit status 0 means written, 3 refused with no report, and 1 failed. All the fields, the criteria and the refusal codes are in [Reports](reports.md#who-holds-a-privileged-access).

### Which credentials exist and when they expire

`credentials-report` lists, across the same three systems, the credentials' metadata — never a value, a hash or a key: whose a credential is, when it last changed and when it expires. It takes the same variables and configuration, reads only, and stores nothing.

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/demo/core-runtime \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar credentials-report \
  --spring.config.additional-location=file:.lab-data/identivyr-admin/demo/core.yml \
  --identivyr.credentials-report.format=text
```

Without `format` it is JSON. Add `--identivyr.credentials-report.source=<key>` or `.system=kubernetes|postgresql|directory` to keep one source or one system. The Active Directory dates appear only once the connector's `collect-account-dates` setting is switched on and a new collection has run; until then the source is named in `missing` as `ad-dates-not-collected`. An empty list is never "no credential". A source of another system, such as Keycloak, is named in `missing` as `source-not-covered`, and a Secret that only a workload names is not a row. All the fields, the closed expiry set, the persistence limit and the personal-data risk are in [What credentials exist](credentials-report.md).

To repeat the discoveries and the evaluation at an interval, use [periodic.py](architecture.md#at-an-interval). It is a program beside the product. Your installation must start it, and must renew the credentials that expire, such as the token of the cluster.

A `platform-viewer`, a `platform-operator` or a `platform-admin` ([roles](administrative-roles.md)) reads the findings in the console, under **Findings**, or through the API, `GET /api/v1/admin/governance/findings` ([API reference](api-reference.md)). Nobody can close or assign a finding there. Every answer says how many controls and objects could not be evaluated: a list without findings alone does not mean that all is well. **Findings, Latest evaluation** says how the latest attempt to evaluate ended; if it failed, what follows is an older evaluation. In the lab, without a token, the open ones are also in the database:

```bash
docker compose -p identivyr-admin -f infra/admin-plane/compose.yaml exec -T -u postgres platform-db \
  psql -d identivyr -c "select rule, severity, change, object_source, object_id from identivyr.governance_finding where open order by rule"
```

**Posture** in the console puts side by side the open findings by rule, what could not be evaluated, the age of the sources and the corrections. It gives no score. See [the posture page](architecture.md#posture).

| Change | Meaning |
| --- | --- |
| `OPENED`, `UNCHANGED`, `CHANGED` | The problem was seen in this evaluation |
| `NOT_VERIFIABLE` | It was open, and now nobody can tell. It stays open |
| `CLOSED_COMPLIANT` | The object was read again and is as declared |
| `CLOSED_ABSENT` | A complete reading no longer has the object. It may still exist outside what is read |

**Who changed it?** For a RoleBinding with a finding, `GET /api/v1/admin/governance/changes` says whether each observed change came from the correction path (`THROUGH_REMEDIATION`), was made outside it (`OUTSIDE_REMEDIATION`), is no change of the binding (`NO_CHANGE_OBSERVED`), or cannot be determined. It never says who made a change outside the path: that is not observed. See [Observed changes](api-reference.md#observed-changes).

### A source that exceeds a limit

It does not stop the others. What depends on it is not evaluable, and nothing is cut in silence: rule G05 reports its controls, with the reason and the name of the limit, and its open findings stay open as `NOT_VERIFIABLE`. No finding closes because of it. The command ends with exit status 4 and names the source and the limit. Once the source is within the limits, the next evaluation judges it as before.

| Limit | What is not evaluable | Reason |
| --- | --- | --- |
| `access.loading.max-items`, all the declared sources together. Also 10,000 coverage entries together, and `access.loading.max-duration` for each source alone | Every source that was left out | `source-over-bound` |
| `identity.bounds.*`, for each directory alone with the people | Whatever needs to know whose an account of that directory is: G01, G06, G07 | `correlation-over-bound` |
| 1,000,000 steps for one question about a membership, and 1,000 times as many for all those about one directory | G04 and G07 on that group, from that question on | `membership-over-bound` |

If the declared sources are together above `max-items`, the largest one is left out, then the next, until the rest is within it. The people are left out only if they do not fit alone, because the other sources are judged with them. Of a cluster only service accounts, bindings and their subjects count, and of a PostgreSQL server only roles. An object that was deleted still counts.

**Keep the normal total plus the largest source (the people apart) below `max-items`.** Then a source that grows can only leave out itself. Otherwise it can take the place of a larger one. The source of the people is the exception: it is left out last, so if it grows, the others are left out first. If you raise a limit, the core needs more memory. The properties are in the [configuration](configuration.md).

`owners-report` and the questions about access do not work in this way: they are refused if what they read exceeds a limit.

## 3. Propose

In the console, open the finding and choose **Propose its deletion…**. Only an open finding of rule G03 about a RoleBinding can be corrected; for the others the page says why not. You must be a `platform-operator` or a `platform-admin`, not also a `platform-auditor`, who signed in with the second factor in the last 5 minutes: otherwise the console asks you to sign in again, and you send the proposal once more.

The console sends the key of the finding and nothing else. Through the API it is `POST /api/v1/admin/remediations` with `{"finding": "G03:…"}`.

The core writes the document from its last complete reading, never from the request, and submits it to the Approval Authority. It refuses when the RoleBinding is not in that reading, has more than one subject, or already has an open proposal. The answer names the reason.

**Corrections** in the console, and `GET /api/v1/admin/remediations`, list the latest 100. If the corrections are switched off in the core, which is the default, the page says so and the API answers `404`. The page of one shows the exact document with its digest, to compare with the authority's page, the course and the evidence of the result. The state goes from `PROPOSED` to `SUBMITTED`, `VERIFYING` and `CLOSED`.

## 4. Decide

The Approval Authority is a separate program with its own database, its own signing key and its own pages, at `http://approval.localhost:8083/approval`. The core can propose. It cannot approve.

| Role | May |
| --- | --- |
| Requester (`idv-admin`) | Confirm or withdraw a request made in their name; revoke its approval; halt all grants |
| Approver (`idv-approver`) | Approve or reject the request of someone else; revoke an approval; halt all grants; lift the halt |

Before you approve:

1. Read "What will be deleted". That part is exact, and the approval is tied to it: any change needs a new operation.
2. Do not decide on "Analysis by the core". The authority shows it and cannot check it.
3. Ask the owner of the namespace. The page cannot prove that the RoleBinding is unwanted.

An approval lasts one hour. **Revoke** stops it for one operation, **Halt all grants** stops everything. A permission that the executor already holds stays usable for at most 60 seconds.

**Whose account each one is.** The authority cannot recognise two accounts of one person, so you declare the people. Under `identivyr.authority.people`, write one entry for each person who requests or approves, with the Keycloak user IDs of all their accounts:

```yaml
identivyr:
  authority:
    people:
      - [<user ID>, <another user ID of the same person>]
      - [<user ID>]
```

An operation is approved only when requester and approver are accounts of two declared people. Without this property nothing can be approved; the page says why. A declaration taken away also stops the operations already approved. The authority believes what you write: two accounts of one person on two lines count as two people. If Keycloak's accounts are made again, their IDs change: add each new one to the same person, next to the old one. The older property `same-person` no longer exists, and the authority does not start while it is there.

**Protected namespaces.** If IDENTIVYR, or anything else that must never lose access, runs in a namespace whose name does not begin with `identivyr` or `kube-`, write it in both places: `identivyr.authority.protected-namespaces` for the authority and `kubernetes.protected-namespaces` for the executor. The first protects the bindings in the namespace, the second the access of its service accounts. A name that the program does not know in its configuration file (for the authority, under `identivyr`), or a text that cannot be a namespace, stops the start. **A protection can still be missing without an error.** Both accept a valid but wrong name, such as `platfrom`. Both ignore, without a word, a variable whose name does not begin with `IDENTIVYR_`, such as `IDENTVYR_…`, and one that begins with it but does not have `PROTECT` in the name, such as `IDENTIVYR_PROTCTED_NAMESPACES`. The authority checks every name that begins with `IDENTIVYR_AUTHORITY_`; the executor ignores them, because they are not its own. The authority also ignores a list written outside `identivyr` in a file. After every change compare both lists with `kubectl get namespaces`. The authority writes its own in the log at the start.

**The record of the decisions** is a hash-chained ledger. To check it:

```bash
IDENTIVYR_APPROVAL_SECRETS_DIR=infra/admin-plane/.secrets/approval-runtime \
IDENTIVYR_APPROVAL_DB_URL=jdbc:postgresql://127.0.0.1:15433/approval \
  java -jar backend/apps/approval-authority-app/target/approval-authority-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
```

Exit status 0 means intact, 1 not intact, 2 not readable. It cannot detect that the newest events were cut off, or that everything was rewritten by whoever controls the database server.

## 5. Remove

The executor makes one pass and ends. It asks the authority for work, checks the signed permission, reads the RoleBinding again, and deletes it only if it is exactly the approved one. It never retries blindly: after an answer that was lost, it looks at the cluster first.

The demonstration runs it for you. Its configuration is `.lab-data/identivyr-admin/demo/executor.properties`. By hand, while the demonstration is running:

```bash
infra/kubernetes-lab/kubernetes-lab.sh executor-token
install -m 600 infra/kubernetes-lab/.secrets/executor/kubernetes_token infra/admin-plane/.secrets/demo/executor-runtime/
IDENTIVYR_EXECUTOR_CONFIG=.lab-data/identivyr-admin/demo/executor.properties \
IDENTIVYR_EXECUTOR_SECRETS_DIR=infra/admin-plane/.secrets/demo/executor-runtime \
  java -jar backend/apps/executor-app/target/executor-app-0.1.0-SNAPSHOT-exec.jar execute
```

The token lasts 10 minutes.

| Exit status | Meaning | Do |
| --- | --- | --- |
| 0 | Nothing left to do or to report | – |
| 2 | Wrong configuration; nobody was contacted | Read the message |
| 3 | The outcome of an attempt is not known | Wait 75 seconds and run it again |
| 4 | The authority does not answer, or refused a report | Start the authority, run it again |
| 5 | The executor's database does not answer, or another executor is running | – |
| 6 | The local halt is in force | Remove the halt file |

| Outcome in the authority | Meaning |
| --- | --- |
| `APPLIED` | The cluster acknowledged the deletion |
| `FOUND_ABSENT` | It is gone, and nobody can tell whether this attempt removed it |
| `PRECONDITION_CHANGED` | It is no longer what was approved. Nothing was changed |
| `REFUSED` | The executor never does this: a protected object, or a namespace that it does not cover |
| `NOT_APPLIED` | It is still there. Another attempt may follow |
| `UNKNOWN` | Not known. No other attempt starts until the cluster was read |

**To stop the executor on its own machine**, create the file named by `executor.halt-file` in its configuration. While it exists, nothing new starts.

**If it stays at 3**, look at the RoleBinding on the cluster. If nobody can tell any more, run the same command with `abandon <operation-id>` instead of `execute`, and revoke the approval in the authority. The operation is never attempted again.

## 6. Verify

The outcome of the executor is not the result. The core concludes on three conditions, and only on evidence that began at least 10 seconds after the outcome:

| Condition | Evidence |
| --- | --- |
| `bindingAbsent` | A new complete discovery no longer has the RoleBinding |
| `notRecreated` | The same discovery has none of that name that gives the same role to the same ServiceAccount |
| `accessRemoved` | The cluster denies every permission that the role gave. The access verifier asks it, with an identity that can do nothing else |

Neither the discovery nor the verifier starts by itself after a removal. By hand, while the demonstration is running:

```bash
infra/kubernetes-lab/kubernetes-lab.sh verifier-token
install -m 600 infra/kubernetes-lab/.secrets/verifier/kubernetes_token infra/admin-plane/.secrets/demo/verifier-runtime/kubernetes_token_k8s-lab
IDENTIVYR_VERIFIER_CONFIG=.lab-data/identivyr-admin/demo/verifier.properties \
IDENTIVYR_VERIFIER_SECRETS_DIR=infra/admin-plane/.secrets/demo/verifier-runtime \
  java -jar backend/apps/access-verifier-app/target/access-verifier-app-0.1.0-SNAPSHOT-exec.jar
```

Exit status 0 means that every question was asked and delivered, 1 that something waits for the next pass, 2 a wrong configuration, 3 that the core did not answer.

| Conclusion | Meaning |
| --- | --- |
| `VERIFIED` | All three conditions hold |
| `NOT_SATISFIED` | At least one does not. `stillGivenBy` names the bindings that still give the access, if they were found |
| `PARTIALLY_VERIFIED` | The RoleBinding is gone, and the rest cannot be told. `gaps` says why, for example a wildcard in the role, or another binding that gives a part of it on single names |
| `UNKNOWN` | Nobody can tell whether the RoleBinding is gone |
| `NOT_CHANGED` | Rejected, withdrawn, revoked, expired, or concluded by the executor without a change |
| `NOT_ACCEPTED` | The authority refused the document |

Without the missing evidence the verification ends after 24 hours with what it has. The finding is closed by the next evaluation only, never by a conclusion.

## 7. Not in this version yet

- Undoing a removal. To give the access back, someone creates the RoleBinding again and declares it.
