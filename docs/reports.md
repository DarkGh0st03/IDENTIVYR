# Reports about owners and privileged accesses

Two commands of the core. Both read the results of the last discoveries, write nothing in the database and leave no trace in the audit record. **Both hold personal data: protect the file.** They are not in v1.0. A third one lists the [credentials that exist and when they expire](credentials-report.md). The console and the API show the [register of the owners](#the-same-register-through-the-administration-api) and the list of the credentials too, and those readings are in the audit record.

## Who answers for what

`owners-report` lists the identities that rule G02 looks at, and who is declared to answer for each. The rule is in the [guide to governance](using-governance-and-remediation.md).

**It is a register, not a proof.** A declaration says who answers, and nobody verified it.

```
IDENTIVYR_GOVERNANCE_DECLARATIONS=declarations.json \
  java -jar core-app.jar owners-report --spring.config.additional-location=file:core.yml \
  [--identivyr.owners-report.format=json|text] [--identivyr.owners-report.person=E000001]
```

- It reads what `governance-evaluate` reads, with the same configuration, database role and bounds, and it writes nothing in the database.
- The report goes to standard output, or to the file named by `IDENTIVYR_OWNERS_REPORT`. An existing file is replaced.
- `person` keeps only what that person is declared to answer for, and the PostgreSQL roles that are declared to be theirs. The state of the sources and the counts stay those of the whole register.
- The two options are arguments only. One that is misspelt, also in upper or lower case, empty or given twice is refused: ignored, it would give another report than the one you asked for.

| Exit status | Meaning |
| --- | --- |
| 0 | Written, also with violations or with sources that were not read: the report says so |
| 3 | Refused, no report. The code is on standard error |
| 1 | Failed. Part of the report may be there, if the disk is full or the reader stopped: do not use it |

The codes are those of `governance-evaluate`, with `bound:` and the name of the limit if what it reads [exceeds one](using-governance-and-remediation.md#a-source-that-exceeds-a-limit): this report is then refused as a whole. There are three more:

- `option-not-valid`;
- `person-not-found`: neither HR nor the declarations name the person. An empty list would read as "answers for nothing";
- `person-not-found-and-hr-not-completely-read`: the same, but the HR records were not read completely, so the person may exist.

### The report of the owners

| Field | Content |
| --- | --- |
| `limits` | What the register does not say |
| `sources` | Each declared source with its `reading` (`complete`, `not-complete`, `never-read`), the `reasons`, how many identities are not evaluable by reason, and whether a discovery waits to be published |
| `sources_not_declared` | Sources that the core knows and the declarations do not name. Their identities are not here |
| `counts` | All identities, by type and outcome |
| `identities` | One row for each object that G02 looks at |
| `declarations_without_identity` | What is declared and no row has |

A row:

| Field | Content |
| --- | --- |
| `source`, `type`, `id`, `namespace`, `name` | The object, and the name with which it is declared |
| `nature` | `non-human` (service account, computer), `service-indicated` (directory user with a service principal name), `service-not-known` (it was not observed whether the user has one), `not-known` (PostgreSQL role: a person or a program may use it) |
| `outcome`, `reasons`, `problem` | The answer of G02, unchanged. `problem` is `NOT_DECLARED` or `OWNER_TERMINATED`; for a role that is declared to be of one person, `PERSON_TERMINATED`, `PERSON_NO_LONGER_IN_HR` or `UNKNOWN_PERSON`. `outcome` is null if the declarations stop the rule: the register does not judge in its place |
| `accepted_until` | The end of the exception that covers the violation. It is still a violation |
| `declared_owner` | The HR identifier, whatever the outcome. Never a name |
| `declared_person` | The HR identifier of the person whose PostgreSQL role this is declared to be, whatever the outcome. `null` if the declarations do not say. A row never has both this and `declared_owner` |
| `observation`, `last_observed`, `age` | The state of the last observation, when the core received the start of that run, and whether that is recent |

Why a declaration has no row:

| `reason` | Meaning |
| --- | --- |
| `account-without-service-indication` | The directory user exists without a service principal name, so G02 does not look at it |
| `name-not-observed` | Not found, but an object of that type was observed without its name, and may be this one |
| `source-not-completely-read` | Not found, and the source was not read completely: it may exist |
| `not-in-the-perimeter-read` | Not in what is read, which was read completely. It may exist outside it, for example in a namespace that nobody reads |

`declared_as` is `owned`, or `personal` for a name in `personalRoles` that no role has: a misspelt one is found here. These rows have `declared_person` too.

**The text** says the same in columns. It counts and names three groups without listing them: objects that are no longer in what is read, roles that cannot log in, and ordinary computers. With `person` it lists everything. Characters that cannot be seen, or that turn the text around, are shown as their code, so that a name cannot pretend to be a row. The JSON has only ASCII characters, for the same reason.

### The same register through the administration API

`GET /api/v1/admin/governance/non-human-identities`, for `platform-viewer`, `platform-operator` and `platform-admin`, and not for `platform-auditor`.

`governance-evaluate` saves the register that it used, in the transaction that records the evaluation. The API reads it from the database: it does not read your file, and a change of the file is here only after the next evaluation.

If the evaluation left a source out because it exceeds a limit, the register is saved without the identities of that source, and those of the register before do not stay. `register.sources` calls it `not-complete`, with the reason `source-over-bound` and the limit. If the people are the source left out, no declared owner is confirmed: the identities are there, and not evaluable. The command, unlike the evaluation, still refuses.

| Parameter | Values |
| --- | --- |
| `source`, `type` | A source, and a type such as `k8s.service-account` |
| `outcome` | `violation`, `compliant`, `absent`, `not-applicable`, `not-evaluable`; `not-judged` if the declarations stop the rule |
| `owner` | `declared`: the declarations name an owner, or the person whose PostgreSQL role it is. `not-declared`: neither |
| `name` | A part of the name of the identity, in upper or lower case. `%` and `_` are ordinary characters. It does not search for owners |
| `limit`, `cursor` | 1 to 200, 50 if not given; `next` of the page before, with the same filters |

The answer has, in this order:

| Field | Content |
| --- | --- |
| `evaluation` | The last evaluation, as in the other lists of the governance. `null` if there was none |
| `limits` | What the list does not say |
| `register` | Of which evaluation the list is, and what that evaluation could not read. `null` if none has saved one |
| `matching` | How many identities pass the filters |
| `identities` | The rows of [the report](#the-report-of-the-owners), with the names written as `declaredOwner`. `null`, and not empty, if there is no register |
| `next` | The cursor of the next page, or `null` |

**Read `register.standing` before an owner.** It is never empty:

| Value | Meaning |
| --- | --- |
| `current` | It is of the last evaluation, no source changed after it, and nobody tried another. Always alone. **It does not mean "true now":** the core does not know whether your file changed since, or whether the discoveries stopped. Look at `evaluatedAt` |
| `sources-changed-since` | The sources in `sourcesChangedSince` were read again, or are configured differently |
| `later-attempt-not-recorded` | Somebody evaluated again, and that attempt was refused, failed or has no recorded end. `laterAttempt` says which. The declarations may have changed |
| `not-of-the-last-evaluation` | A program from before V17 recorded the last evaluation, and left the register as it was |
| `later-attempts-not-known` | So much was recorded after the evaluation that the attempts were not looked for. [`attempts`](api-reference.md) lists them |

The rows are of that moment too. `outcome`, `observation`, `age` and `acceptedUntil` are saved and not computed again: evidence that was `fresh` may be old now, and an exception may have ended.

`register` also has `sources`, `sourcesNotDeclared` and `counts` as in the report, always of the whole register. `declarationsWithoutIdentity` has only numbers, by source and reason: the command names them.

- After another evaluation the next page is refused with 409 and no body. Begin again.
- Each reading is in the audit record as `admin.governance.read`, with the names of the filters that were used and never their values.
- It is an address with a query: the text of `name` can stay in the history of a browser or in the log of a proxy.

The console shows it at `/non-human-identities`: [guide](architecture.md#lists-of-credentials-and-of-non-human-identities).

**Personal data.** The table keeps, for the last register only, the HR identifiers of owners and of the persons of login roles, and the names of the identities. A PostgreSQL role can have the name of a person.

What stays of a person whom you take out of the declarations:

- The HR identifier leaves the table with the next evaluation that succeeds. **If none succeeds, it stays.** It also stays if you go back to a program from before V17, which does not touch the table.
- An identity stays with its name for as long as its source shows it. A role that has the name of the person is still there, without `declaredPerson`.
- Findings, their history and the copies of the database keep what they already had. PostgreSQL frees the space of deleted rows later, with `VACUUM`.

**Time and memory**, on 29 December 2026, with 7,500 synthetic identities, 4 CPUs and `-Xmx512m`:

| What | Time | Most memory of the process |
| --- | --- | --- |
| `governance-evaluate` before the register was saved, three times | 7.2 to 9.2 s | 401 MB |
| `governance-evaluate` that saves it, three times | 7.9 to 8.1 s | 404 MB |
| A page of 200, 38 pages | median 0.03 s, at most 0.15 s | 303 MB |

Saving the register costs about 0.8 s; the 9.2 s was the first start of all. One reader at a time was measured, on synthetic data.

**In the laboratories**, on the same day, the API gave the same as the two commands: 124 PostgreSQL roles, and 30 identities of Active Directory and Kubernetes.

**It is not evidence.** The register is not in the ledger, and `verify-ledger` does not look at it. The finding is the evidence.

### Limits of the register

1. **Reading the report of the command leaves no trace in the audit record**, as for the other reports of the command line. The API records each reading. The report holds personal data: HR identifiers, account names, and the names of PostgreSQL roles, which may be names of people. Whoever has the credentials of the core's database can read them anyway.
2. A person answers, not a team.
3. A directory user without a service principal name is not recognised as a service account. If it is declared, it is in `declarations_without_identity`; if not, nothing says so.
4. A PostgreSQL role is a person's only because the declarations say so. If they call it personal without naming the person, no part of the report about one person has it. The directory accounts that a person holds are not there either, unless the person is their declared owner: this report does not use the correlation.
5. Users and groups that are only named in a RoleBinding are references, not observed identities. They are not here.
6. A misspelt name appears twice: as a declaration without an identity, and as an identity without an owner.
7. The identifier given with `person` stays in the history of the shell and in the list of processes.
8. PostgreSQL servers are here only if the declarations list them.

## Who holds a privileged access

`privileged-report` lists, across Kubernetes, PostgreSQL and Active Directory, who holds an access that is privileged by itself. The criteria are fixed, and every line names the one that made it.

**It is a reading of the last discoveries, not a proof of the present.** A line rests on what the connectors last published; what was not read is said before the list.

```
IDENTIVYR_GOVERNANCE_DECLARATIONS=declarations.json \
  java -jar core-app.jar privileged-report --spring.config.additional-location=file:core.yml \
  [--identivyr.privileged-report.format=json|text] \
  [--identivyr.privileged-report.source=<key>] \
  [--identivyr.privileged-report.system=kubernetes|postgresql|directory]
```

- It reads what the evaluators read, with the same configuration, database role and bounds, and it writes nothing in the database.
- The report goes to standard output, or to the file named by `IDENTIVYR_PRIVILEGED_REPORT`. An existing file is replaced.
- `source` keeps one source by its key; `system` keeps one of the three systems. Both may be given together.
- `IDENTIVYR_GOVERNANCE_DECLARATIONS` names the declarations file, for the privileged Active Directory groups. Absent, the directory section says so and the rest of the report still runs; present but invalid, the command refuses.
- The options are arguments only. One that is misspelt, also in upper or lower case, empty, given twice, or that names an unknown system is refused: ignored, it would give another report than the one you asked for.

| Exit status | Meaning |
| --- | --- |
| 0 | Written, **even when no privileged source was read**: the `missing` block says so |
| 3 | Refused, no report. The code is on standard error |
| 1 | Failed. Part of the report may be there, if the disk is full or the reader stopped: do not use it |

### Refusals

Each writes its code on standard error and no report; narrow with `source` or `system`, or read the source again, as noted.

| Code | Why | What to do |
| --- | --- | --- |
| `option-not-valid` | An option misspelt, empty, repeated, or an unknown system | Fix the option |
| `declarations <reason>` | The declarations file is unreadable or does not satisfy the schema | Fix the file |
| `unknown-or-not-a-privileged-source` | The `source` key is no Kubernetes, PostgreSQL or Active Directory source | Use a real source key |
| `too-many-rows-use-source-to-narrow` | The lines **plus** the `missing` entries pass 50,000 | Narrow with `source` or `system` |
| `too-many-items-use-source-to-narrow` | The reading itself is too large (`identivyr.access.loading`: over 100,000 items or 10 sources) | Narrow with `source` |
| `too-many-coverage-entries` | The sources together have more coverage entries than the reading allows | Narrow with `source` |
| `privileges-max-lines` | One reader produced more than 50,000 lines before the command's own count | Narrow with `source` or `system` |
| `kubernetes-max-steps`, `postgresql-max-steps`, `directory-max-steps` | A reader's walk passed its step budget (for example a very large Active Directory group) | Narrow with `source` or `system`; the other systems still read |
| `work-limit-reached` | The shared work budget ran out during a walk | Narrow with `source` or `system` |
| `time-limit` | The reading passed its time budget | Narrow with `source` |

### The report of the privileged accesses

| Field | Content |
| --- | --- |
| `limits` | What the report does not look for ([below](#what-the-report-does-not-look-for)) |
| `source_filter`, `system_filter` | Present only when the option was given |
| `sources` | Each source, with its `system`, how completely it was read (`reading`: `complete`, `not-complete`, `never-read`), the freshness of its evidence (`age`: `fresh`, `stale`, `never-observed`, `undetermined`), and `run_in_progress` when a collection is open |
| `evaluated_at` | The instant the projection was read, present when a source was read. Two reports on the same data differ here, and later ones may differ in `age` and `certainty`, because evidence gets old. The order of rows and fields is fixed |
| `missing` | What was not read, **before** the list: an empty list is never "no privilege" |
| `privileges` | One line for each privileged access |

A line:

| Field | Content |
| --- | --- |
| `source`, `system` | The source and one of `kubernetes`, `postgresql`, `directory` |
| `criterion` | The fixed criterion ([below](#the-criteria)). Every line names exactly one |
| `subject` | `kind`, `namespace` where there is one, `name`, and the native `id`. **Only identifiers, never the name of a person from human resources** |
| `scope` | `cluster` or `namespace:<n>` (Kubernetes), `database-cluster` (PostgreSQL), `domain` (directory) |
| `certainty` | `observed` only when the evaluator would call the grant definitive; `uncertain` otherwise (see below) |
| `expiry` | See [Expiry](#expiry) |
| `path` | How the access is held. Kubernetes: the binding, role and rule; the rule shows which resource and verb made the line. PostgreSQL: the reached role by OID and its name when known, with the derivation `chain`. Directory: the group. The order of rows and of fields is fixed |
| `observed_at` | When the evidence behind the line claims to have been observed: the rule (Kubernetes), the subject role (PostgreSQL), the member account — **not** the membership — (directory). Absent for a member no one observed (which also has a null `name`) |
| `resource_names` | Kubernetes only, when the grant is limited to named objects |
| `admitted` | Directory only: whether the declaration's admitted list names this member |
| `can_enter` | Whether the account is not blocked from signing in at this one check: PostgreSQL `can_login`, or an Active Directory account that is not disabled. It does **not** look at an expired password, a lockout or an account-expiry date. Absent for a group |
| `note` | On a Kubernetes wildcard line: it grants everything and contains the other criteria |

`certainty` is not only about freshness. A line is `uncertain` when the evaluator's judgment is not definitive: stale or no-longer-confirmed evidence, **and also** a Kubernetes grant limited to named objects (always, even with fresh data, because a named grant is never a full cover), a Kubernetes service account whose object was never observed, or premises read in collections that cannot be compared under one consistency claim.

#### The `missing` block

Each entry has `about` (the thing concerned, as `type/id` or a source key, absent when general), `reason` (the code below, often `criterion/reason-code`) and `detail` (a sentence). The `missing` entries count toward the 50,000 limit together with the lines.

| Reason | Meaning |
| --- | --- |
| `no-source-read` | No Kubernetes, PostgreSQL or Active Directory source was read at all |
| `source-not-complete`, `source-never-read` | A source was not read to the end (with the distinct coverage outcomes behind it, such as `PARTIAL`, `FAILED`, `UNSUPPORTED`); its privileges may be incomplete |
| `no-declarations` | No declarations file: the privileged groups are not known |
| `no-privileged-group-declared` | The declarations name no privileged group at all |
| `no-privileged-group-for-source` | A directory was read, but no privileged group is declared for it |
| `declared-directory-not-read` | A directory has declared privileged groups but was not among the sources read |
| `no-configured-subtree` | A directory source has no configured boundary to read membership in |
| `k8s-role/...`, `k8s-rule/...`, `k8s-subject/...` | A Kubernetes role, rule or subject that could not be read (role not found, facts incomplete or unreadable), or a binding whose subject list was cut short |
| `k8s-escalate/ambiguous-name` (and other criteria) | Two readable roles of the same name: which one applies cannot be decided |
| `k8s-.../premise-unknown`, `.../subject-not-readable` | A premise of unknown state, or a subject with no readable name |
| `pg-attributes/...`, `pg-superuser/...`, `pg-.../attribute-not-observed` | A PostgreSQL attribute that was not observed |
| `pg-predefined/...`, `pg-can-set-role/...`, `pg-can-grant-itself/...` | A membership whose effect the facts leave in doubt (role referenced but not read, any-role, premise-unknown) |
| `pg-role/role-state-not-known` | A role observed by a membership but whose own state is not known |
| `ad-member/privileged-group-not-current` | A declared privileged group not observed as current in its directory |
| `ad-member/membership-uncertain` | A member named by a membership the evaluator cannot settle (an unseen member, or an uncertain or superseded edge): kept by name |
| `ad-member/members-undecided` | A count of accounts an incomplete coverage leaves undecided, named by no membership: counted, not one line each |

**A limit reached is a refusal, not a cut list.** If the walk of any source exceeds its step budget (for example a very large Active Directory group), the command refuses with code 3 and writes no report, rather than a partial list that would read as the whole truth. As an order of magnitude: a group of 2,500 members among 5,000 accounts is answered, while 5,000 members among 10,000 accounts is refused. Whoever has a group that large gets no report for that directory; `system` still lets the other systems be read.

### The criteria

#### Kubernetes (from the RBAC rules, each rule asked as written, so a `*` on verbs or resources counts)

- `k8s-wildcard`: a rule that grants every verb on every resource of every group, for every name (cluster-admin). It contains the others, so it is the one line for that rule — one per subject, binding and rule.
- `k8s-escalate`, `k8s-bind`: `escalate` or `bind` on `roles`/`clusterroles`.
- `k8s-impersonate`: `impersonate` on `users`, `groups` or `serviceaccounts`.
- `k8s-secret-read`: `get`, `list` or `watch` on `secrets`.
- `k8s-token-create`: `create` on `serviceaccounts/token`.
- `k8s-pod-create`: `create` on `pods`.

For `k8s-escalate`, `k8s-bind` and `k8s-impersonate` the exact resource that made the line (for example `clusterroles` rather than `roles`) is read from the rule in `path`, not repeated in the criterion. The scope is the binding's: a request that a binding of that scope could not make is not a line — a cluster resource cannot be reached from a namespace, except `bind` on `clusterroles`, which a `RoleBinding` can grant. When a rule limits a criterion to named objects, the line is still written, with the names in `resource_names`.

#### PostgreSQL (attributes do not inherit, so "being" and "reaching" are told apart)

- `pg-superuser`: the role is a superuser. One line; it can become anyone.
- `pg-bypassrls`, `pg-createrole`, `pg-createdb`, `pg-replication`: the role has that attribute of its own.
- `pg-predefined`: the role **inherits** a powerful predefined role.
- `pg-can-set-role`: the role can `SET ROLE` to a powerful role.
- `pg-can-grant-itself`: the role has `ADMIN OPTION` and can grant itself a powerful role, except a superuser, which only a superuser may grant.

A role is **powerful** when it is a superuser, has one of the four attributes above, is one of the seven powerful predefined roles, or inherits one of those seven. The seven are `pg_read_all_data`, `pg_write_all_data`, `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program`, `pg_maintain`, `pg_create_subscription`. The other predefined roles are **not** powerful here and never make a line ([below](#what-the-report-does-not-look-for)).

A membership whose effect the facts leave in doubt is in `missing`, not a line. Predefined roles are not subjects of the list; the bootstrap superuser (OID 10) is.

#### Active Directory

- `ad-member`: a member of a declared privileged group. The members include direct members, members through the account's primary group, and members of nested groups; a group that is itself a member appears as a row too. A member that the declaration admits for that group is marked `admitted`, so an admitted member is seen in the list and not read as an anomaly.

### Expiry

`expiry` has three values:

- `no-expiry-on-this-system`: Kubernetes, and the PostgreSQL attributes. The privilege does not expire on its own.
- `expires:<ISO>`: a membership with an end. **No connector reads this today**, so it does not yet appear.
- `expiry-not-observed`: Active Directory, always. A directory can hold memberships that end by themselves (time-bounded memberships, from the 2016 functional level), and the connector does not read whether a given one does. So such a line may in fact be temporary, and is **not** called standing; the report only says the end was not observed.

A PostgreSQL role's `valid_until` is the password's expiry, not the privilege's, and is never used here.

Because no connector yet reads an expiry, the search for standing privileges is partial: the report identifies privilege where it can and says `expiry-not-observed` where it cannot tell whether a membership ends.

### What the report does not look for

These are not criteria, and the report names them here so that an empty answer is not read as "none". The list is not exhaustive ("among them").

- Kubernetes `system:masters` by a client certificate, which RBAC does not describe; and the ways to reach a cluster by another route, among them: `create` on the workloads that start a pod (`deployments`, `daemonsets`, `statefulsets`, `replicasets`, `replicationcontrollers`, `jobs`, `cronjobs`), `pods/exec` and `pods/ephemeralcontainers`, `create` on `persistentvolumes`, `approve` on `certificatesigningrequests`, `update` or `patch` on existing workloads, changes to namespaces, `nodes/proxy`, and admission webhooks.
- A `system:` group (`system:masters`, `system:authenticated`, `system:unauthenticated` and the rest) has no observable membership, so a grant to one is named as a privilege but not expanded to the accounts it reaches.
- PostgreSQL object owners: every table has one, so ownership alone is not reported.
- The predefined PostgreSQL roles that the criteria leave out: `pg_monitor`, `pg_read_all_settings`, `pg_read_all_stats`, `pg_stat_scan_tables`, `pg_signal_backend`, `pg_signal_autovacuum_worker`, `pg_checkpoint`, `pg_use_reserved_connections`, `pg_database_owner`. (Some of these, such as `pg_read_all_stats` and `pg_monitor`, can show the text of other sessions' queries, which may carry data; the criteria still leave them out because none grants read of the table data itself.)
- Active Directory groups that are not declared privileged, and rights delegated through directory ACLs.

### Personal data

The report contains the identifiers of accounts and roles, which can be the names of people. It lists **only** identifiers, never a person's name taken from human resources. The reading leaves no audit trace and writes nothing to the database. Treat the output as it holds personal data: share it only as the data's sensitivity allows.

### How it was compared

In the laboratory each system was given known privileged accesses. The report was then compared with what the system itself answers, in both directions: a real PostgreSQL server, a real Kubernetes API server and a Samba domain controller. No line was missing and none was too many. The programs and what they printed are in [`infra/privileged-report-lab`](../infra/privileged-report-lab/README.md).
