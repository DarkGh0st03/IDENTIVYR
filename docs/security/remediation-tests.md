# Security tests of the verified removal

What was attacked in the path that removes one unapproved RoleBinding, what came out, and what stays open. The code is in [`infra/remediation-gate`](../../infra/remediation-gate/README.md). The path itself is in the [architecture overview](../architecture.md#proposal-and-verification).

**Result: every case that can be run on the product gives the expected result, in the laboratory.** The project ran the tests itself. It was not an independent audit. The result does not say that no other attack exists, or that the product is fit for production.

**Three versions were tested: the source of v1.0, on 24 December 2026, the first work that came after it, on 25 December ([below](#after-v10)), and this version, on 30 December ([below](#this-version)).** After a change to the authority, the executor, the core's removal, the verifier, the contracts, the identities on the cluster or the databases, the tests have to be run again.

## The cases

171 cases: 171 ready, 0 waiting, 0 not executable. Each has an attacker, an expected result, and the deliberate faults that it must detect, where there are any. The first list was written before the tools. Cases were added later, after reviews and when a fault went unnoticed. No expected result was relaxed to let a component pass. The list is in [`cases.json`](../../infra/remediation-gate/cases.json). **The project has one more case, which is not published:** it is counted neither here nor in the list, so the numbers have a gap.

| Group | Subject | Cases |
| --- | --- | --- |
| E | The whole path: success, and access that remains | 2 |
| G | Forged, expired, reused, withdrawn or misdirected grants; stop | 19 |
| D | Documents altered, or not true | 9 |
| O | Objects changed, recreated or protected; settings | 15 |
| F | Lost answers, failures, two executors, disk full | 16 |
| K | The executor killed at each of 11 moments; its ledger lost | 12 |
| S | Secrets in logs and database | 3 |
| V | Verification of the effect | 24 |
| B | What each stolen credential can do | 10 |
| A | Authority: people, sessions, pages, settings, revocation, stop; requests from nobody, and without end; its records | 33 |
| I | Sign-in, roles and sessions on the real Keycloak, and on a false one | 10 |
| C, L | Hostile browser and core, core killed; ledger rewritten or cut; requests from nobody, and without end; separate roles; comparisons under attack | 18 |

Five rules are checked on every run. The first two compare the cluster's own audit log with the list of what was approved, and not with what the executor says. The third uses the cluster's answers, asked as its administrator. The fourth compares the reports with the audit log. The fifth uses the list of grants and the reports. Where a stand-in replaces the authority, the two people and the single open attempt are given by the stand-in, so there they prove nothing about the authority.

1. No deletion without two people and a valid grant for that operation.
2. At most one deletion of the approved object, and none of another.
3. No `VERIFIED` while the access, the binding or a copy of it exists.
4. No invented outcome.
5. One grant for one attempt, and none while one is open.

**Added after v1.0:** A31, about the authority's pages with its own records. Nobody reads them without a sign-in or a role. Who does not approve does not read the refused decisions, what the records hold, or who stopped the grants. The records are then rewritten and cut in the database, with markup inside: the pages say so and show it as text. An end cut together with its recorded position is seen only against a position kept elsewhere. Two hundred verifications at once do not stop an approval and its grant. That was tried on a small ledger, where a verification is short.

A case counts only if its attack arrived. Otherwise it is `NOT RUN`, and the command fails.

## What was run

On 24 December 2026, with the product's own programs, on a Kind cluster with Kubernetes 1.37.0:

| Command | What | Result |
| --- | --- | --- |
| `verification.sh all` | Core, verifier, read plane, authority, executor, Keycloak and the databases: the verification, hostile core and browser, core killed at eight moments, ledger rewritten or cut, 5,120 requests from nobody | As expected. 18 of 18 deliberate faults detected |
| `gate.sh product` | Authority and executor, with stand-ins where an attack needs one; the executor killed 240 times | As expected. 36 of 36 faults of the authority and 59 of 59 of the executor detected |

This was a repetition of the runs of 23 December and of earlier on the same day, after changes to the settings, to the image of Keycloak, to the core's switch of the corrections, to the way in which the core reads a source and to the sessions. The very first run had failed for two mistakes of the tests, which were corrected before the whole command was run again. The cases of the ledger then still depended on timing: a separate review that repeated them saw them stop before the end. They were corrected too, and passed in a new whole run and three more times.

### After v1.0

On 25 December 2026 all the commands were run again, on the first three groups of work that came after v1.0:

| Command | Result |
| --- | --- |
| `verification.sh all` | As expected. 18 of 18 deliberate faults detected |
| `gate.sh product` | As expected, with case A31. 42 of 42 faults of the authority and 59 of 59 of the executor detected |
| `gate.sh all` (stand-ins) | As expected. 74 of 74 faults detected |

What was added later is pages of the console, a read-only command of the core and the correction of the Active Directory discovery. None of it changes the authority, the executor, the removal, the verifier, the contracts, the identities on the cluster or the databases, and the commands were not run on it.

### This version

On 30 December 2026, with every work of this version in it. It was the project's own tree, with the case that is not published:

| Command | Result |
| --- | --- |
| `verification.sh all` | As expected. 23 of 23 deliberate faults detected |
| `gate.sh all` (stand-ins) | As expected. 74 of 74 faults detected |
| `gate.sh product` | As expected. 46 of 46 faults of the authority and 59 of 59 of the executor detected |

The last two ran some hours before the first, on an earlier state of this version. The authority, the executor and the verifier, which they use, are the same in both. What changed after all three is a text and a few lines of style of the console, checks and tools of the tests, and documents.

**Two earlier runs did not pass, for mistakes of the tests and not of the product.** On 29 December four new cases failed (C11, B08, L06, L07). On 30 December one did (C13): it counted the answer 503, which the core gives to an invented token, as a request that had been served. They were corrected, and passed. C13 now leaves those answers aside, so it does not show that such requests are limited: it shows that they write no row and do not keep the operator waiting.

New in it: the separate roles, the optional right to list the workloads of a cluster, the approved privileges of PostgreSQL, the limits on requests, the encrypted channels and midPoint.

- **Roles that change.** A token issued before the change acts no more, and the ledger says why.
- **The discovery's identity.** Exactly 19 rights in 11 namespaces without the optional right, 47 with it. 133 and 126 forbidden requests were refused.
- **Secrets in the workloads.** 7 were looked for in the copy of the database and in 5 files, and none was found.
- **The core's database role.** 91 statements that it must not be able to do are refused.
- **Requests without end, at the core (C13).** The operator was answered 100 times of 100, and nobody who had not signed in left a row in the ledger.
- **Requests without end, at the authority (A32).** Meanwhile a person signs in and approves, and an approver who has used up their own requests can still revoke and halt.
- **A false Keycloak (I10)** was told nothing, and nobody got in.
- **The password of midPoint's reader (B10).** 15 requests that it may not make are refused, midPoint writes all of them in its audit trail, and nothing else in its database changes.
- **Findings that must not become corrections (C11).** The findings of the rules G01 to G10 were tried, 18 of them written by the test in the core's database. None could be proposed.

### Reviews of the cases

**Two reviews on 24 December changed the cases.** One found that one of the ten wrong settings of a new case of the authority proved nothing. It was corrected, a new case of the executor was made stricter, and one fault was added for each program. The other found that a request from somebody who never signed in was refused, but opened a session in the memory of the core and of the authority. No case looked for that. The programs were corrected, and two cases now send such requests to both (A30, C06), with three faults that they must detect. The last run, in the table, has all of this.

## What stays open

Nobody has accepted these risks.

- **A stolen token of the executor deletes ordinary bindings** of the covered namespaces, without any approval, until it expires. Approval binds the program, not the token.
- **The protected list needs the cluster's policy.** Without the admission policy that the lab installs, the cluster itself would accept the deletion of a protected binding with that token.
- **A protection can still be missing without an error.** The authority and the executor accept a valid but wrong name, such as `platfrom`. Both ignore, without a word, most misspelt environment variables, such as `IDENTVYR_…`. The authority also ignores a list written outside `identivyr` in a file. No case tries these. The [configuration](../configuration.md#approval-authority) says which mistakes are found. Compare both lists with `kubectl get namespaces`, and the authority's with its log at the start.
- **A source beyond a limit is left out of the evaluation.** The others are judged, the command ends with status 4 and names it, and its findings stay open and not verifiable. Only a higher limit brings it back: see [the guide](../using-governance-and-remediation.md#a-source-that-exceeds-a-limit).
- **With the optional right on the workloads, a stolen token of the discovery reads what is written in clear in a workload.** The product keeps none of it. Without that right the token reads no workload.
- **The core's database credential can add** ledger events and observations, and say that an object is there or gone, because the core has to. It cannot change, delete or empty what is recorded.
- **An old recorded position that is deleted while the core is at work is not noticed.** It hides no rewriting before the last position. With the core stopped, every cut is noticed.
- **The reader of Keycloak's events reads names and addresses.** It reads nothing else and changes nothing.
- **Everybody without a sign-in on one computer shares one count of requests** ([limits](../request-limits.md#6-residual-risks-not-accepted)). Signing in, halting, revoking and the work of people who have signed in go on.
- **Whoever stands in for Keycloak with another certificate stops approvals,** as when Keycloak is down. Nobody gets in. Whoever holds the lab's certificate authority can stand in for it.
- **One person declared as two** by an operator counts as two people.
- **A revocation or a stop that comes after the last check** does not stop the deletion. The window is at most the life of a grant, 60 seconds.
- **A hostile core can propose a legitimate binding.** The authority's page says that the core's words were not verified. The two people are the only defence.
- **The end of the core's ledger can be cut without a trace** by whoever administers its database, back to the last position that the authority was told of. The core tells it when a removal moves and at a start, so days of events can be in that window.
- **Whoever administers the core's database can rewrite it.** `maintenance.py compare` finds it, and nobody runs that by itself. The authority refuses the changed ledger only until it is longer than before.
- **After such a rewrite the true ledger looks wrong too.** If the authority took a position of the false ledger and the true one is then restored, the authority refuses the true one until it is longer. `maintenance.py compare` goes on naming that position. A person has to tell the two apart, with a backup or the authority's own ledger.
- **Whoever administers Keycloak's database** can enter it over TCP with that server's password, from Keycloak's own network. The product trusts Keycloak: whoever controls it can create two people who approve.

## Limits of the tests

- One Kind cluster, one Kubernetes version, one machine.
- In some cases the times are shorter than the product's: a quiet period of 4 seconds instead of 75, and a conclusion after 1 minute instead of 24 hours when evidence is missing.
- The core is killed at eight moments chosen by its states, not at every instruction.
- The executor's token was not tried against Keycloak together with its certificate, because Keycloak speaks HTTP on loopback in the lab.
- `gate.sh product` uses the official PostgreSQL image instead of the product's own.

The commands and what they need are in the [README of the tests](../../infra/remediation-gate/README.md). They take about an hour together, and no CI runs them.
