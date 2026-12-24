# Security tests of the verified removal

What was attacked in the path that removes one unapproved RoleBinding, what came out, and what stays open. The code is in [`infra/remediation-gate`](../../infra/remediation-gate/README.md). The path itself is in the [architecture overview](../architecture.md#proposal-and-verification).

**Result: every case that can be run on the product gives the expected result, in the laboratory.** The project ran the tests itself. It was not an independent audit. The result does not say that no other attack exists, or that the product is fit for production.

**The version tested is the source of v1.0, on 24 December 2026.** After a change to the authority, the executor, the core's removal, the verifier, the contracts, the identities on the cluster or the databases, the tests have to be run again.

## The cases

152 cases: 152 ready, 0 waiting, 0 not executable. Each has an attacker, an expected result, and the deliberate faults that it must detect, where there are any. The first list was written before the tools. Cases were added later, after reviews and when a fault went unnoticed. No expected result was relaxed to let a component pass. The list is in [`cases.json`](../../infra/remediation-gate/cases.json).

| Group | Subject | Cases |
| --- | --- | --- |
| E | The whole path: success, and access that remains | 2 |
| G | Forged, expired, reused, withdrawn or misdirected grants; stop | 19 |
| D | Documents altered, or not true | 9 |
| O | Objects changed, recreated or protected; settings | 15 |
| F | Lost answers, failures, two executors, disk full | 16 |
| K | The executor killed at each of 11 moments; its ledger lost | 12 |
| S | Secrets in logs and database | 2 |
| V | Verification of the effect | 24 |
| B | What each stolen credential can do | 5 |
| A | Authority: people, sessions, pages, settings, revocation, stop; requests from nobody | 30 |
| I | Sign-in, roles and sessions on the real Keycloak | 9 |
| C, L | Hostile browser and core, core killed; ledger rewritten or cut; requests from nobody | 9 |

Five rules are checked on every run. The first two compare the cluster's own audit log with the list of what was approved, and not with what the executor says. The third uses the cluster's answers, asked as its administrator. The fourth compares the reports with the audit log. The fifth uses the list of grants and the reports. Where a stand-in replaces the authority, the two people and the single open attempt are given by the stand-in, so there they prove nothing about the authority.

1. No deletion without two people and a valid grant for that operation.
2. At most one deletion of the approved object, and none of another.
3. No `VERIFIED` while the access, the binding or a copy of it exists.
4. No invented outcome.
5. One grant for one attempt, and none while one is open.

A case counts only if its attack arrived. Otherwise it is `NOT RUN`, and the command fails.

## What was run

On 24 December 2026, with the product's own programs, on a Kind cluster with Kubernetes 1.37.0:

| Command | What | Result |
| --- | --- | --- |
| `verification.sh all` | Core, verifier, read plane, authority, executor, Keycloak and the databases: the verification, hostile core and browser, core killed at eight moments, ledger rewritten or cut, 5,120 requests from nobody | As expected. 18 of 18 deliberate faults detected |
| `gate.sh product` | Authority and executor, with stand-ins where an attack needs one; the executor killed 240 times | As expected. 36 of 36 faults of the authority and 59 of 59 of the executor detected |

This was a repetition of the runs of 23 December and of earlier on the same day, after changes to the settings, to the image of Keycloak, to the core's switch of the corrections, to the way in which the core reads a source and to the sessions. The very first run had failed for two mistakes of the tests, which were corrected before the whole command was run again. The cases of the ledger then still depended on timing: a separate review that repeated them saw them stop before the end. They were corrected too, and passed in a new whole run and three more times.

**Two reviews on that day changed the cases.** One found that one of the ten wrong settings of a new case of the authority proved nothing. It was corrected, a new case of the executor was made stricter, and one fault was added for each program. The other found that a request from somebody who never signed in was refused, but opened a session in the memory of the core and of the authority. No case looked for that. The programs were corrected, and two cases now send such requests to both (A30, C06), with three faults that they must detect. The last run, in the table, has all of this.

## What stays open

Nobody has accepted these risks.

- **A stolen token of the executor deletes ordinary bindings** of the covered namespaces, without any approval, until it expires. Approval binds the program, not the token.
- **The protected list needs the cluster's policy.** Without the admission policy that the lab installs, the cluster itself would accept the deletion of a protected binding with that token.
- **A protection can still be missing without an error.** The authority and the executor accept a valid but wrong name, such as `platfrom`. Both ignore, without a word, most misspelt environment variables, such as `IDENTVYR_…`. The authority also ignores a list written outside `identivyr` in a file. No case tries these. The [configuration](../configuration.md#approval-authority) says which mistakes are found. Compare both lists with `kubectl get namespaces`, and the authority's with its log at the start.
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
