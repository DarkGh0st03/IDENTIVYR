# What credentials exist, whose they are, when they expire

The report answers: across PostgreSQL, Kubernetes and Active Directory, which credentials exist, whose they are, and when they change or expire. It carries **only metadata, never a value, a hash or a key**. A credential here is a derived record that references the identity it belongs to by its native id; it is not a new table or projection.

**It is a reading of the last discoveries, not a proof of the present.** A line rests on what the connectors last published; what was not read is said before the list, and an empty list is never "no credential".

## 1. The command

```
java -jar core-app.jar credentials-report --spring.config.additional-location=file:core.yml \
  [--identivyr.credentials-report.format=json|text] \
  [--identivyr.credentials-report.source=<key>] \
  [--identivyr.credentials-report.system=kubernetes|postgresql|directory]
```

- It reads with the same configuration, database role and bounds as the evaluators, and it writes nothing in the database.
- The report goes to standard output, or to the file named by `IDENTIVYR_CREDENTIALS_REPORT`. An existing file is replaced.
- `source` keeps one source by its key; `system` keeps one of the three systems. Both may be given together.
- The options are arguments only. One that is misspelt, also in upper or lower case, empty, given twice, or that names an unknown system is refused.

| Exit status | Meaning |
| --- | --- |
| 0 | Written, **even when no credential source was read**: the `missing` block says so |
| 3 | Refused, no report. The code is on standard error |
| 1 | Failed. Part of the report may be there: do not use it |

### Refusals (code 3)

| Code | Why | What to do |
| --- | --- | --- |
| `option-not-valid` | An option misspelt, empty, repeated, or an unknown system | Fix the option |
| `unknown-or-not-a-credential-source` | The `source` key is no credential source: it names nothing, or a real source that is not one of the three systems (for example an HR export or a Keycloak realm), or its `system` is another | Use a key of a Kubernetes, PostgreSQL or Active Directory source |
| `too-many-rows-use-source-to-narrow` | The lines **plus** the `missing` entries pass 50,000 | Narrow with `source` or `system` |
| `too-many-items-use-source-to-narrow` | The reading itself is too large (`identivyr.access.loading`) | Narrow with `source` |
| `too-many-coverage-entries` | The sources together have more coverage entries than the reading allows | Narrow with `source` |

## 2. The report (`credentials-report/1`)

| Field | Content |
| --- | --- |
| `limits` | What the report does not look for (section 6) |
| `source_filter`, `system_filter` | Present only when the option was given |
| `sources` | Each source, with its `system`, `reading` (`complete`, `not-complete`, `never-read`), `age` (`fresh`, `stale`, `never-observed`, `undetermined`), and `run_in_progress` when a collection is open |
| `evaluated_at` | The instant the projection was read, present when a source was read. Later reports may differ here and in `age`, because evidence gets old. The order of rows and fields is fixed |
| `missing` | What was not read, **before** the list: an empty list is never "no credential" |
| `credentials` | One line per credential |

A line has: `source`, `system` (`kubernetes`, `postgresql` or `directory` — the same word the `system` filter takes), `type` (`password` for PostgreSQL and Active Directory, `referenced-secret` for Kubernetes), `subject` (only identifiers — `kind`, `name`, `id`, and `namespace` for Kubernetes — never a person's name from HR), `changed_at`, `password_expiry`, `account_expiry`, `persistent`, `existence`, `observed_at`, and a `context` object for the rest (a Kubernetes `secret` block, `can_enter`, `token_automounted`, `account_disabled`, a smart-card note, a computer's `last_sign_in`).

The **text** report (`format=text`) carries the subject, the three date and expiry fields (`changed_at`, `password_expiry`, `account_expiry`), `persistent`, `existence`, the Kubernetes Secret's name and `field`, and from `context` the last sign-in, `account_disabled` and the smart-card note; it leaves out `can_enter`, `token_automounted` and the Secret's `type`, which are in the JSON only.

### The `missing` block

Written before `credentials`. Each entry has a `reason` and a `detail`. `source` is the source it is about, and `about` one object of it, or the source again when it is all of it: the same identifier can be in two sources. Only `no-source-read` has neither. The reasons: `no-source-read`; `source-not-covered` (section 6); `source-not-complete` / `source-never-read` (a source read partially or not at all); `pg-role-not-read`; `k8s-service-account-not-read`; `k8s-references-unreadable` (a referenced Secret name could not be decoded — never guessed); `ad-account-not-read`; `ad-dates-not-collected` (the source was read but **no date was read**: the collection is off, the run predates the 0.4.0 connector, **or the identity has no right to read the dates** — no credential row is produced for it).

## 3. The metadata, per system

### PostgreSQL (nothing added to the connector)

One `password` row per observed role. `password_expiry` comes from `rolvaliduntil` (the password's expiry). `rolpassword` needs superuser and is never read, so **a role's row does not prove a password exists**: `existence` and `persistent` are `not-observed`, always. A predefined role is noted in `context` (a password is unlikely). `can_enter` carries `rolcanlogin`.

### Kubernetes (nothing added to the connector; the Secrets are not read)

The right to read a Secret's metadata also gives its value, so the Secrets are **never read**. A Kubernetes credential is a Secret **named by** a ServiceAccount: one row per (ServiceAccount, referenced Secret), with the `field` it came from (`secrets` or `imagePullSecrets`). The Secret's `type` is `not-observed`, never `token`; `existence` is `not-observed`, because a cited Secret may not exist (cited is not present). `changed_at` is `not-observed`: the ServiceAccount's creation time is not the Secret's. `token_automounted` is in `context`.

### Active Directory (one optional reading added, off by default — section 7)

One `password` row per user and computer, from the connector's account-date facts. `changed_at` from `pwdLastSet`; `password_expiry` from the computed `msDS-UserPasswordExpiryTimeComputed`; `account_expiry` from `accountExpires`. The computed expiry can change without the object changing (the domain controller recomputes it from policy); if Samba computes a value differently from a production domain, that is noted in the delivery. A new account date that the identity may not read is **absent**, not `false`, and reads as `not-observed`, never "no expiry".

Reading the rows:

- **`changed_at`** is an ISO instant, or `change-at-next-sign-in` (`pwdLastSet` is 0), or `not-set` (the attribute is readable and absent: no password-change time is recorded), or `not-observed` (not read, or read but not a number).
- **`existence`** is `yes` when `changed_at` is a known date, and `not-observed` otherwise (`not-set`, `change-at-next-sign-in`, or not read). A `not-set` change time does **not** mean the password does not exist: Active Directory allows accounts with an empty password (`PASSWD_NOTREQD`), so the report does not claim "no".
- A **computer** shows `password_expiry: no-expiry` together with `persistent: rotation-delegated`: for a machine account "no expiry" is normal and is not a finding to fix (the computer rotates its own password on a schedule the report does not read).
- A user with a **smart card** required shows `persistent: yes` (the password itself does not expire); the smart-card note sits in `context`. Sign-in uses the card, but the account still holds a secret: if the domain does not renew it, it stays the same over time, and this report does not see whether it is renewed (in Active Directory that depends on `msDS-ExpirePasswordsOnSmartCardOnlyAccounts`).
- **`last_sign_in`** (computers and managed service accounts only) is an ISO instant, `never` (the attribute is absent or 0), or `not-observed` (not read, or read but not a number). `lastLogonTimestamp` is **updated** with a deliberate lag — the value is rewritten only once the stored one is about 9–14 days old — so it shows a computer has not signed in for a long time, not that it is idle for a few days.

## 4. Expiry, a closed set (shared by JSON and this guide)

Both `password_expiry` and `account_expiry` take one of: `expires:<ISO>` (a future date), `expired:<ISO>` (a past date — told apart from `expires` by `evaluated_at`, not the wall clock), `expired-no-date` (PostgreSQL `-infinity`), `change-at-next-sign-in` (the computed Active Directory value is 0), `no-expiry` (PostgreSQL `infinity`; Active Directory `0x7FFFFFFFFFFFFFFF`, which covers a domain policy of no expiry, not only the `DONT_EXPIRE_PASSWORD` bit; `accountExpires` 0 or the sentinel), `no-expiry-set` (PostgreSQL `valid_until` null — a read fact, distinct from `not-observed`), `not-set` (a **stored** Active Directory date attribute that is readable and absent — `pwdLastSet` for `changed_at`, `accountExpires` for `account_expiry`; see the paragraph below), `not-observed` (not read: never silently "no expiry").

`not-set` means an Active Directory attribute that is **stored** on the object and is readable and absent: `pwdLastSet` (no recorded password-change time) for `changed_at`, and `accountExpires` (no account-expiry recorded) for `account_expiry`. It is **not** used for `password_expiry`: that comes from the server-**computed** `msDS-UserPasswordExpiryTimeComputed`, and when the server does not return it the field is `not-observed`, never `not-set` — otherwise every user would look non-persistent wherever the server omits it. A value that is present but not a number is `not-observed` (read, not interpretable), never `not-set`.

`changed_at` carries one of: an ISO instant, `change-at-next-sign-in`, `not-set`, or `not-observed`. Where a concept does not apply, the field is `not-observed`: `account_expiry` for PostgreSQL and Kubernetes, and `password_expiry` for Kubernetes. There `not-observed` reads as "does not apply or was not read", not as a missing reading of something expected.

## 5. Persistence — and where it is not observable

`persistent` answers "does this credential stand without rotating?": `yes` (an Active Directory user whose **computed** password expiry is `no-expiry` — the value, not only the bit), `no` (a user whose computed password expiry is a date or `change-at-next-sign-in` — the password is expected to change, but this does **not** prove that a rotation has happened), `rotation-delegated` (a computer or a managed service account rotates its own password; the interval is not observed), `not-observed` (the computed expiry was not read, or the server did not compute it — then persistence cannot be told; it is never silently `no`).

Persistence is **not observable** and is therefore `not-observed` for: every PostgreSQL role (whether a password even exists is not readable); every Kubernetes referenced Secret (its type and rotation are not read); and an Active Directory account whose computed expiry was not read. The report says where persistence cannot be seen, it does not assume it.

## 6. What the report does not look for (named, not silently dropped)

**Sources of other systems.** Only PostgreSQL, Kubernetes and Active Directory are covered. Every other source, such as a Keycloak realm, is named in `missing` as `source-not-covered` and is not among the `sources`: its accounts can have passwords and its clients can have secrets, and none of them is in the list. Human resources are not named: they have no accounts. With `source` or `system` nothing is named, because only that was asked for.

**A Secret that only a workload names.** In Kubernetes a row is a Secret that a ServiceAccount names. One that only a pod or its template names, in a variable, in a volume or to pull an image, **is not a row**. If the workloads are collected, [`workloads-report`](kubernetes-workloads.md) lists it with the workloads that cite it; if not, nothing shows it.

A ServiceAccount token minted on demand; a client certificate; a key registered in Active Directory; a Kerberos ticket; an application's own credentials.

An Active Directory source read **before** the date collection was switched on produces **no credential row at all** (it is named once in `missing` as `ad-dates-not-collected`); it is not shown as rows with `not-observed` dates. Once the collection is on, a **single** account that carries a date is enough for the source to give every row and no warning; the accounts whose own dates were not read then show `not-observed` on their line.

## 7. Personal data and a risk

- **Last sign-in** is read **only for computers and managed service accounts**, through a separate `objectClass=computer` search; a person's last sign-in is never read. Switching the collection off stops that search as well as the save.
- New personal data about a **person's** account: the password-change time (`sign_in_key_changed_at`), the **password expiry** (`sign_in_key_expires_at`) and the account expiry (`account_expires_at`). The report also shows `sam_account_name`, which often contains the person's name. These are collected only when `collect-account-dates` is switched on.
- **Switching the collection off does not delete** the dates already collected: they stay in the core's history without expiry and appear in `projection-report` as well. **Nobody has accepted this risk.**

### Switching it on

1. Add `connector.setting.collect-account-dates=true` to the Active Directory connector's configuration file (default `false`), then run the connector (`discover`).
2. The collecting identity needs read access to `pwdLastSet`, `accountExpires` and `msDS-UserPasswordExpiryTimeComputed` on user and computer objects, and to `lastLogonTimestamp` on computer objects. An attribute it may not read is left out (reads as `not-observed`), it does not fail the run.
3. The dates appear only after a **new collection** with the setting on; a report run before that keeps saying `ad-dates-not-collected`.

## 8. How it was tested

Every behaviour is pinned with its opposite (expiry values, persistence yes/no/rotation-delegated, existence, a negated fact told apart from an absent one). The readers' `of()`, the Active Directory connector's date collection, and the command are unit-tested; 58 deliberate faults are all caught (`tools/mutation/credentials_report_access.py`, `credentials_report_connector.py`, `credentials_report_command.py`). A security test with a positive control checks that **no secret value reaches the report** (JSON and text), built from hand-made facts; it does not read the store or the log. The laboratory below searches the facts read back from the store, the reader's rows and the connector log (at level WARN); nothing has searched the store's SQL tables or a log at level INFO.

`ReportCommandsIT` runs the command against a real PostgreSQL. The real-source laboratory in `infra/credentials-report-lab/` runs the **real connectors** against three real systems, through the real store, projection and loader, into the **same readers the command uses**, and compares the report with the system itself, in both directions (captured runs in `directory-real.txt`, `postgresql-real.txt`, `kubernetes-real.txt`, `secret-search-real.txt`). The laboratory drives the connectors and readers directly from its own programs, with the Active Directory date collection **on**; it does **not** run the `discover` or `credentials-report` CLI commands. `credentials-report` is run end-to-end by `ReportCommandsIT`; the `discover` command is run by the laboratory validation stages with the date collection **off**, and only a unit test (`DiscoverCommandTest`, `ActiveDirectoryCredentialDatesTest`) shows that it accepts the setting.

- **Active Directory** (`directory-real.txt`), over LDAPS with the product's own `collect-account-dates=true` set on: Samba does compute `msDS-UserPasswordExpiryTimeComputed` (a FILETIME on request), and the special values hold — `0x7FFFFFFFFFFFFFFF` → `no-expiry`, `0` → `change-at-next-sign-in`, a FILETIME → `expires:<ISO>`; an `accountExpires` that is "never" reads `no-expiry`, a dated one reads `expires:<ISO>`. Every date is compared with the controller's own FILETIME, converted to ISO, **to the second, in both directions** (no account too many, none missing); a **never-used computer** reads `last_sign_in=never` and a **computer with a `lastLogonTimestamp`** reads its ISO instant. A user whose `accountExpires` is **denied by a real ACL** to the collecting identity reads `account_expiry=not-observed`, never a real value — the script binds as the collecting identity and **fails** unless that read is actually denied (and allowed on a normal account). A **negative control** shifts one date by an hour and confirms the comparison catches it. With the laboratory's default permissions the ordinary collecting identity (Domain Users only) reads all four attributes, so collecting the dates needs no privilege beyond what it already uses.
- **PostgreSQL** (`postgresql-real.txt`): `password_expiry` — the **actual expiry instant** for the dated roles, not only the kind — and `can_login` match `pg_roles`, in both directions, for a future date, a past date, `infinity`, `-infinity` (`expired-no-date`), none at all, and a `NOLOGIN` role.
- **Kubernetes** (`kubernetes-real.txt`): the `referenced-secret` rows match the service accounts' own `.secrets` and `.imagePullSecrets`, in both directions, **including a Secret that is cited but does not exist** — the report lists it too (cited ≠ present).
- **Secret search** (`secret-search-real.txt`): a password planted on a real account appears in none of the three places the report is built from — the facts the loader read back from the store, the reader's output rows, and the connector log. It does not inspect the store's SQL tables or the CLI command's stdout. Two positive controls guard the search: a `sam_account_name` that *is* collected is found in the facts, and the sentinel itself, written to a decoy file, is found there.

Active Directory time-bounded memberships are not read and not tested: standard AD/Samba carries no per-member expiry on the `member` attribute — time-bounded membership exists only with the optional Privileged Access Management feature (a TTL on the link), which the laboratory does not enable and the connector does not read. The report makes no claim about when a membership expires.

A medium-scale measure covers the **report**, not the collection: over a projection of 7,500 credentials (4,500 Active Directory accounts carrying the date facts, 2,000 Kubernetes referenced-secret rows, 1,000 PostgreSQL roles), `credentials-report` runs in about 2.6 seconds on one host and holds a resident set near 209 MiB, well under a 512 MiB heap.

## 9. The same list through the administration API

`GET /api/v1/admin/access/credentials` gives a page of the list. It makes the report of the command and shows a part of it: **every row, source and entry not read is the one of the command**, with the names written as the API writes them (`password_expiry` is `passwordExpiry`). It changes nothing in the sources and in the inventory.

| Parameter | Meaning |
| --- | --- |
| `source`, `system` | As in the command |
| `passwordExpiry`, `accountExpiry` | One of the words of section 4. `expires` and `expired` whatever the date |
| `persistent` | One of the words of section 5 |
| `type` with `nativeId`, and `source` | One object only, as a page about that account asks |
| `list` | `credentials` (default), or `missing`: the objects that were not read, one by one |
| `limit`, `cursor` | Up to 200 entries (50 by default), and `next` of the page before |

- **What was not read is on every page, before the list.** What concerns a whole source is there in full. Single objects can be thousands: there is their number by source and reason, and `list=missing` names them. On that list the filters `passwordExpiry`, `accountExpiry` and `persistent` do nothing: of an object that was not read there is no value to compare.
- **An object without a credential here is not an object without credentials.** `whyNone` says why there is no row: `no-row-for-this-type`, `not-read`, `dates-not-collected`, `source-not-completely-read`, `names-no-secret-or-not-observed` (a ServiceAccount has a row for each Secret that it names) or `not-observed`. It is null when a row is there and another filter hides it.
- **One list, one moment.** Every page is computed again at the time of the first (`evaluatedAt`): a password that expires between two pages stays `expires` until a new list. If a discovery of one of the sources that were read is published in between, the answer is 409: start again from the first page. A cursor lasts 10 minutes and is good for the same parameters only; `limit` may change.
- **It takes its turn with the questions about access**, one at a time: 429 with `Retry-After` if the turn does not come. A list over the limit of the command is refused with 422, never cut.
- **Each reading is recorded** as `admin.credentials.read`: the source, the filters, how many entries were returned. Of a single object only that one was asked for, not which. `accountKeyExpiry` in the record is the filter `passwordExpiry`: the ledger refuses names with that word. Without the record there is no answer. The command leaves no such trace.
- The identifiers and the dates of the accounts are the personal data of section 7. `platform-viewer`, `platform-operator` and `platform-admin` may read them, and `platform-auditor` may not. The parameters are in the address of the request: a proxy in front of the core that logs addresses keeps them.

The console shows it at `/credentials` and on the page of an account: [guide](architecture.md#lists-of-credentials-and-of-non-human-identities).

`CredentialsApiIT` compares the API with the command, run on the same database with sources of the three systems: every list, every page size, every filter. The laboratories compare them on the real systems (`reports_api.py`): 124 credentials of PostgreSQL, 125 of Active Directory and Kubernetes, with the account dates collected. They also search the answers and the log of the core for the secrets of the laboratory, and find none. All 33 deliberate faults are noticed (`tools/mutation/credentials_api.py`).

**Time and memory**, on 29 December 2026, with 8,500 credentials, 4 CPUs and `-Xmx512m`, one reader at a time, on synthetic data:

| Pages | Median | Longest |
| --- | --- | --- |
| All sources, 200 rows each, 43 pages | 1.05 s | 1.63 s |
| Active Directory, 5,500 credentials, 200 rows each | 0.86 s | 0.97 s |
| Kubernetes, 2,000, 200 rows each | 0.22 s | 0.24 s |
| PostgreSQL, 1,000, 50 rows each | 0.04 s | 0.06 s |

The process of the core reached 689 MB: `-Xmx512m` limits the heap, not the process. Ask about one source when you can. The whole list takes 46 seconds, because each page makes the report again.
