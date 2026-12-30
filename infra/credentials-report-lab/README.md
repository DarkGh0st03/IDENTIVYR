# credentials-report — real-source laboratory

This directory checks the `credentials-report` command (M7-c, FR-005/066/067/069, FR-033) against three **real**
systems, so the claim "the credential metadata the report shows is what the system itself holds" can be verified from
the repository, not only from a report. It is a laboratory, not part of the product build: nothing here is a Maven
module, and the command's own unit and integration tests live under `backend/`. It reuses the privileged-report
laboratory's glue (`PublishedSource`, `PublishedPostgresql`, `PostgresqlDifferential`).

## Method (the same for all three systems)

1. A real target receives accounts/roles/service-accounts with known credential metadata.
2. The **real connector** discovers it as the discovery identity — for Active Directory **with the product's own
   `collect-account-dates=true` setting on**, the case the `lab-active-directory` validation stage (setting off by
   default) does not exercise.
3. The result is put through the **real** observation store, projection and loader of the core, exactly as a
   published collection would be.
4. The **same reader the command uses** runs over the loaded facts: `CredentialsDirectory`, `CredentialsPostgresql`,
   `CredentialsKubernetes`.
5. Every row is compared with what the system itself answers, in **both directions**: no row too many, no row
   missing, and for dates the **actual instant** (not only the kind).

The lab drives the connector and the readers directly from its own small programs, with the Active Directory date
collection **on**. It does **not** run the `discover` or `credentials-report` CLI commands: `credentials-report` is
run end-to-end by `ReportCommandsIT`; the `discover` command is run by the validation stages with the date collection
**off**, and only a unit test shows that it accepts the setting. The secret search looks at the facts read back from
the store, the reader's rows and the connector log — never the store's SQL tables.

## What it answered (captured runs)

- **`directory-real.txt`** — real Samba AD DC over LDAPS, `collect-account-dates=true`. Users covering every case
  (a normal account, a never-expiring password via `DONT_EXPIRE_PASSWORD`, must-change via `pwdLastSet=0`, an account
  with an expiry date), a **never-used computer** (no `lastLogonTimestamp` → `last_sign_in=never`), a **computer with a
  `lastLogonTimestamp`** (→ its ISO instant), and a user with a **real ACL that denies the discovery identity the read
  of `accountExpires`** → that account's `account_expiry` reads **`not-observed`** (a denied attribute is never shown
  as a real value). Each date is compared, to the second, with the DC's own `pwdLastSet` / `accountExpires` /
  `msDS-UserPasswordExpiryTimeComputed` / `lastLogonTimestamp`, both directions. The script **fails** if the deny did
  not take (checked by binding as the discovery identity: it must read `accountExpires` on the normal account but not
  on the denied one) or if the denied account's `account_expiry` is not `not-observed`. A **negative control** shifts
  one date by an hour and confirms the comparison catches it.
- **`postgresql-real.txt`** — real `postgres:18-alpine`. Roles whose `rolvaliduntil` covers a future date
  (`expires:`), a past date (`expired:`), `infinity` (`no-expiry`), **`-infinity`** (`expired-no-date`) and none at all
  (`no-expiry-set`), plus a `NOLOGIN` role. `password_expiry` — the **actual expiry instant** for the dated roles, not
  only the kind — and `can_login` match `pg_roles`, both directions.
- **`kubernetes-real.txt`** — real `kube-apiserver`. Service accounts referencing Secrets in `.secrets` and
  `.imagePullSecrets`, one referencing none, and one referencing a **Secret that does not exist**. The
  `referenced-secret` rows match the service accounts' own references, both directions, and the report lists the
  cited-but-absent Secret too (cited ≠ present); the script fails unless that dangling reference is present.
- **`secret-search-real.txt`** — a known password is planted on a real Active Directory account; the real collection
  runs; the planted value appears in **none** of the three places the report is built from: the facts the loader read
  back from the store, the reader's output rows, and the connector log. It does **not** inspect the store's SQL tables
  or the CLI command's stdout. Two positive controls guard the search: a `sam_account_name` that *is* collected is
  found in the facts, and the sentinel itself, written to a decoy file, is found there — so "not found" elsewhere is a
  real absence.

## Active Directory time-bounded memberships (FR-055)

**Not read, and the lab does not test them.** Standard Active Directory / Samba carries no per-member expiry on the
`member` attribute; time-bounded group membership exists only with the Privileged Access Management optional feature
(a TTL on the link), which this lab does not enable and the connector does not read. `credentials-report` therefore
makes no claim about when a membership expires; FR-055 stays **partial** (as the requirements matrix records).

## How to re-run

Needs Docker and a JDK 25 (`JAVA_HOME`). `lab-classpath.sh` compiles the core-app and read-plane-app modules, this
folder's programs, and the reused glue, and prints the classpath the scripts use. Set `IDV_LAB_PREBUILT_IMAGES=1`
where the projection-store image is prebuilt.

- **Active Directory:** `ad-lab.sh bootstrap && ad-lab.sh identity && ad-lab.sh credential`, then
  `./credentials-directory-vero.sh` (seeds OU=cred-lab itself). Secret search: `./credentials-secret-search-vero.sh`.
  Tear down with `ad-lab.sh teardown`.
- **PostgreSQL:** `./credentials-postgresql-vero.sh` — starts and removes its own disposable server.
- **Kubernetes:** `infra/kubernetes-lab/apiserver-lab.sh up v1.37.0 16443 "$IDV_K8S_LAB_DIR"`, then
  `IDV_K8S_LAB_DIR=... IDV_KUBECTL=... ./credentials-kubernetes-vero.sh`. Tear down with `apiserver-lab.sh down`.
