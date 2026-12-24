# Hardening, backup and recovery

How to copy and restore the three databases of the platform and that of Keycloak, replace credentials, and read logs and metrics. For the laboratory only: nothing here makes IDENTIVYR fit for production.

## 1. Backup

```bash
python3 infra/admin-plane/maintenance.py backup DIRECTORY [--only core|approval|executor]
```

It writes one dump for each of the three databases, with a manifest: rows and a digest of each table, end of the ledger, SHA-256 of the file. The dump and the counts come from one snapshot. The applications can keep running.

- **Order: executor, authority, core.** Each database refers to things that the next one holds, so the copies of one backup are at worst "referrer older than referred".
- A copy holds personal data and evidence. The files are readable by their owner only, and a directory inside the repository is refused. **Keep them on an encrypted disk**: the tool does not encrypt, and does not check the disk.
- A copy contains no password and no private key. The [check](#8-how-to-repeat-the-checks) looks for every secret of the lab in it.
- **Not copied by this command:** the database of Keycloak, which has a [command of its own](#11-the-database-of-keycloak); keys, certificates, configuration files. Keep the public part of the grant's signing key and the configuration elsewhere.
- Write down the line "ledger … last N hash" somewhere else than next to the copies. Only that end shows that a ledger is whole but older.

## 2. Restore

Stop the applications, then:

```bash
infra/admin-plane/admin-plane.sh up && infra/admin-plane/admin-plane.sh migrate && infra/admin-plane/admin-plane.sh executor-db   # on a new host only
python3 infra/admin-plane/maintenance.py restore BACKUP --executor-config FILE
java -jar core-app-…-exec.jar verify-ledger
java -jar approval-authority-app-…-exec.jar verify-ledger
```

- `FILE` is the executor's configuration. The restore creates the file that `executor.halt-file` names there, and never removes it: **an executor with that configuration stays stopped until a person has looked**. Every other executor must be stopped by hand.
- A damaged file, a database with another version of the schema, or a session still open: refused before anything is replaced. An empty database is accepted. `--other-version` goes back to the schema of the copy, for example after an upgrade that failed: use the programs built for that schema.
- Each database is replaced in one transaction, which is confirmed only after its content was compared with the manifest. **If the restore of a database is interrupted, that database stays as it was**: killed program, lost connection, or content that differs from the copy. If the confirmation had already been sent, it is as the copy: never in between.
- The transaction is one for each database, in the order core, authority, executor. A restore interrupted between two databases leaves some restored and some not: repeat the same command. The halt file is written before the first one.
- `--only core|approval|executor` restores one database.
- If Keycloak is restored too, its order is in [§11](#11-the-database-of-keycloak).

**Before removing the halt file,** open the approval pages. The restore prints how many approvals are still valid. An approval that was revoked after the copy is valid again: revoke it again, or stop everything from the page.

### Copies of different moments

Each case was run once with the real authority and executor and a real cluster, whose audit counts the deletions. The tool is [`gate/recovery.py`](../infra/remediation-gate/README.md).

| What is older | What happens | Result |
| --- | --- | --- |
| The executor's database; the outcome had been reported | The authority knows that the operation is concluded and offers no work | One deletion. A new binding of the same name is left alone |
| The executor's database; the outcome had not been reported | The authority still shows the attempt as open. The executor does not know it, observes, and reports `FOUND_ABSENT` | One deletion |
| The authority's database; an approval had been revoked in the meantime | **The approval is valid again.** Only the halt file stops the executor | Nothing is deleted while it is there; after the new revocation, nothing at all |
| The core's database | Its next submission carries a ledger position that contradicts the one the authority recorded | Refused, `checkpoint_rewound`, and recorded in the authority's ledger |

Limits:

- After a restore of the authority, an outcome that the executor has not reported yet can belong to an attempt that the authority no longer knows. The report is refused (`not_found`) and repeated; it stays visible in the executor's status.
- The authority refuses a core with an older ledger only while that ledger is not longer than the recorded position. A core that adds enough events before its next submission is accepted again. The authority keeps every position it was told of, so the restore compares them all with the core's ledger and warns. `maintenance.py compare` repeats it at any time, also after the core has gone on, and ends with status 1.
- There is no command that accepts a shortened ledger. A person decides: a newer copy, or a new authority database.

## 3. Credentials

| Credential | Who holds it | Lifetime in the lab | How to replace it | What refuses the old one |
| --- | --- | --- | --- | --- |
| Passwords of the application and migration roles (6) | Each application, its `migrate` command | None | `maintenance.py rotate-passwords`, then restart | PostgreSQL; open sessions are closed |
| Password of each `postgres` superuser (4) | Its container only, on its local socket | None | New lab | |
| Certificate of each database (3, self-signed) | Server: key; client: the certificate itself | 365 days | Remove `.secrets/database-tls`, `bootstrap`, `maintenance.py database-tls`, restart | The client: it accepts that certificate only |
| Password with which the read plane reads Active Directory | The read plane, one file | None | `ad-lab.sh rotate`; [below](#credentials-of-the-connectors) | The DC, at once |
| Client certificate with which the read plane reads PostgreSQL | The read plane, two files | 30 days | `postgresql-lab.sh rotate`; [below](#credentials-of-the-connectors) | The target: revoked |
| Service authority | `.secrets/service-pki` | 90 days | Remove the directory, `admin-plane.sh service-pki`, restart | Every trust store |
| Service certificates | Core, read plane, authority, executor | 30 days | The same | TLS: expired or of another authority. An identity removed from the configuration: 401 |
| Key that signs grants | Authority; the executor has the public part | None | See below | The executor: `UNKNOWN_KEY` |
| Token of the executor and of the read plane for Kubernetes | A file, read at each run | Set at issue (`TOKEN_DURATION`) | Write the new token in the file | The API server: 401. Nothing is deleted |
| Client secret of the authority at Keycloak; first passwords of people | Keycloak | None; first use only | `reset` of the admin plane | Keycloak |
| Access tokens | Browser memory | 5 minutes; session 30 minutes idle, 8 hours at most | Sign in again | Core and authority |

**The key that signs grants** has a period with two keys, then one:

1. Add the new public key to the executor's configuration as `authority.key.<new-id>`, next to the old one.
2. Give the authority the new private key and `IDENTIVYR_APPROVAL_SIGNING_KEY_ID=<new-id>`, and restart it.
3. After the longest grant lifetime (60 s), remove the old `authority.key.<old-id>`.

If the old key has been stolen, do step 3 first and accept that nothing runs until step 2.

**No revocation list for the services.** A stolen service certificate stays valid until it expires, at most 30 days, unless the service authority is replaced or its identity is removed from the configuration.

### Credentials of the connectors

One command replaces each credential with which a connector reads a system, and checks that the old one no longer works. It never prints a secret.

| Connector | Credential | Command |
| --- | --- | --- |
| Active Directory | Password of `svc-idv-discovery` | `infra/active-directory-lab/ad-lab.sh rotate` |
| PostgreSQL | Client certificate of `idv_discovery`; no password | `infra/postgresql-lab/postgresql-lab.sh rotate` |
| Kubernetes | Token of 10 minutes, read again at each run | `infra/kubernetes-lab/kubernetes-lab.sh token` writes a new one. The old one expires by itself: [Kubernetes lab](lab/kubernetes-lab.md#credentials) |
| HR | None: it reads a local file | |

The certificate with which the read plane speaks to the core is a service identity, not a credential of a connector. It is replaced with the service authority, by hand.

**Order.**

| Step | Active Directory | PostgreSQL |
| --- | --- | --- |
| 1 | The password in use is accepted (control) | The certificate in use is accepted (control) |
| 2 | Two changes in the directory: a password that nobody keeps, then the new one | A new certificate is issued, and tried |
| 3 | The new password replaces the file of the read plane | The new certificate and key replace the files of the read plane |
| 4 | The DC accepts what the read plane now holds and refuses the old one | The old one enters the revocation list and the target restarts; it refuses the old one and accepts what the read plane now holds |

Files change whole or not at all, with mode 0600. The identity stays the same, with the same rights: `denials` gives the same answers afterwards.

**Why two changes.** After one, Samba accepted the old password for a simple bind over LDAPS, which is what the connector uses, and for NTLM: `old password allowed period` is 60 minutes. That tolerance covers only the last password before the current one, so after two changes the old one is refused at once. **Measured on Samba 4.22, not on Windows.** Between the two changes and step 3, about a second, a discovery that starts is refused.

**A discovery that is running.** Rotate between two discoveries. In 16 trials, 8 for each system, the rotation started 0 to 8 seconds after a discovery that lasts 6, so only some of them met:

- A discovery that could not sign in, or whose session was closed, ended with status 5. The core closed the run as `REJECTED`, published nothing and concluded nothing absent. The next one succeeded.
- PostgreSQL: the target restarts, which takes about two seconds and closes every connection, of anyone. If the first database was already read, the run can also be `PARTIAL`: what was not read stays as it was. One trial of the 8 met this case: status 3, and the next run was complete.
- Why a restart: the process of a connection keeps the revocation list that it found when the connection was opened. Whoever connected before the rotation, and signed in after it, was let in with the old certificate, although the list was loaded again and the sessions were closed. `rotation_sessions.py` tries it at each run of the scenario.
- Active Directory: a connection that is already open goes on after the change, so a discovery that has signed in finishes. **The same holds for whoever stole the old password** and is still connected. Restarting the controller closes every connection.

**Kubernetes.** A token cannot be withdrawn one by one. Measured: the API server accepted it until its end (10 minutes) and refused it with 401 about a minute later, while a new token was accepted. For a stolen token that cannot wait, delete the ServiceAccount: its tokens were refused after 10 seconds. `kubernetes-lab.sh identity` makes it again.

**If the command is interrupted.** Run it again. Until then a discovery can be refused; it never goes on in silence: with a credential that is refused, the read plane reports health `DOWN` (`AUTHENTICATION` for Active Directory, `UNAVAILABLE` for PostgreSQL), ends with status 5, and nothing is published. To see what the target answers to a credential: `<lab script> accepts DIR`. `infra/admin-plane/rotation_check.sh <lab script>` kills the command before each of its steps and checks that repeating it is enough. On 24 December 2026: 116 places for PostgreSQL and 55 for Active Directory, all repaired by one repetition. After 7 and 8 of them the read plane was refused, or the target was restarting, until then.

**Limits.**

- Two rotations of the same credential at the same time are not prevented.
- A Kerberos ticket issued before the change stays valid until it expires (10 hours in Samba's defaults). The connector does not use Kerberos; whoever stole the password could.
- The revocation list of the lab is valid for 30 days, and each `rotate` writes a new one. If it expires, the target refuses every client certificate, the new one included: run `rotate` or `bootstrap`.
- In an installation, the directory and the database belong to someone else. These commands are for the labs: there, follow the same order. Where a database cannot restart, load the list again, wait longer than `authentication_timeout` (one minute by default), then close the sessions of the identity: by then no older connection can still sign in. Tried once in the lab, with the same check.

## 4. Start, stop and limits

**Any order.** Without its database a program ends at once and opens no port: start it again. Without Keycloak the core and the authority start and let nobody in; they use it as soon as it answers. When a database stops, its program becomes not ready, stays alive, and recovers without a restart. The executor is a command: a run without its database, the authority or the cluster does nothing and says so with its exit status.

**Upgrade.** The steps, and the way back, are in [§10](#10-upgrade-from-m15). `AsynchronousCompletionUpgradeIT` upgrades a V7 database with data to V8 and compares counts and digests; `GovernanceUpgradeIT` goes on to V9 with a run in `COMPLETING`, which the new core publishes, and `RemediationUpgradeIT` to V10.

**Limits of the routes**

| Route | Limit | When it is reached |
| --- | --- | --- |
| Authority, service port | 32 connections, 8 threads; **2 requests at a time for the core and 2 for the executor**; body 16 KiB | 503 for that service only. The body of a refused request is not read, so its sender can see the connection close instead: both mean "later". One database connection is always left, so stop and revoke work: `aCoreThatTakesAllItCanStopsNeitherAHaltNorTheExecutor` |
| Authority, open operations | 100 | 409 |
| Core, ingest port | 32 connections, **3 requests at a time**; body 4 MiB | The others wait |
| Core, identity evaluations | 2 at a time, 30 s | 503 |
| Core, access evaluations | 1 at a time; 8 wait, 30 s at most, one for each account | 429 |

Not limited: how often one address can ask. All ports are on loopback, so a local process can still take the connections of the approval pages.

**Ports.** `startup_check.py` compares the open ports with this list.

| Port | Address | When |
| --- | --- | --- |
| 8080 core; 8083 authority | 127.0.0.1 | Always |
| 8443 core, for read planes; the authority's service port | 127.0.0.1 (ingest: one private address in a lab) | If enabled; client certificate required |
| Metrics | 127.0.0.1 | If `IDENTIVYR_METRICS_PORT` is set |
| 8180 Keycloak; 15432, 15433, 15434 databases | 127.0.0.1 | Containers. The database of Keycloak is not published |

## 5. The console in production form

`npm run build` in `frontend/`, then start the core with `IDENTIVYR_CONSOLE_DIRECTORY=<repository>/frontend/dist/identivyr-web/browser`. In the lab also set `IDENTIVYR_CORE_PORT=4200`: `http://localhost:4200/` is the only address that the lab's realm sends people back to. The development server is no longer needed.

- The files are read at start. A source map, a link or a file of an unexpected kind stops the core.
- The page is never stored; files with a digest in their name are kept for a year.
- The content security policy allows the build's own scripts, this server and Keycloak. It allows inline styles, because Angular writes them.
- Checked in Chromium with a real sign-in (password and TOTP) and every page of the menu: no violation, no error.

The address of Keycloak is still written in the console's code, for the lab.

## 6. The channel to the databases

The three applications and their `migrate` commands accept only the server that holds one certificate (`sslmode=verify-full`), and never send the password itself (`requireAuth=scram-sha-256`). The servers accept only TLS (`hostssl`). `FalseDatabaseTest` puts a false server on the port: another certificate, another name, no TLS, or a request for the password in clear. All are refused, and the false server never receives the password. An address or a setting that would weaken this stops the program before it contacts anyone (`DatabaseChannelConfiguration`). A process of the same operating-system user can still read keys and passwords from the files.

An existing lab: [§10](#10-upgrade-from-m15).

## 7. Logs and metrics

**Logs.** Core and authority write one JSON object per line (ECS). `LOGGING_STRUCTURED_FORMAT_CONSOLE=` gives plain text. The commands (`discover`, `execute`, reports) keep their short lines.

**Metrics.** `GET http://127.0.0.1:<IDENTIVYR_METRICS_PORT>/metrics`, Prometheus text format. There is no sign-in: any local process can read them.

| Measure | Program | Labels |
| --- | --- | --- |
| `identivyr_http_requests_seconds` (histogram) | Core, authority | `route` (its pattern in the code), `method`, `status` |
| `identivyr_publication_seconds` (histogram) | Core | `result`: published, rejected, superseded, failed |
| `identivyr_observation_runs` | Core | `status`: OPEN, COMPLETING |
| `identivyr_access_evaluation_seconds` (histogram) | Core | `domain`; `result`: the outcome, or the kind of the refusal |
| `identivyr_access_inverse_evaluation_seconds` (histogram) | Core | `domain`; `result`: `ENUMERABLE`, `NOT_ENUMERABLE` or `WORK_LIMIT`, or the kind of the refusal |
| `identivyr_attempts` | Authority | `outcome` of the corrections, NONE if not reported |
| `identivyr_halted` | Authority | |

Every label has a fixed list of values; anything else is counted as `other`. No name can therefore appear. Who watches the count of the outcomes while one question is asked learns that answer, not the question. A number that cannot be read is left out, never shown as zero. The metrics port refuses a foreign `Host`; the other ports do not serve it.

## 8. How to repeat the checks

| Check | Command | Needs |
| --- | --- | --- |
| Backup, restore from nothing, rotation of passwords and certificates | `infra/admin-plane/recovery_check.py` | A lab project of its own (`IDV_LAB_PROJECT`): it deletes its databases |
| A restore killed at several moments | `infra/admin-plane/interrupted_restore.py`, also in `admin-plane.sh lifecycle` | A lab that is up. It works in a database of its own, which it removes |
| Every order of start, stopped dependencies, ports | `infra/admin-plane/startup_check.py` | The same; Linux |
| Keycloak: copy, altered copies, interruptions, what an old copy brings back | `infra/admin-plane/keycloak_backup_check.py` | The same, migrated, with the built jars of the core and the authority: it deletes the accounts |
| Copies of different moments | `python3 -m gate.recovery`, also in `gate.sh product` | [Remediation gate](../infra/remediation-gate/README.md) |
| Signing key replaced | `ExecutorIT.signingKeyReplaced` | Docker |
| Expired and foreign service certificates | `ChannelIT`, `ObservationIngestIT` | Docker |

## 9. Residual risks

1. A restored authority makes revoked approvals valid again. The halt file prevents their use only if the person who restores looks before removing it.
2. Copies are not encrypted by the tool.
3. A stolen service certificate works for up to 30 days.
4. Whoever has the same operating-system user reads every key and password.
5. A local process can use up the connections of a port on loopback, and read the metrics. Core and executor share the 32 connections of the service port; one read plane with 3 slow requests keeps the others waiting.
6. An older copy of Keycloak makes older credentials valid again, and whoever reads a copy can sign in as anybody ([§11](#11-the-database-of-keycloak)). Without a copy the accounts are made again and have new user IDs: write them under `identivyr.authority.people` and restart the authority, or nobody can approve.
7. A core whose ledger was cut is noticed by the authority only until the ledger is longer than before; after that, only by `maintenance.py compare`, or by an end written down elsewhere. Events that were lost after the last position the authority was told of are found only in the second way.
8. The content of a copy is carried out by the administrator of the database during a restore. The digest is kept next to the file: it finds damage, not tampering. Restore only copies whose place nobody else can write to.

## 10. Upgrade from M1.5

Tried from the published M1.5 (schema V6) to the version of 23 December 2026 (schema V10), with the old programs, containers and volumes, not with the current code on an old schema.

**The steps.** Stop the core and the read planes. Keep the old checkout or its commit. Do not delete `.secrets/`. In the same directory, take the new version and build the jars, then:

```bash
python3 infra/admin-plane/maintenance.py backup DIRECTORY --only core   # with the old containers still running
infra/admin-plane/admin-plane.sh bootstrap        # adds the missing secrets and certificates, keeps the others
infra/admin-plane/admin-plane.sh up               # new containers on the old volumes, and two new databases
python3 infra/admin-plane/maintenance.py database-tls
infra/admin-plane/admin-plane.sh migrate          # core V7 to V10, authority V1 and V2
infra/admin-plane/admin-plane.sh executor-db
infra/admin-plane/admin-plane.sh renew-keycloak   # only for the approvals: see below
infra/admin-plane/admin-plane.sh verify
```

Then the read planes, and last the core. If a step stops, for any reason, run it again and go on.

| Checked | Result |
| --- | --- |
| Every row and column that M1.5 had, after each step up to V10 | Identical (count and digest per table). The ledger verifies and goes on from the same end |
| `up` killed; `database-tls` killed after the first database; `migrate` killed during V8; the database server killed during V8; `renew-keycloak` killed after it deleted the volume | The step was repeated and finished. A migration that was cut leaves the version before it: V7 |
| An administrator with a password and TOTP from M1.5 | Signs in to the new core with both, same identifier, until `renew-keycloak` |
| A new read plane with the old core | Publishes |
| An old read plane with the new core | **The run is published, but the read plane reports `delivery.unexpected-status`** and ends with an error. Hence the order |

**An observation in progress** stays `OPEN` with what it had delivered. Its read plane cannot take it up again. Until it is closed, a new discovery of that source is refused (`delivery.conflict`). It is closed by the first discovery after 15 minutes without activity (`abandon-open-runs-after`), or at once by an administrator with `POST /api/v1/admin/observation-runs/{run}/abandonment`. The next discovery is complete. M1.5 does the same after a crash.

**`renew-keycloak`** deletes the accounts and imports the realm again, because a realm of M1.5 does not know the Approval Authority. The databases of the platform are not touched.

- Without it the core works; only the approval pages do not let anybody in.
- Both people start again from the temporary passwords and enrol TOTP. **They get new identifiers.** Earlier events of the ledger keep the old ones. For this reason it is refused while a correction waits for an approval: who asked for it could approve it under the new identifier. It is also refused while the authority runs, or if its database cannot be read.
- **Before starting the authority again,** add the new identifiers in its configuration (`identivyr.authority.people`), each to the person that already has the old one. Until then nobody can approve (`undeclared_account`). Keep the old ones: approvals already given name them. Never declare a new identifier as another person: that person could then approve their own request.

**A misspelt setting now stops the read plane.** M1.5 ignored a name that it did not know, without a word. Now `discover` ends with exit status 2 and `unknown configuration property …`, before the source or the core is contacted. A setting of another connector type is refused too. The message gives the name, never the value. Correct the name, or remove the line: the names are in the [configuration](configuration.md#read-plane). All the names that M1.5 read are still valid, and the files that the lab makes have no unknown names. With a misspelt `cluster-uid`, `system-identifier` or `domain-sid`, only the core checked which source it was.

The [approval authority](configuration.md#approval-authority) and the [executor](configuration.md#executor), which M1.5 did not have, refuse unknown names too, with exceptions: both ignore, without a word, most misspelt environment variables, and the authority a list written outside `identivyr` in a file. So compare the lists of protected namespaces with `kubectl get namespaces`.

**The way back is the restore of the backup, never the old programs alone.** An older core does not refuse a database that a newer version has already migrated: its check at the start ignores the migrations that it does not know. The authority and the executor do the same. `governance-evaluate`, the reports and `verify-ledger` do not check the schema at all. Stop the programs, then:

```bash
python3 infra/admin-plane/maintenance.py restore BACKUP --only core --other-version   # with the new version
# then, with the old checkout and its jars:
infra/admin-plane/admin-plane.sh up
```

- What was observed or recorded after the backup is lost. The restored data were identical to those before the upgrade; `verify`, `smoke` and `discover` of M1.5 passed on them.
- The databases keep their certificates. The programs of M1.5 connect, but **do not verify the server**: the protection of §6 is gone until the next upgrade.
- The two new databases stay, unused. The accounts are those of the renewed realm, if it was renewed.
- If the authority had already been told of events of the core, the restore warns and the authority's copy no longer agrees: §2.
- A second upgrade after the way back gave the same result.

**Not tried:** sources other than HR in the old data (a Kubernetes, PostgreSQL or directory source needs a new complete discovery, or its answers stay `UNKNOWN`); versions before M1.5; Windows; an upgrade while the old core is still running.

## 11. The database of Keycloak

```bash
python3 infra/admin-plane/keycloak_backup.py backup DIRECTORY
python3 infra/admin-plane/keycloak_backup.py restore BACKUP --replace-accounts
```

The copy holds the accounts with their identifiers, passwords (as hashes), second factors and roles, and the realm with its keys. Keycloak can keep running. The dump and the counts of its manifest come from one snapshot. Sessions are left out, so none comes back.

**A copy is as sensitive as the running Keycloak, and it is not encrypted.** It holds the private keys that sign tokens and the secrets of the second factors: whoever reads it can sign in as anybody. No tool of the product encrypts it. Files are 0600, the directory 0700, and a directory inside the repository is refused. The rest is up to whoever keeps the copy:

- Write it straight to a disk or volume that the operating system encrypts. Do not pass through an unencrypted one: deleting a file does not erase it.
- Keep it apart from the copies of `maintenance.py`, and the key of that disk apart from both. Do not send it by mail or put it in a shared folder.
- Let only the people read it who may already administer Keycloak. Delete copies that are no longer needed: an old one is the more dangerous to restore.

**If a copy is stolen or lost,** changing passwords is not enough, because the keys that sign tokens stay the same. `renew-keycloak` alone is not enough either: it keeps the client secret of the authority and the first passwords, which are in the copy. With the core and the authority stopped:

```bash
cd infra/admin-plane
rm .secrets/approval-runtime/approval_oidc_client_secret .secrets/initial_admin_password .secrets/initial_approver_password
./admin-plane.sh bootstrap && ./admin-plane.sh renew-keycloak
```

Both people enrol again and get new identifiers: declare them as [§10](#10-upgrade-from-m15) says before starting the authority. Tried in the lab: keys, client secret and first passwords are all new. Older copies still hold the old ones: do not restore them.

**Refused before anything is replaced:** Keycloak running; a session open on its database; a missing flag; a file that is damaged, cut or missing; an incomplete manifest; another version of Keycloak or of its schema. The replacement is one transaction. PostgreSQL compares every table with the manifest, and only then the command sends `COMMIT`: if the command or the database server is killed before, the old accounts are still there.

### Order

Copy the three databases first and Keycloak last: the others name accounts, so the copy of Keycloak is then the newer one.

1. Stop the core, the authority, the executors and Keycloak: `docker compose --project-name identivyr-admin -f infra/admin-plane/compose.yaml stop keycloak`. On a new host run `up`, `migrate` and `executor-db` before, as in [§2](#2-restore).
2. Restore the three databases with `maintenance.py`. This creates the executor's halt file.
3. Restore Keycloak. If the command says that the client secret of the authority is another one, put back `.secrets/approval-runtime/approval_oidc_client_secret` of the time of the copy.
4. Start Keycloak only: `infra/admin-plane/admin-plane.sh up`. **Do what the next section asks before starting anything else.**
5. Start the core and the authority, not earlier than 6 minutes after Keycloak was stopped, when every earlier access token has expired. Look at the approvals, and only then remove the halt file.

Identifiers stay those of the copy, so `identivyr.authority.people` does not change. If the accounts had been made again in the meantime, the command names each one whose identifier changes.

### An old copy brings old security back

Each case was run on the real Keycloak, with the real authority and core.

| Changed after the copy | After the restore |
| --- | --- |
| A password was changed | **The older password is valid again**, and the new one is not |
| A second factor was removed | **It is valid again** |
| An account was disabled or deleted | **It can sign in again** |
| The approver's role was removed | **The account can approve again** |
| A person was told to change the password or to enrol another factor at the next sign-in | **The person no longer has to** |
| An account was created | It no longer exists |
| A session was open, or had been closed | Neither gives a token. Everybody signs in again |
| An access token had been issued | Keycloak refuses it. **A core that kept running accepts it until it expires**, at most 330 s after its issue: the core checks tokens without asking Keycloak |

The command compares the accounts before and after, and prints one `CHECK` line for each of these changes to an account, and one if the realm itself goes back. With a temporary administrator (made with Keycloak's `bootstrap-admin` command on the host, and deleted afterwards), repeat every disabling, deletion, removal and required action, and give new passwords and second factors to the accounts named. **On an empty or new database it has nothing to compare with** and says so: every change made after the copy has to be known from elsewhere.

### Residual risks, not accepted

1. Between the start of Keycloak and the end of that work, older credentials let people in. The command names the changes but does not repeat them.
2. After the loss of the database nobody can list what goes back.
3. A copy that is read by somebody else gives away every account, until the realm is renewed with new secrets.
4. A token issued before the restore is accepted by a core that was not stopped, for at most 330 s.
5. The digest is next to the file: it finds damage, not tampering. The content is loaded with the role of Keycloak, not as administrator of the database, but it can hold any account.
6. As in §9.1, a restored authority makes a revoked approval valid again. A copy of Keycloak changes nothing about that.
