# Hardening, backup and recovery

How to copy and restore the three databases of the platform and that of Keycloak, replace credentials, and read logs and metrics. For the laboratory only: nothing here makes IDENTIVYR fit for production.

## 1. Backup

```bash
python3 infra/admin-plane/maintenance.py backup DIRECTORY [--only core|approval|executor]
```

It writes one dump for each of the three databases, with a manifest: rows and a digest of each table, end of the ledger, SHA-256 of the file. The dump and the counts come from one snapshot. The applications can keep running.

- **Order: executor, authority, core.** Each database refers to things that the next one holds, so the copies of one backup are at worst "referrer older than referred".
- A copy holds personal data and evidence. The files are readable by their owner only, and a directory inside the repository is refused. **Keep them on an encrypted disk**: the tool does not encrypt, and does not check the disk.
- A copy contains no password and no key. The [check](#8-how-to-repeat-the-checks) looks for every secret of the lab in it.
- **Copy the keys that name viewed accounts yourself,** `.secrets/core-viewed-objects/viewed_object_keys`, and keep them apart from this copy. Without them nobody can search the restored ledger for [who looked at an account](who-looked-at-an-account.md).
- **Not copied by this command:** the database of Keycloak, which has a [command of its own](#11-the-database-of-keycloak); keys, certificates, configuration files. Keep the public part of the grant's signing key and the configuration elsewhere.
- Write down the line "ledger … last N hash" somewhere else than next to the copies. Only that end shows that a ledger is whole but older.

## 2. Restore

Stop the applications, then:

```bash
infra/admin-plane/admin-plane.sh up && infra/admin-plane/admin-plane.sh migrate && infra/admin-plane/admin-plane.sh executor-db   # on a new host only
python3 infra/admin-plane/maintenance.py restore BACKUP --executor-config FILE
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/core-runtime \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
IDENTIVYR_APPROVAL_SECRETS_DIR=infra/admin-plane/.secrets/approval-runtime \
IDENTIVYR_APPROVAL_DB_URL=jdbc:postgresql://127.0.0.1:15433/approval \
  java -jar backend/apps/approval-authority-app/target/approval-authority-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
```

- `FILE` is the executor's configuration. The restore creates the file that `executor.halt-file` names there, and never removes it: **an executor with that configuration stays stopped until a person has looked**. Every other executor must be stopped by hand.
- A damaged file, a database with another version of the schema, or a session still open: refused before anything is replaced. An empty database is accepted. `--other-version` goes back to the schema of the copy, for example after an upgrade that failed: use the programs built for that schema.
- Each database is replaced in one transaction, which is confirmed only after its content was compared with the manifest. **If the restore of a database is interrupted, that database stays as it was**: killed program, lost connection, or content that differs from the copy. If the confirmation had already been sent, it is as the copy: never in between.
- The transaction is one for each database, in the order core, authority, executor. A restore interrupted between two databases leaves some restored and some not: repeat the same command. The halt file is written before the first one.
- `--only core|approval|executor` restores one database.
- If Keycloak is restored too, its order is in [§11](#11-the-database-of-keycloak).

**If the restore warns of keys that are not in the file,** put the keys of that time back before the core starts ([guide](who-looked-at-an-account.md#6-upgrade-copy-and-restore)).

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
| Client secret with which the read plane reads an enterprise Keycloak | The read plane, one file | None | `keycloak-lab.sh rotate`; [below](#credentials-of-the-connectors) | That Keycloak, at once; the client's "not before" ends the tokens issued with it |
| Password with which the read plane reads midPoint | The read plane, one file | None | `midpoint-lab.sh rotate`; [below](#credentials-of-the-connectors) | midPoint, at once |
| Service authority | `.secrets/service-pki` | 90 days | Remove the directory, `admin-plane.sh service-pki`, restart | Every trust store |
| Service certificates | Core, read plane, authority, executor | 30 days | The same | TLS: expired or of another authority. An identity removed from the configuration: 401 |
| Keys that name viewed accounts in the ledger | The core's server, one file | None | `maintenance.py rotate-viewed-key`, then restart; [guide](who-looked-at-an-account.md#4-the-keys) | Nothing: the older ones still search, until they are destroyed |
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
| Enterprise Keycloak | Client secret of `identivyr-reader` | `infra/enterprise-keycloak-lab/keycloak-lab.sh rotate` |
| midPoint | Password of the user `identivyr` | `infra/midpoint-lab/midpoint-lab.sh rotate` |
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

**Enterprise Keycloak.** The same order: the secret in use is accepted; Keycloak gets a new one; the file of the read plane is replaced; Keycloak accepts what the read plane now holds and refuses the old one.

- **A new secret alone is not enough.** Measured on Keycloak 26.8.4: a token issued with the old secret went on working after the change. So after the secret the command also sets the client's "not before" (`notBefore`), and checks that a token that worked just before gets 401. These times are whole seconds: it sets the next one and waits for it. With the second of the change itself, tokens that the old secret had obtained in that same second went on working.
- A discovery that is running loses its token too, so it should fail at its next request: not tried. Until the file is replaced, within about two seconds, one that starts is refused.
- In your own Keycloak, do both, in this order: a new secret for the client, then "not before" ([how](enterprise-keycloak.md#1-prepare-the-realm)). If the realm has a client policy that keeps a rotated secret valid for a time, the old one works until then: end it there. This was not tried.

**midPoint.** The same order again: the password in use is accepted; midPoint gets a new one; the file of the read plane is replaced; midPoint refuses the old one and accepts what the read plane now holds. Measured on midPoint 4.11.2:

- **There is no session to close.** midPoint gives the connector no cookie and no token: every request carries the password, and the first one after the change with the old password gets 401. So a discovery that is running should fail at its next request: not tried.
- With the reader's password one can also sign in to midPoint's web pages. They answered 403 to the reader, and that session opened nothing in the API.
- **Three wrong passwords within three minutes lock the reader for 15 minutes**, with midPoint's factory settings. The right password is then refused too, and neither a new password nor the user's lockout status set back to `normal` lets it into the API: wait the 15 minutes, or have an administrator clear `behavior/authentication` on the user, as the command does. The wait was timed: after 15 minutes the right password was accepted again, also where it had been tried in the meantime. So don't start discoveries again and again with the old file. The command checks the old password first and the new one after it: the new one accepted shows that the reader is not locked.

**A discovery that is running.** Rotate between two discoveries. In 16 trials, 8 for Active Directory and 8 for PostgreSQL, the rotation started 0 to 8 seconds after a discovery that lasts 6, so only some of them met:

- A discovery that could not sign in, or whose session was closed, ended with status 5. The core closed the run as `REJECTED`, published nothing and concluded nothing absent. The next one succeeded.
- PostgreSQL: the target restarts, which takes about two seconds and closes every connection, of anyone. If the first database was already read, the run can also be `PARTIAL`: what was not read stays as it was. One trial of the 8 met this case: status 3, and the next run was complete.
- Why a restart: the process of a connection keeps the revocation list that it found when the connection was opened. Whoever connected before the rotation, and signed in after it, was let in with the old certificate, although the list was loaded again and the sessions were closed. `rotation_sessions.py` tries it at each run of the scenario.
- Active Directory: a connection that is already open goes on after the change, so a discovery that has signed in finishes. **The same holds for whoever stole the old password** and is still connected. Restarting the controller closes every connection.

**Kubernetes.** A token cannot be withdrawn one by one. Measured: the API server accepted it until its end (10 minutes) and refused it with 401 about a minute later, while a new token was accepted. For a stolen token that cannot wait, delete the ServiceAccount: its tokens were refused after 10 seconds. `kubernetes-lab.sh identity` makes it again.

**If the command is interrupted.** Run it again. Until then a discovery can be refused; it never goes on in silence: with a credential that is refused, the read plane reports health `DOWN` (`AUTHENTICATION` for Active Directory, Keycloak and midPoint, `UNAVAILABLE` for PostgreSQL), ends with status 5, and nothing is published. To see what the target answers to a credential: `<lab script> accepts DIR`. `infra/admin-plane/rotation_check.sh <lab script>` kills the command before each of its steps and checks that repeating it is enough. On 24 December 2026: 116 places for PostgreSQL and 55 for Active Directory, all repaired by one repetition. After 7 and 8 of them the read plane was refused, or the target was restarting, until then. On 30 December 2026: 49 places for Keycloak and 50 for midPoint, all repaired the same way; after 8 of them, for each, the read plane was refused until then.

**Limits.**

- Two rotations of the same credential at the same time are not prevented.
- A Kerberos ticket issued before the change stays valid until it expires (10 hours in Samba's defaults). The connector does not use Kerberos; whoever stole the password could.
- The revocation list of the lab is valid for 30 days, and each `rotate` writes a new one. If it expires, the target refuses every client certificate, the new one included: run `rotate` or `bootstrap`.
- In an installation, the directory, the database, the enterprise Keycloak and midPoint belong to someone else. These commands are for the labs: there, follow the same order. Where a database cannot restart, load the list again, wait longer than `authentication_timeout` (one minute by default), then close the sessions of the identity: by then no older connection can still sign in. Tried once in the lab, with the same check.

## 4. Start, stop and limits

**Any order.** Without its database a program ends at once and opens no port: start it again. Without Keycloak the core and the authority start and let nobody in; they use it as soon as it answers. When a database stops, its program becomes not ready, stays alive, and recovers without a restart. The executor is a command: a run without its database, the authority or the cluster does nothing and says so with its exit status.

**Upgrade.** The steps, and the way back, are in [§12](#12-upgrade-from-v10) from v1.0 and in [§10](#10-upgrade-from-m15) from M1.5. `AsynchronousCompletionUpgradeIT` upgrades a V7 database with data to V8 and compares counts and digests; `GovernanceUpgradeIT` goes on to V9 with a run in `COMPLETING`, which the new core publishes, and `RemediationUpgradeIT` to V10.

**Limits of the routes**

| Route | Limit | When it is reached |
| --- | --- | --- |
| Authority, service port | 32 connections, 8 threads; **2 requests at a time for the core and 2 for the executor**; body 16 KiB | 503 for that service only. The body of a refused request is not read, so its sender can see the connection close instead: both mean "later". One database connection is always left, so stop and revoke work: `aCoreThatTakesAllItCanStopsNeitherAHaltNorTheExecutor` |
| Authority, open operations | 100 | 409 |
| Core, ingest port | 32 connections, **3 requests at a time**; body 4 MiB | The others wait |
| Core, identity evaluations | 2 at a time, 30 s | 503 |
| Core, access evaluations | 1 at a time; 8 wait, 30 s at most, one for each account | 429 |

How often somebody can ask the core and the approval pages, and how many connections an address can hold: [limits on requests](request-limits.md). Halting and revoking are outside every count.

**Ports.** `startup_check.py` compares the open ports with the [table of the channels](channels.md#1-the-table), which also says how each is protected.

## 5. The console in production form

`npm run build` in `frontend/`, then start the core with `IDENTIVYR_CONSOLE_DIRECTORY=<repository>/frontend/dist/identivyr-web/browser`. In the lab also set `IDENTIVYR_CORE_PORT=4200`: `http://localhost:4200/` is the only address that the lab's realm sends people back to. The development server is no longer needed.

- The files are read at start. A source map, a link or a file of an unexpected kind stops the core.
- The page is never stored; files with a digest in their name are kept for a year.
- The content security policy allows the build's own scripts, this server and Keycloak. It allows inline styles, because Angular writes them.
- Checked in Chromium with a real sign-in (password and TOTP) and every page of the menu: no violation, no error.

The console asks the core for the address of Keycloak ([channels](channels.md#4-the-browser)).

## 6. The channel to the databases

The three applications and their `migrate` commands accept only the server that holds one certificate (`sslmode=verify-full`), and never send the password itself (`requireAuth=scram-sha-256`). The servers accept only TLS (`hostssl`). `FalseDatabaseTest` puts a false server on the port: another certificate, another name, no TLS, or a request for the password in clear. All are refused, and the false server never receives the password. An address or a setting that would weaken this stops the program before it contacts anyone (`DatabaseChannelConfiguration`). A process of the same operating-system user can still read keys and passwords from the files.

An existing lab: [§10](#10-upgrade-from-m15).

The channel to Keycloak, Keycloak's own database, and the table of all the channels: [channels](channels.md).

## 7. Logs and metrics

**Logs.** Core and authority write one JSON object per line (ECS). `LOGGING_STRUCTURED_FORMAT_CONSOLE=` gives plain text. The commands keep their short lines for a person, and add one JSON object for a machine: see [Events of the commands](#events-of-the-commands).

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

### Events of the commands

Every command ends with one line of JSON on **standard error**, with the names of the same schema (ECS). Standard output, the short lines and the exit status do not depend on it: if it cannot be written, there is no event and nothing else changes. It holds up the end for one second at most.

```json
{"@timestamp":"2026-12-24T11:00:05.120Z","log":{"level":"INFO","logger":"io.identivyr.command"},"process":{"pid":4711,"exit_code":0},"service":{"name":"identivyr-read-plane","version":"1.0.0"},"message":"discover ended with exit status 0","event":{"kind":"event","action":"discover","start":"2026-12-24T11:00:00Z","end":"2026-12-24T11:00:05.120Z","duration":5120000000,"outcome":"success"},"identivyr":{"outcome":"COMPLETE","connector":"kubernetes","run":{"id":"0b9f7a3e-0000-4000-8000-000000000001"},"counts":{"batches":1,"objects":120,"relationships":80,"problems":0}},"ecs":{"version":"8.11"}}
```

| Field | Meaning |
| --- | --- |
| `event.action` | The command: `discover`, `governance-evaluate`, `execute`, `abandon`, `verify-access`, `migrate`, `verify-ledger`, `core-positions`, `idp-events-collect`, or a report |
| `event.duration` | Nanoseconds, from a clock that only goes forward. The start of the JVM is not in it |
| `event.outcome` | `success` only with exit status 0. `unknown` if the command cannot say how it ended: `discover` 7, `execute` 3, a command that was stopped. Otherwise `failure` |
| `identivyr.outcome` | The command's own word. Read this one for `discover`: with `PARTIAL` (exit status 3) the run was published |
| `event.reason`, `error.type` | A code written in the program, and a class of the Java platform. Never the text of an error |
| `identivyr.run.id`, `.evaluation.sequence`, `.operation.id` | What the command worked on. For `execute`, the first 50 operations whose state changed; `counts.operations` has the number of all |
| `identivyr.counts` | Numbers of the command. For `execute`, how many attempts reached each state |

No name, address, secret or observed value can appear: the program can put only identifiers, numbers and codes in it. The name of the source is therefore missing too. The run leads to it in the core; a `discover` that fails before it has a run does not say which source it was.

**No event** after `SIGKILL`, if the JVM does not start, and for an `execute` that is stopped with `SIGTERM`: to write it, the executor would live a moment longer than it was told to. Its ledger says what it did. The other commands answer `SIGTERM` with an event whose reason is `interrupted`.

**Median and 95th percentile.** Keep standard error of every run in one file (`2>> commands.log`), then:

```bash
python3 - commands.log <<'EOF'
import json, math, sys
took = {}
for line in open(sys.argv[1], encoding="utf-8"):
    if '"io.identivyr.command"' in line:
        event = json.loads(line)["event"]
        took.setdefault((event["action"], event["outcome"]), []).append(event["duration"] / 1e9)
for (action, outcome), s in sorted(took.items()):
    s.sort()
    at = lambda p: s[math.ceil(p * len(s)) - 1]
    print(f"{action} {outcome}: {len(s)} runs, median {at(0.5):.2f} s, p95 {at(0.95):.2f} s")
EOF
```

`periodic.py` keeps only the output of the last run of each command. Nothing collects or sends the events.

## 8. How to repeat the checks

| Check | Command | Needs |
| --- | --- | --- |
| Backup, restore from nothing, rotation of passwords and certificates | `infra/admin-plane/recovery_check.py` | A lab project of its own (`IDV_LAB_PROJECT`): it deletes its databases |
| A restore killed at several moments | `infra/admin-plane/interrupted_restore.py`, also in `admin-plane.sh lifecycle` | A lab that is up. It works in a database of its own, which it removes |
| Every order of start, stopped dependencies, ports | `infra/admin-plane/startup_check.py` | The same; Linux |
| An upgrade: what the databases and the API say before and after; `migrate` and the database server killed in the middle | `infra/admin-plane/upgrade_check.py` | A lab that is up, with its programs stopped; `interrupt` needs a migration still to apply |
| Keycloak: copy, altered copies, interruptions, what an old copy brings back | `infra/admin-plane/keycloak_backup_check.py` | The same, migrated, with the built jars of the core and the authority: it deletes the accounts |
| Encrypted channels: false servers, new certificate, false console | `infra/admin-plane/channel_check.py` | The same |
| Limits on requests: two people work while somebody asks without end | `infra/admin-plane/limits_check.py` | The same |
| The keys that name viewed accounts: upgrade, rotation, destruction, a restore without them | `infra/admin-plane/viewed_keys_check.py [OLD_JAR]` | A lab project of its own, after `discover`, where nobody has looked at an account yet. It puts the database and the keys back |
| Copies of different moments | `python3 -m gate.recovery`, also in `gate.sh product` | [Remediation gate](../infra/remediation-gate/README.md) |
| Signing key replaced | `ExecutorIT.signingKeyReplaced` | Docker |
| Expired and foreign service certificates | `ChannelIT`, `ObservationIngestIT` | Docker |

## 9. Residual risks

1. A restored authority makes revoked approvals valid again. The halt file prevents their use only if the person who restores looks before removing it.
2. Copies are not encrypted by the tool.
3. A stolen service certificate works for up to 30 days.
4. Whoever has the same operating-system user reads every key and password.
5. A local process can use up the connections of a service port on loopback, and read the metrics. On the ports of people it cannot ([limits on requests](request-limits.md)). Core and executor share the 32 connections of the service port; one read plane with 3 slow requests keeps the others waiting.
6. An older copy of Keycloak makes older credentials valid again, and whoever reads a copy can sign in as anybody ([§11](#11-the-database-of-keycloak)). Without a copy the accounts are made again and have new user IDs: write them under `identivyr.authority.people` and restart the authority, or nobody can approve.
7. A core whose ledger was cut is noticed by the authority only until the ledger is longer than before; after that, only by the [periodic comparison](administrative-roles.md#3-check-it-periodically) or `maintenance.py compare`, or by an end written down elsewhere. Events that were lost after the last position the authority was told of are found only in the second way.
8. The content of a copy is carried out by the administrator of the database during a restore. The digest is kept next to the file: it finds damage, not tampering. Restore only copies whose place nobody else can write to.
9. If the keys that name viewed accounts are lost, nobody can find who looked at an account in the rows of before. Whoever has them and a copy of the ledger can try every account they know ([guide](who-looked-at-an-account.md#7-personal-data-and-risks-not-accepted)).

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
- All three people start again from the temporary passwords and enrol TOTP. **They get new identifiers.** Earlier events of the ledger keep the old ones. For this reason it is refused while a correction waits for an approval: who asked for it could approve it under the new identifier. It is also refused while the authority runs, or if its database cannot be read.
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
rm .secrets/approval-runtime/approval_oidc_client_secret .secrets/idp-events/idp_events_client_secret .secrets/initial_*_password
./admin-plane.sh bootstrap && ./admin-plane.sh renew-keycloak
```

The people enrol again and get new identifiers: declare them as [§10](#10-upgrade-from-m15) says before starting the authority. Tried in the lab: keys, client secret and first passwords are all new. Older copies still hold the old ones: do not restore them.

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

## 12. Upgrade from v1.0

**Without a copy there is no way back.** The migrations only go forward. The programs of v1.0 start on the migrated database and say nothing, but they are not a way back: see [below](#the-old-programs-on-the-new-database).

Tried on 2026-12-25 from v1.0 (core V10, authority V2, executor V1) to the version with the rules G06 and G07 (core V12; there is no V11), with the programs of both, on data that v1.0 had recorded: HR, Active Directory and Kubernetes, 15 evaluations with an accepted exception, five corrections carried out, one rejected, one refused.

**Tried again on 2026-12-30 from v1.0.2 and from v1.0.3** (both core V10) to core V17, with PostgreSQL as a fourth source: [what was checked](#from-v102-and-v103).

### The steps

1. Stop the core, the authority, the executor and the read planes. Leave the containers running.
2. Keep the commit of v1.0 and do not delete `.secrets/`. In the same directory, take the new version and build the jars.
3. Copy, and only then migrate:

```bash
python3 infra/admin-plane/upgrade_check.py snapshot before.json      # outside the repository, like the copy
python3 infra/admin-plane/maintenance.py backup DIRECTORY            # the three databases: this is the way back
infra/admin-plane/admin-plane.sh bootstrap                           # keeps the secrets that are there, adds the new ones
python3 infra/admin-plane/maintenance.py database-tls                # Keycloak's database
infra/admin-plane/admin-plane.sh up
infra/admin-plane/admin-plane.sh migrate                             # core V17 where this was last tried
infra/admin-plane/admin-plane.sh executor-db
infra/admin-plane/admin-plane.sh verify
python3 infra/admin-plane/upgrade_check.py snapshot after.json --like before.json
python3 infra/admin-plane/upgrade_check.py compare before.json after.json    # must say "identical" three times
```

4. Start the core and the authority, then the read planes, and last the executor.

If a step stops, for any reason, run it again and go on. The new core does not start before `bootstrap`, because it needs the [keys that name viewed accounts](who-looked-at-an-account.md), nor before `migrate`: `Detected resolved migration not applied to database: 12`.

**The three administrative roles are new** (core V14). `bootstrap` then also creates two secrets, and `up` needs them. Everybody keeps the access they had; to separate the roles, go on with [this guide](administrative-roles.md#2-separate-roles-in-an-installation-that-exists).

**Keycloak gets TLS.** Follow the four steps of [channels §5](channels.md#5-upgrade) as well: there `database-tls` runs after `bootstrap` and before `up`, which otherwise stops and names it. The upgrade does not change the realm, so `renew-keycloak` is not needed: accounts, second factors and identifiers stay. The copy and the way back are of the three databases only. If you want to go back to older accounts too, copy the three databases first and Keycloak last, and restore in the same order ([§11](#order)).

**The declarations and the configuration of v1.0 are still valid** and give the same findings. The new parts of the declarations are optional.

**The [watch](watch.md) is new:** v1.0 has none, so there is no plan to change. A plan needs `ca_file` in every service: the certificate authority of Keycloak for Keycloak, `null` for the others.

### The way back

Stop the programs, then, with the new version:

```bash
python3 infra/admin-plane/maintenance.py restore BACKUP --executor-config FILE --other-version
```

Restore all three databases, not only the core's, even if only its schema has changed: the authority has been told of events that the older core does not have.

**If you have separated the [administrative roles](administrative-roles.md), now give `platform-admin` back,** still with the new version, to whoever has to administer with the older core; `idv-admin` in the laboratory. The older core knows no other role, and Keycloak is not restored.

```bash
infra/admin-plane/admin-plane.sh roles give idv-admin platform-admin
```

Then take the commit of v1.0 with its jars, and:

```bash
infra/admin-plane/admin-plane.sh up
infra/admin-plane/admin-plane.sh verify
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/core-runtime \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
IDENTIVYR_APPROVAL_SECRETS_DIR=infra/admin-plane/.secrets/approval-runtime \
IDENTIVYR_APPROVAL_DB_URL=jdbc:postgresql://127.0.0.1:15433/approval \
  java -jar backend/apps/approval-authority-app/target/approval-authority-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
```

**If the restore is interrupted, run it again before starting anything.** Each database is replaced completely or not at all, but one can be of the copy and the next still of the new version. `maintenance.py compare` notices it only if the authority was told of something after the copy.

**Before removing the halt file, look at every operation that waits or is approved.** The restore halts the executor. An approval that was revoked after the copy is valid again until it expires, and the authority no longer knows what was carried out after it. Revoke what should not happen, then delete the file.

What was recorded after the copy is lost: discoveries, evaluations, corrections and their events. **The systems do not go back:** a RoleBinding that was deleted after the copy stays deleted, and the next discovery and evaluation close its finding as absent.

### What was checked

| Checked | Result |
| --- | --- |
| Every row and column of v1.0 after the migration | Identical: core 23,982 rows in 16 tables, authority 78 in 7, executor 41 in 4. Both ledgers verify, with the same ends |
| What the API of the core says of findings, evaluations, corrections, sources and identities: 68 answers | The same before and after |
| `migrate` killed in the middle; the database server killed in the middle | Still V10, with every row. The step was repeated and finished |
| Discovery of the three sources and evaluation with the declarations of v1.0 | Complete; 25 findings, none opened or closed |
| Evaluation with a new part (`accountsWithoutPerson`) | Seven findings of G06 open, and one of G05 that counts the accounts G06 could not judge. The others stay as they were |
| A correction with the new version, from the proposal to the check at the cluster, with the same accounts | Passed (`remediation-discover`) |
| The way back | Rows, ledgers and the 68 answers are those before the upgrade |
| The restore killed after the first database | Core of the copy, authority of the new version; `compare` warned. Repeated: all three at the moment of the copy |
| v1.0 after the way back | Discoveries and evaluation pass. With the halt file two people signed in with the same accounts, confirmed and approved, and the executor started nothing (`HALTED`, exit status 6). Without it a correction passed to the end |
| A second upgrade after the way back | The same result |
| `upgrade_check.py` itself: one value changed by a microsecond, a column taken away, an answer or a field missing | Each is reported, with exit status 1. A new column or field is not a difference |

#### From v1.0.2 and v1.0.3

On data that each of the two versions had recorded: HR, Active Directory, Kubernetes and PostgreSQL, 16 evaluations, corrections approved by two people and carried out, one source refused because its database had been made again. The upgrade, the new parts, the restore and a second upgrade were tried from each, with programs of the last day of this version: what changed after them is the console, the guides and tools of the laboratory.

| Checked | Result, the same from both |
| --- | --- |
| Every row and column after the migration | Identical: from v1.0.2 core 58,445 rows in 16 tables, authority 75 in 7, executor 41 in 4; from v1.0.3 58,459, 78 and 41. Both ledgers verify |
| 69 answers of the API | The same, but for what is written below |
| `migrate` killed in the first new migration, and in the last; the database server killed | The schema stays at the last migration that ended, V10 or the one before V17, with every row. The new core refuses to start on both. Repeated, it finished |
| Discovery of the four sources and evaluation with the configuration and declarations of before | 25 findings, none opened or closed |
| New parts of the declarations | Findings of G06, G07, G08 and G10 open; for G09 see below. The register of owners and the credentials of the API are those of the two commands |
| A correction with the same accounts; the roles separated; the collection of Keycloak's events; a correction with the separate roles | Passed |
| The keys that name viewed accounts, on this database (`viewed_keys_check.py`) | Passed with the new programs only. With the core of v1.0.2 as `OLD_JAR` the check ends with a 403: it asks for a route that v1.0 does not have |
| The restore killed after the first database, then repeated | `compare` warned, then all three at the moment of the copy: the rows and the answers are those of before |
| The older version after that | Discoveries, the halted executor, and a correction to the end. The evaluation gave the same findings but one: a RoleBinding that had been deleted and made again after the copy closed its finding and opened another, because [the systems do not go back](#the-way-back) |
| A second upgrade | The rows and the answers are identical again |
| A deletion that two people had approved with the older version before the second upgrade | With the halt file the new executor started nothing (exit status 6). Without it, it carried the deletion out |

Copy 3 s, migration 2 to 3 s, restore 7 to 9 s.

From v1.0.3 the machine stopped during a discovery of the older version, after the restore. The run stayed open and the next discovery was refused (`delivery.conflict`). The same copy was restored again, and the path went on from there.

**G09 and midPoint,** which v1.0 does not know. On a database that came from v1.0.2, with the same migrations, midPoint was added as a new source: what was read equals its own database, and G09 opened the one finding that it had to open. The other cases of G09 were tried only on a new database: that scenario reads a part of the directory, and says of the rest, read before, that it cannot be judged.

**What the API says otherwise after the upgrade,** with nothing changed in the data:

- The evaluation of identities reads only the accounts and their links (`identity-correlation/3`). The number of objects and relationships that it read, its version and the digest of its content are others; identities, classifications and associations are the same.
- A source that is no longer in the configuration counts as changed after the upgrade: `sourcesChangedSince` names it in the evaluations of before, although nobody read it again. The new program knows more types of connectors, and that is part of how such a source is judged. Nothing opens or closes, and the next evaluation no longer says it.

**Time.** With 7,500 identities, 47,000 memberships and four evaluations (165,470 rows in the core's database), three times each: copy 1.6–1.8 s, migration 1.5–1.7 s, restore 14–16 s, on one machine in the cloud. These rows were made by a program and only the core's database was that large.

### The old programs on the new database

Tried without a restore, so that nobody has to:

| The new parts of the declarations | v1.0 on V12 |
| --- | --- |
| Never used | Discoveries, evaluation, API and `verify-ledger` worked |
| Used once: there is a finding of G06 | **No evaluation is possible any more:** `governance-evaluate failed: IllegalArgumentException`, and nothing is recorded. The list names the findings of G06, their pages answer 400. `verify-ledger` still passes |

The corrections were not tried in this state.

**V13** adds the rule G08 to what the database accepts and changes no stored row. A test migrates a database with evaluations from V12 and continues their history (`DatabaseRuleUpgradeIT`). A program from before V13 refuses declarations with `desiredDatabaseServers` or `complete`; as with G06, do not go back to one after the first finding of G08.

**V15** adds the rule G09 and changes no stored row. A test migrates a database with evaluations from V14 and continues their history (`MidpointRuleUpgradeIT`); how far the rule itself was tried on older data is [above](#from-v102-and-v103). A program from before V15 refuses declarations with `midpointGroups`; do not go back to one after the first finding of G09.

**V16** adds the rule G10 and changes no stored row. A test migrates a database with evaluations from V15 and continues their history (`CredentialRuleUpgradeIT`). A program from before V16 refuses declarations with `credentialPolicy`; do not go back to one after the first finding of G10.

**V17** adds the register of owners that the API gives: two tables, and no change to the others. A test migrates a database with evaluations and a finding of G08 from the version before it, interrupts the migration, and goes on with the evaluations of before and of after (`OwnerRegisterUpgradeIT`). The tables are empty until the first evaluation of the new program. A program from before V17 goes on evaluating and leaves the register that it finds, so if you go back to one, the identifiers in it stay; the API of a newer program then says `not-of-the-last-evaluation`.

**The names of viewed accounts** add no migration. Tried in the laboratory with the programs of before and after, as `viewed_keys_check.py` does: the older rows stay as they were, both kinds are found or counted, and the chain verifies. An older program reads the new rows.

**A person in `personalRoles`** adds no migration. A core from before it refuses the whole file, and records nothing, if an entry has a `person`: write those entries as plain names before you go back. The next evaluation then closes their findings with the reason `declared-personal`, although nobody lost the access; a newer core with the persons back in the file opens them again. Tried in the PostgreSQL laboratory, with two such findings open: the program from before the change refused the file with the persons (exit status 3, nothing recorded), and with plain names it evaluated and closed the two.

**Not tried:** in this path, the bindings of a whole cluster, and the cases of G09 beyond the first; an upgrade while programs are running; Windows; a database larger than the one above.
