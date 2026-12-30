# Configuration

Variables, properties and exit statuses of the programs in this source tree.

No secret is ever a configuration value: each is a file, one for each secret, in a directory that only its process reads. Defaults are for a single-user laboratory. They are neither service levels nor a production profile.

A property such as `identivyr.projection.max-page-size` can be given in an additional Spring configuration file, on the command line, or as an environment variable (`IDENTIVYR_PROJECTION_MAXPAGESIZE`). A value outside its limits stops the program at start.

## Core

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_BIND_ADDRESS` | `127.0.0.1` | Address of the administration port. Only an address of this computer; with another the program does not start ([guide](channels.md)) |
| `IDENTIVYR_CORE_PORT` | `8080` | Its port |
| `IDENTIVYR_CORE_SECRETS_DIR` | `/run/secrets/identivyr-core` | `identivyr_app_db_password`, `database_certificate.pem` (the only certificate accepted from the database), `identity_provider_ca.pem`; with ingest, also `identivyr_ingest_keystore_password` and `identivyr_ingest_truststore_password` |
| `IDENTIVYR_VIEWED_OBJECT_KEYS_FILE` | `/run/secrets/identivyr-viewed-objects/viewed_object_keys` | The keys with which the ledger names a viewed account. Not in the directory above. Without it the core does not start; the commands do not need it ([guide](who-looked-at-an-account.md)) |
| `IDENTIVYR_PLATFORM_DB_HOST`, `IDENTIVYR_PLATFORM_DB_PORT` | `127.0.0.1`, `15432` | Platform database |
| `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` | `https://localhost:8180/realms/identivyr-admin` | Issuer of the tokens. HTTPS |
| `IDENTIVYR_IDENTITY_PROVIDER_CA_FILE` | `identity_provider_ca.pem` in the directory of the program's secrets | The only certificate authority accepted from Keycloak, one certificate ([guide](channels.md#3-keycloak)). Also for the authority |
| `IDENTIVYR_IDENTITY_PROVIDER_PLAIN_HTTP` | not set | **Takes the protection away:** `loopback` accepts Keycloak over HTTP on this computer. For tests only. Also for the authority |
| `IDENTIVYR_ADMIN_OIDC_JWK_SET_URI`, `IDENTIVYR_ADMIN_OIDC_USERINFO_URI` | Derived from the issuer | Signing keys; check of a live session |
| `IDENTIVYR_IDP_EVENTS_SECRETS_DIR`, `IDENTIVYR_IDP_EVENTS_CLIENT_ID`, `IDENTIVYR_IDP_EVENTS_ADMIN_LIFETIME` | [Its guide](administrative-roles.md#4-configuration-of-the-collection) | For the command `idp-events-collect` only |
| `IDENTIVYR_CONSOLE_DIRECTORY` | None | A production build of the console, served at this port ([guide](hardening.md#5-the-console-in-production-form)) |
| `IDENTIVYR_METRICS_PORT` | None | Port of the metrics, on 127.0.0.1. Also for the authority ([guide](hardening.md#7-logs-and-metrics)) |
| `IDENTIVYR_GOVERNANCE_DECLARATIONS` | None | File of the declarations, for the commands `governance-evaluate`, `owners-report`, `privileged-report` and `workloads-report` |
| `IDENTIVYR_OWNERS_REPORT` | Standard output | File that the command `owners-report` writes |
| `IDENTIVYR_PRIVILEGED_REPORT` | Standard output | File that the command `privileged-report` writes |
| `IDENTIVYR_TRUST_REPORT` | Standard output | File that the command `trust-report` writes |
| `IDENTIVYR_WORKLOADS_REPORT` | Standard output | File that the command `workloads-report` writes |
| `IDENTIVYR_CREDENTIALS_REPORT` | Standard output | File that the command `credentials-report` writes |
| `IDENTIVYR_INGEST_ENABLED` | `false` | Port for the read planes |
| `IDENTIVYR_INGEST_ADDRESS`, `IDENTIVYR_INGEST_PORT` | `127.0.0.1`, `8443` | Its address |
| `IDENTIVYR_INGEST_LAB_NETWORK_BIND` | `false` | Allows one private IPv4 address instead of loopback, for a disposable lab |
| `IDENTIVYR_INGEST_KEYSTORE`, `IDENTIVYR_INGEST_TRUSTSTORE` | None | PKCS#12 stores: the core's certificate; the service authority |

| Property, under `identivyr.` | Default | Limits |
| --- | --- | --- |
| `security.admin-oidc.clock-skew` | 30 s | 0–60 s |
| `security.admin-step-up.max-age` | 5 min | 1 s–15 min |
| `security.admin-step-up.decision-lifetime` | 10 s | 1–60 s |
| `observation-ingest.max-request-bytes` | 4 MiB | up to 16 MiB |
| `observation-ingest.abandon-open-runs-after` | 15 min | |
| `observation-ingest.clients` | None | Read planes and, for each connector instance, source, type, partitions, object types and capabilities it may deliver. Without it, nothing is accepted |
| `observation-publication.workers` | 1 | 1–2 |
| `observation-publication.poll-interval` | 2 s | 100 ms–1 min |
| `observation-publication.retry-pause` | 10 s | 100 ms–10 min |
| `observation-publication.max-attempts` | 3 | 1–10 |
| `projection.freshness.default` | 1 day | 1 min–30 days |
| `projection.freshness.connector-types.<type>` | HR 1 day, Kubernetes 1 h, PostgreSQL 6 h, Active Directory 6 h, Keycloak 6 h, midPoint 6 h | 1 min–30 days |
| `projection.freshness.sources.<source>` | None | 1 min–30 days. The most specific wins: source, type, default |
| `projection.max-page-size` | 500 | 1–1000 |
| `projection.max-runs-per-source` | 200 | 1–1000 |
| `identity.authoritative-source`, `identity.laboratory`, `identity.rules` | None | Without them, accounts are classified and never associated with a person |
| `identity.bounds.max-anchors` | 20,000 | Employees of the authoritative source |
| `identity.bounds.max-principals` | 100,000 | Accounts, groups and roles, and each subject in the list of a Kubernetes binding |
| `identity.bounds.max-claims` | 100,000 | Identifiers by which an account names an employee |
| `identity.bounds.max-objects-scanned`, `.max-relationships-scanned` | 200,000 | Items read by one evaluation: of all the configured sources together, and in an evaluation of the rules of each directory with the people. Only the types used are read. Beyond any of these bounds that evaluation is refused as a whole, with the name of the bound |
| `identity.bounds.max-result-entries` | 250,000 | Entries of the answer |
| `identity.api.max-evaluation-time` | 30 s | |
| `identity.api.max-concurrent-evaluations` | 2 | 1–16 |
| `identity.api.max-listing-entries` | 5000 | from 1 |
| `access.api.max-waiting` | 8 | 0–50. Questions about access that wait for their turn, one for each account. 0: refused at once |
| `access.api.max-wait` | 30 s | 100 ms–1 min |
| `access.loading.max-items` | 100,000 | 1–1,000,000. The objects and relationships that one question about access or one evaluation of the rules reads, all its sources together. **A question about Kubernetes counts only the types that its evaluator uses**; the check of what remains after a removal counts everything. Beyond it a question is refused, and an evaluation [leaves out the largest sources and says so](using-governance-and-remediation.md#a-source-that-exceeds-a-limit). A higher value needs [more memory](#large-sources) |
| `access.loading.max-duration` | 60 s | 1 s–10 min. For one question, and in an evaluation for each source |
| `governance.database-servers.max-items` | 100,000 | 1–1,000,000. Of all the PostgreSQL servers in `desiredDatabaseServers` together, which an evaluation loads apart. Beyond it the largest of them are left out, with the limit `database-servers-too-many-items` |
| `governance.midpoints.max-items` | 300,000 | 1–1,000,000. Of all the midPoints in `midpointGroups` together, which an evaluation loads apart. Beyond it the largest of them are left out, with the limit `midpoints-too-many-items` |

### Limits on requests

Of the core and of the authority, each in its own configuration, under `identivyr.requests.`. What they mean: [limits on requests](request-limits.md).

| Property | Core | Authority | Limits |
| --- | --- | --- | --- |
| `trusted-intermediary` (`IDENTIVYR_TRUSTED_INTERMEDIARY`) | None | None | One address of this computer |
| `limits.stranger.per-minute`, `.at-once` | 1,200, 200 | 600, 100 | More than 0 to 60,000; 1–10,000 |
| `limits.probe.per-minute`, `.at-once` | 600, 50 | 600, 50 | The same |
| `limits.person.per-minute`, `.at-once` | 3,000, 500 | 600, 100 | The same |
| `limits.not-allowed.per-minute`, `.at-once` | 1, 10 | 1, 10 (not used) | The same |
| `limits.strangers-at-once` | 50 | 50 | 1–100 |
| `limits.person-at-once` | 50 | 50 | 1–100 |
| `limits.returns-at-once` | 8 (not used) | 8 | 1–50 |
| `limits.connections` | 1,000 | 1,000 | 1–4,096 |

With 200 threads the program starts only if twice `strangers-at-once`, a fifth of it, `returns-at-once` and `person-at-once` are together at most 180 ([why](request-limits.md#1-the-limits)). `strangers-at-once` is also the number of files at the same time, and a fifth of it that of the questions about the state.

`server.forward-headers-strategy` must stay `none`: with another value the program does not start, because anybody could then choose the address they count for.

**Commands.** `migrate` applies the migrations with a role of its own (`IDENTIVYR_PLATFORM_DB_URL`, `IDENTIVYR_MIGRATION_SECRETS_DIR`). `verify-ledger` checks the whole ledger, and with `--identivyr.verify-ledger.positions=FILE` compares it with the positions that the authority keeps. `idp-events-collect` copies into the ledger the changes made in Keycloak ([both](administrative-roles.md#3-check-it-periodically)). `projection-report`, `identity-report` and `access-report` read the database, answer in JSON and exit. So do the classes `InverseAccessReport` and `DirectoryMembershipReport`. [`owners-report`](reports.md#who-answers-for-what) does too, also as text; its options `identivyr.owners-report.format` and `.person` are arguments only. [`privileged-report`](reports.md#who-holds-a-privileged-access) reads the database and answers in JSON or text, with the options `identivyr.privileged-report.format`, `.source` and `.system`. [`credentials-report`](credentials-report.md) does too, with the options `identivyr.credentials-report.format`, `.source` and `.system`, listing credential metadata only. [`workloads-report`](kubernetes-workloads.md) does too, with the options `identivyr.workloads-report.format` and `.source`. [`trust-report`](enterprise-keycloak.md#6-the-trust-report) says whom the observed Keycloak realms trust, with the options `identivyr.trust-report.format` and `.source`. The document goes to standard output, or to the file named by `IDENTIVYR_PROJECTION_REPORT`, `IDENTIVYR_IDENTITY_REPORT`, `IDENTIVYR_ACCESS_REPORT`, `IDENTIVYR_OWNERS_REPORT`, `IDENTIVYR_PRIVILEGED_REPORT`, `IDENTIVYR_TRUST_REPORT`, `IDENTIVYR_CREDENTIALS_REPORT`, `IDENTIVYR_WORKLOADS_REPORT`, `IDENTIVYR_INVERSE_ACCESS_REPORT` or `IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT`. If it cannot be written whole, because the disk is full or the reader closed the pipe before it took the whole report, the exit status is 1: do not use what was written.

### Memory of the core

**Give the core a heap of at least 512 MiB** (`-Xmx512m`). Without `-Xmx`, Java takes a quarter of the memory of the machine or of the container: 512 MiB need 2 GiB there, and with 1 GiB the heap is only 256 MiB.

```bash
java -Xmx512m -XX:+ExitOnOutOfMemoryError -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar
```

With `-XX:+ExitOnOutOfMemoryError` a core that runs out of memory ends with status 3. Without it, it can go on in part: running, but without an answer to any request. Use the option only together with something that starts the core again, such as `--restart on-failure` of Docker. Requests under way at that moment fail, and if the memory is too small for the load, the core starts and ends again and again.

**512 MiB are for the default limits.** With them, two evaluations of the identities and a question about access at the same time were answered. For sources of the Large profile raise the limits and the heap together: [what to set](#large-sources).

This holds for the core as a service, not for its commands ([`governance-evaluate`](#memory-of-governance-evaluate) can need more), the authority or the executor. What was measured, and what was not: [load that was measured](architecture.md#load-that-was-measured).

### Memory of governance-evaluate

`governance-evaluate` is a process of its own: its heap comes on top of that of the core. Set it in its own command.

| What it evaluates | Heap |
| --- | --- |
| Complete collections, up to 8 pairs of incompatible groups (G07) and 8 groups entrusted to midPoint (G09) | 512 MiB; 1 GiB if the sources are close to the default limits |
| Complete collections, more pairs or groups, up to the maximum of 64 and 64 | 1 GiB (`-Xmx1g`) |
| Memberships that can be read only in part, up to 8 pairs and 8 groups | 1 GiB (`-Xmx1g`) |
| Memberships that can be read only in part, more pairs or groups | 2 GiB (`-Xmx2g`) |

With too little memory the command ends with status 1 and records nothing: the findings stay as the evaluation before left them. Give it more memory and start it again. Measured on 2026-12-30 with generated data on one machine with four processors: six kinds of source together, 7,500 people, 101,827 objects and more, one run for most sizes. With the most pairs and groups, 512 MiB ran out for complete collections, and 1 GiB for memberships read only in part. Not measured: limits above the defaults, and sources of the Large profile.

### Removal and verification

Off by default.

| Variable or setting | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_REMEDIATION_ENABLED` | `false` | proposals and their course. `true` or `false`, in any case: with another value, such as `off`, `0` or nothing, the core does not start |
| `IDENTIVYR_AUTHORITY_ENDPOINT` | `https://127.0.0.1:8444` | service port of the authority |
| `IDENTIVYR_AUTHORITY_IDENTITY` | `spiffe://identivyr.lab/approval-authority` | the only identity accepted there |
| `IDENTIVYR_AUTHORITY_CLIENT_KEYSTORE`, `_TRUSTSTORE` | none | PKCS#12: the core's **client** certificate, and the service CA |
| `IDENTIVYR_AUTHORITY_PAGE` | `http://approval.localhost:8083/approval` | link for people; `http` only on this machine |
| secrets `identivyr_authority_client_keystore_password`, `identivyr_authority_client_truststore_password` | none | files in the core's secrets directory |
| `identivyr.remediation.sources` | none | the clusters, below |
| `identivyr.remediation.verifier` | none | identity of the access verifier; needed if a source has `access-review: true` |
| `operation-lifetime` | 8 h | from 1 minute to 24 hours, and not above the authority's own limit |
| `clock-margin` | 10 s | from 0 to 5 minutes |
| `verification-timeout` | 24 h | from 1 minute to 7 days |
| `poll-interval` | 5 s | from 100 ms to 5 minutes |

```yaml
identivyr:
  remediation:
    enabled: true
    verifier: spiffe://identivyr.lab/access-verifier
    sources:
      - source: kubernetes-lab
        executor: spiffe://identivyr.lab/executor/kubernetes
        access-review: true
```

The core does not start with a partial or contradictory configuration. The service listener must be on, because the verifier uses it.

## Read plane

`discover` runs one full discovery of one connector and exits. `infra/admin-plane/periodic.py` can repeat it.

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_READ_PLANE_CONFIG` | None, required | Properties file without secrets |
| `IDENTIVYR_READ_PLANE_SECRETS_DIR` | `/run/secrets/identivyr-read-plane` | `service_keystore_password`, `service_truststore_password`, and the credential of the connector |

| Property | Default | Meaning |
| --- | --- | --- |
| `connector.instance`, `connector.type`, `connector.source` | Required | Must match the core's policy |
| `core.endpoint`, `core.identity` | Required | Address and service identity of the core |
| `tls.keystore`, `tls.truststore` | Required | PKCS#12 stores |
| `delivery.batch-size` | 500 | Records in a batch |
| `delivery.timeout` | 30 s (`PT30S`) | One request |
| `delivery.completion-timeout` | 10 min | Wait for the publication, at most 1 h |
| `discovery.timeout` | 10 min | Whole discovery |

| Type | Settings, with the prefix `connector.setting.` | Credential file |
| --- | --- | --- |
| `hr-csv` | `directory`, absolute | None |
| `kubernetes` | `api-server`, `ca-file`, `namespaces`; optional `cluster-uid`, `page-size` (100), `max-items` (20,000), `request-timeout` (15 s), `workloads` (false; true needs more rights, see [its guide](kubernetes-workloads.md)) | `kubernetes_token` |
| `postgresql` | `host`, `user`, `ca-file`, `databases`; optional `port` (5432), `schemas`, `system-identifier`, `max-objects` (50,000), `connect-timeout` (10 s), `statement-timeout` (60 s) | `postgresql_client.pem`, `postgresql_client.pk8` |
| `active-directory` | `host`, `user`, `ca-file`, `base-dns`; optional `port` (636), `domain-sid`, `max-objects` (50,000), `page-size` (200), `member-range` (1000), `max-lookups` (1000), `connect-timeout` (10 s), `timeout` (60 s), `collect-account-dates` (false) | `active_directory_password` |
| `keycloak` | `server`, `realm`, `client-id`, `ca-file`; optional `read-trusts`, `read-accounts` and `read-clients` (all off by default), `realm-identity`, `page-size` (200), `max-observations` (500,000), `max-requests` (20,000), `request-timeout` (30 s) ([guide](enterprise-keycloak.md)) | `keycloak_client_secret` |
| `midpoint` | `server`, `user`, `ca-file`, `directory-resource`; optional `instance-identity`, `page-size` (500), `max-observations` (500,000), `max-requests` (20,000), `request-timeout` (60 s) ([guide](midpoint.md)) | `midpoint_password` |

**Memory of the read plane.** It holds the whole collection until it is delivered. For a Kubernetes source of the Large profile (276,622 objects, 501,387 relationships) give it a heap of 768 MiB (`-Xmx768m`). With 512 MiB it ran out of memory before it delivered anything, and ended with status 1. Its run then stays open at the core, and a new collection of the same source is refused (status 5, `delivery.conflict`) until the core abandons the old run (`observation-ingest.abandon-open-runs-after`, 15 minutes). [Measurements](architecture.md#large-sources).

For a midPoint near `max-observations` (500,000) give it 512 MiB (`-Xmx512m`). Measured on 2026-12-30 with generated midPoints, one run each: with a heap of about 230 MiB, 15,000 people (76,004 objects, 180,503 relationships) were read and published in 148 s. With the same heap, 28,500 people ran out of memory, with status 1. With 512 MiB they were published in 277 s (143,504 objects, 342,503 relationships). At these two sizes what was published was not compared object by object with the midPoint; with 7,500 people it was, without differences. `governance-evaluate` leaves out a midPoint of that size: its default limit, `governance.midpoints.max-items`, is 300,000 objects and relationships together ([what happens then](midpoint.md)).

A property that is not in these two tables, or a setting of another connector type, stops the command with exit status 2 before the source or the core is contacted. The message gives the name, never the value. `cluster-uid`, `system-identifier`, `domain-sid`, `realm-identity` and `instance-identity` stop the discovery of a source that is not the expected one before its objects are read. They are optional: if one is left out, only the core makes this check, with the `source-identity` of its policy, when it receives the run.

| Exit status | Meaning |
| --- | --- |
| 0 | Complete and published |
| 2 | Wrong configuration |
| 3 | Partial and published. Nothing is concluded about what was not seen |
| 4 | The discovery failed |
| 5 | Delivery failed or refused: no publication is confirmed |
| 6 | The connector broke its contract: not published |
| 7 | The core received everything and has not decided yet |

### When a source refuses

| Source | Refusal of the moment, asked again | What the run says if it goes on |
| --- | --- | --- |
| `kubernetes` | 429, 5xx, no answer in time, no connection: 3 attempts for each request, after 0.25 and 0.5 s, or after the time that the server asks for in `Retry-After`. If that would pass `discovery.timeout`, the request fails at once | `kubernetes.throttled`, `kubernetes.server-error`, `kubernetes.timeout`, `kubernetes.unreachable` |
| `postgresql` | No free connection (53300), starting or stopping (57P03), nobody on the port: when a connection is opened | `postgresql.too-many-connections`, `postgresql.starting-or-stopping`, `postgresql.unavailable` |
| `active-directory` | Busy (51) or unavailable (52): the bind, each read, each page. Nobody on the port: the bind | `active-directory.busy`, `active-directory.service-unavailable`, `active-directory.unavailable` |
| `keycloak` | 429, 5xx, no answer in time, no connection: 3 attempts for each request, after 1 and 2 s, or after the time in `Retry-After`. Any of them that lasts stops the run | `keycloak.throttled`, `keycloak.server-error`, `keycloak.timeout`, `keycloak.unreachable` |
| `midpoint` | The same as `keycloak` | `midpoint.throttled`, `midpoint.server-error`, `midpoint.timeout`, `midpoint.unreachable` |
| `hr-csv` | None: it is a local file, without a limit of requests | |

- **PostgreSQL and Active Directory: at most 4 attempts, after 1, 4 and 9 seconds.** A wait that would pass `discovery.timeout` is not begun. An answer starts the count again; once all attempts are refused, nothing else in that run waits.
- **Asked once only:** a wrong credential, a denied permission, a server whose certificate is not trusted, another cluster or domain than the expected one. The health check in front of a discovery asks once too, so a wrong password reaches the directory twice for each `discover`: mind the lockout threshold.
- **Not asked again:** a PostgreSQL connection lost while reading, because its snapshot is gone, and a page of the directory refused after some of its entries. That part fails.
- **Whatever was not read is `FAILED`, never absent.**
- If nothing could be read, the run names no source. A core whose policy or binding expects one refuses it (exit status 5). If the policy pins the identity, the core also shows it as in conflict until the source is read again: nothing says that the source has changed. The cause is on the read plane, in the line `the source could not be read`.

## Approval authority

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_APPROVAL_SECRETS_DIR` | `/run/secrets/identivyr-approval` | one file per secret: `approval_app_db_password`, `database_certificate.pem` (the only certificate accepted from the database), `approval_oidc_client_secret` and, with the service port, `approval_channel_keystore_password` and `approval_channel_truststore_password` |
| `IDENTIVYR_APPROVAL_SIGNING_KEY_FILE` | `/run/secrets/identivyr-approval-signing/approval_signing_key.pem` | Ed25519 private key, PKCS#8 PEM, 0600 or 0400. Keep it outside the secrets directory |
| `IDENTIVYR_APPROVAL_SIGNING_KEY_ID` | `approval-1` | `kid` of the grants |
| `IDENTIVYR_APPROVAL_IDENTITY` | `spiffe://identivyr.lab/approval-authority` | issuer of the grants |
| `IDENTIVYR_APPROVAL_DB_HOST`, `_PORT` | `127.0.0.1`, `15433` | the authority's database |
| `IDENTIVYR_APPROVAL_DB_URL` | the same address | for `migrate` and `verify-ledger` |
| `IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR` | see `migrate` | directory of `approval_migrator_db_password` and `database_certificate.pem` |
| `IDENTIVYR_APPROVAL_AUTHORITY_PORT` | `8083` | port of the pages |
| `IDENTIVYR_APPROVAL_PUBLIC_ORIGIN` | `http://approval.localhost:8083` | the only origin of the pages. Never the console's host name |
| `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` | the lab's realm | identity provider |
| `IDENTIVYR_APPROVAL_CHANNEL_ENABLED` | `false` | the mutual-TLS port for the core and the executors |
| `IDENTIVYR_APPROVAL_CHANNEL_PORT`, `_ADDRESS` | `8444`, `127.0.0.1` | its address. `_LAB_NETWORK_BIND=true` allows one private IPv4 address |
| `IDENTIVYR_APPROVAL_CHANNEL_KEYSTORE`, `_TRUSTSTORE` | none | PKCS#12 stores |
| `IDENTIVYR_APPROVAL_CORE_IDENTITY` | `spiffe://identivyr.lab/core` | the only identity that may submit |

What may be granted is in the configuration file. Without targets, every operation is refused:

```yaml
identivyr:
  authority:
    targets:
      - source: kubernetes-lab          # name of the source system
        cluster-uid: <UID of the kube-system namespace>
        executor: spiffe://identivyr.lab/executor/kubernetes
    protected-namespaces: [identivyr-system]
    people:                             # who may request and approve: every account of each person, by user ID in Keycloak
      - [11111111-aaaa-4bbb-8ccc-222222222222, 55555555-aaaa-4bbb-8ccc-666666666666]
```

**A name that the authority does not know stops the start,** with the exceptions of the next paragraph. The authority does not start with a name that it does not know under `identivyr`, in a file, on the command line or in `SPRING_APPLICATION_JSON`, or under `IDENTIVYR_AUTHORITY_` in the environment: ignored, a protection would be missing without a word. The core's variables with that prefix are the exception (`_ENDPOINT`, `_PAGE`, `_CLIENT_KEYSTORE`, `_CLIENT_TRUSTSTORE`). As a variable the list is `IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES`, separated by commas, or the same name with `_0`, `_1` and so on, without a gap. Any other variable of the product with `PROTECT` in its name stops the start, for example `IDENTIVYR_APPROVAL_PROTECTED_NAMESPACES`. Nor does it start when `protected-namespaces` is empty or holds a text that cannot be a namespace, such as `Platform` or `platform*`. Leave the setting out if there is nothing to protect.

**What it cannot recognise.** A valid name that is not yours, such as `platfrom`, is accepted. Two mistakes are still ignored without a word: a list written outside `identivyr`, and a variable whose name does not begin with `IDENTIVYR`, such as `IDENTVYR_…`. Of the variables that begin with `IDENTIVYR` but not with `IDENTIVYR_AUTHORITY_`, only those with `PROTECT` in the name are refused. At the start the log says `Nothing is ever granted in the namespaces […]`: compare it with `kubectl get namespaces`.

**Who is a person.** The authority cannot find out who is behind an account, so `people` has to say it. An operation can be approved only if the requester's account and the approver's are declared under two different people. Otherwise the approval is refused with `undeclared_account` or `self_approval`, and an approval already given no longer yields a grant. An undeclared approver can still reject. **Without `people` nothing can be approved.** An account belongs to one person only. The setting `same-person` no longer exists: the authority does not start while it is still there.

To find the user ID: Keycloak administration console, Users, the user, field ID. A wrong declaration is the limit that remains: whoever writes this file should not hold either role.

`max-operation-lifetime` (24 h), `approval-validity` (1 h), `grant-lifetime` (60 s), `max-attempts` (3) and `max-open-operations` (100) can be changed within fixed limits. The authority does not start with a value outside them. A draft counts among the open operations until it expires, and for at least an hour.

The page lists all the operations that are approved, being executed or waiting for an approval, then the drafts that nobody confirmed, then the last 100 past operations on which a person decided something. A draft that expires unconfirmed is no longer listed.

A binding whose name, or whose role or ServiceAccount name, is not printable ASCII is refused at submission (`invalid`): correct it by hand.

## Executor

```
java -jar executor-app-*-exec.jar migrate                 # ledger migrations, with the migration role
java -jar executor-app-*-exec.jar execute                 # one pass
java -jar executor-app-*-exec.jar abandon <operation-id>  # a person takes over an UNKNOWN attempt
```

| Variable | Content |
| --- | --- |
| `IDENTIVYR_EXECUTOR_CONFIG` | Properties file without secrets; every property is described in `ExecutorConfiguration` |
| `IDENTIVYR_EXECUTOR_SECRETS_DIR` | One file each: `service_keystore_password`, `service_truststore_password`, `kubernetes_token`, `executor_db_password`, `database_certificate.pem` |
| `IDENTIVYR_EXECUTOR_DB_URL`, `IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR` | For `migrate` only; the files are `executor_migrator_db_password` and `database_certificate.pem` |

The main settings:

| Setting | Property |
| --- | --- |
| Authority: address, identity, CA | `authority.endpoint` (https origin), `authority.identity`, `tls.truststore` (PKCS#12) |
| The executor's certificate | `tls.keystore` (PKCS#12), `executor.identity` |
| The pinned grant key | `authority.key.<key identifier>`: PEM file, Ed25519 public key |
| API server and its CA | `kubernetes.api-server` (https origin; its certificate must cover the host used), `kubernetes.ca-file` (PEM) |
| Covered namespaces | `kubernetes.namespaces`, separated by commas |
| Where IDENTIVYR runs, if not in `identivyr*` | `kubernetes.protected-namespaces` (optional) |
| Database | `ledger.url` |
| Waits | `kubernetes.timeout`, `authority.timeout`, `executor.quiet-period` (from 1 s to 10 min; the last not below the first) |
| Attempts and halt | `executor.max-attempts`, `executor.halt-file` |

A property that the executor does not know, or one written twice, is a wrong configuration: ignored, it would protect nothing. The executor reads protected namespaces in its file only. A variable that begins with `IDENTIVYR_` and has `PROTECT` in the name stops it, unless it is one of the authority's (`IDENTIVYR_AUTHORITY_…`); **any other variable is ignored without a word,** for example `KUBERNETES_PROTECTED_NAMESPACES`. A protected namespace that cannot be a name, such as `Platform` or `platform*`, is refused too. **A valid name that is not yours, such as `platfrom`, cannot be recognised:** compare the list with `kubectl get namespaces`.

| Exit status of `execute` | Meaning |
| --- | --- |
| 0 | Nothing left to do or to report |
| 2 | Wrong configuration; nobody was contacted |
| 3 | An attempt is still unknown: run it again after the quiet period |
| 4 | The authority is unavailable, or refused a report, or sent something that does not verify |
| 5 | The ledger is unavailable, or another executor is active |
| 6 | The local halt is in force |

**If it stays at 3.** Look at the binding on the cluster. If it cannot be observed any more, `abandon` the operation. The authority keeps `UNKNOWN`: revoke the approval there. The operation is never attempted again.

**To halt:** create the file named by `executor.halt-file`. To resume, remove it.

## Access verifier

```bash
IDENTIVYR_VERIFIER_CONFIG=/path/verifier.properties \
IDENTIVYR_VERIFIER_SECRETS_DIR=/path/secrets \
  java -jar backend/apps/access-verifier-app/target/access-verifier-app-*-exec.jar
```

One pass, then it ends. Run it after an operation has been executed, or on a schedule.

| Exit | Meaning |
| --- | --- |
| 0 | Everything there was to ask was asked and delivered |
| 1 | Something was left for the next pass; one line for each says why |
| 2 | Wrong configuration |
| 3 | The core did not answer |

| Setting | Default | Meaning |
| --- | --- | --- |
| `core.endpoint`, `core.identity` | required | service port and identity of the core |
| `tls.keystore`, `tls.truststore` | required | the verifier's certificate, and the service CA |
| `cluster.<source>.uid` | required | UID of `kube-system` in that cluster, declared by the operator |
| `cluster.<source>.api-server`, `.ca-file` | required | where to ask, and the cluster's CA |
| `verifier.attempts`, `verifier.pause`, `verifier.timeout` | 5, `PT2S`, `PT10S` | how often a "yes" is asked again, how long between, and the limit of one request |

Secrets, one file each: `service_keystore_password`, `service_truststore_password`, `kubernetes_token_<source>`.

In the cluster it needs exactly this, and nothing else:

```yaml
rules:
  - apiGroups: [authorization.k8s.io]
    resources: [subjectaccessreviews]
    verbs: [create]
```

## Large sources

What to set for sources of the Large profile:

| Setting | Large | Default |
| --- | --- | --- |
| Heap of the core | 1.5 GiB (`-Xmx1536m`); 512 MiB if nobody evaluates the identities there | 512 MiB, the least |
| Heap of the read plane, for this cluster | 768 MiB | – |
| `identivyr.access.loading.max-items` | 1,000,000 | 100,000 |
| `identivyr.identity.bounds.max-anchors` | 60,000 | 20,000 |
| `identivyr.identity.bounds.max-principals`, `.max-claims` | 400,000 | 100,000 |
| `identivyr.identity.bounds.max-result-entries` | 2,000,000 | 250,000 |
| `identivyr.identity.bounds.max-objects-scanned`, `.max-relationships-scanned` | 1,000,000 | 200,000 |

Large is the profile of 275,440 objects in one Kubernetes cluster and 50,000 employees; [what was measured](architecture.md#large-sources). These are the values of the measurement, and not the smallest that would do. **A higher limit without the memory is worse than a refusal:** with 1 GiB some requests ended with an error. An evaluation of the identities may take 30 s (`identity.api.max-evaluation-time`), and a question may wait 30 s for its turn (`access.api.max-wait`). With several people asking at Large both are close.
