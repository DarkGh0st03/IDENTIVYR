# Configuration

Variables, properties and exit statuses of the programs in this source tree.

No secret is ever a configuration value: each is a file, one for each secret, in a directory that only its process reads. Defaults are for a single-user laboratory. They are neither service levels nor a production profile.

A property such as `identivyr.projection.max-page-size` can be given in an additional Spring configuration file, on the command line, or as an environment variable (`IDENTIVYR_PROJECTION_MAXPAGESIZE`). A value outside its limits stops the program at start.

## Core

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_BIND_ADDRESS` | `127.0.0.1` | Address of the administration port |
| `IDENTIVYR_CORE_PORT` | `8080` | Its port |
| `IDENTIVYR_CORE_SECRETS_DIR` | `/run/secrets/identivyr-core` | `identivyr_app_db_password`, `database_certificate.pem` (the only certificate accepted from the database); with ingest, also `identivyr_ingest_keystore_password` and `identivyr_ingest_truststore_password` |
| `IDENTIVYR_PLATFORM_DB_HOST`, `IDENTIVYR_PLATFORM_DB_PORT` | `127.0.0.1`, `15432` | Platform database |
| `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` | `http://localhost:8180/realms/identivyr-admin` | Issuer of the tokens. Plain HTTP on loopback only |
| `IDENTIVYR_ADMIN_OIDC_JWK_SET_URI`, `IDENTIVYR_ADMIN_OIDC_USERINFO_URI` | Derived from the issuer | Signing keys; check of a live session |
| `IDENTIVYR_CONSOLE_DIRECTORY` | None | A production build of the console, served at this port ([guide](hardening.md#5-the-console-in-production-form)) |
| `IDENTIVYR_METRICS_PORT` | None | Port of the metrics, on 127.0.0.1. Also for the authority ([guide](hardening.md#7-logs-and-metrics)) |
| `IDENTIVYR_GOVERNANCE_DECLARATIONS` | None | File of the declarations, for the command `governance-evaluate` only |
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
| `projection.freshness.connector-types.<type>` | HR 1 day, Kubernetes 1 h, PostgreSQL 6 h, Active Directory 6 h | 1 min–30 days |
| `projection.freshness.sources.<source>` | None | 1 min–30 days. The most specific wins: source, type, default |
| `projection.max-page-size` | 500 | 1–1000 |
| `projection.max-runs-per-source` | 200 | 1–1000 |
| `identity.authoritative-source`, `identity.laboratory`, `identity.rules` | None | Without them, accounts are classified and never associated with a person |
| `identity.api.max-evaluation-time` | 30 s | |
| `identity.api.max-concurrent-evaluations` | 2 | 1–16 |
| `identity.api.max-listing-entries` | 5000 | from 1 |
| `access.api.max-waiting` | 8 | 0–50. Questions about access that wait for their turn, one for each account. 0: refused at once |
| `access.api.max-wait` | 30 s | 100 ms–1 min |
| `access.loading.max-items` | 100,000 | 1–1,000,000. The objects and relationships that one question about access or one evaluation of the rules reads, all its sources together. Beyond it a question is refused, and an evaluation [leaves out the largest sources and says so](using-governance-and-remediation.md#a-source-that-exceeds-a-limit) |
| `access.loading.max-duration` | 60 s | 1 s–10 min. For one question, and in an evaluation for each source |
| `identity.bounds.max-objects-scanned`, `identity.bounds.max-relationships-scanned` | 200,000 | from 1. What one correlation reads. In an evaluation of the rules, each directory with the people |

**Commands.** `migrate` applies the migrations with a role of its own (`IDENTIVYR_PLATFORM_DB_URL`, `IDENTIVYR_MIGRATION_SECRETS_DIR`). `verify-ledger` checks the whole ledger. `projection-report`, `identity-report` and `access-report` read the database, answer in JSON and exit. So do the classes `InverseAccessReport` and `DirectoryMembershipReport`. **Write the report to a file,** named in `IDENTIVYR_PROJECTION_REPORT`, `IDENTIVYR_IDENTITY_REPORT`, `IDENTIVYR_ACCESS_REPORT`, `IDENTIVYR_INVERSE_ACCESS_REPORT` or `IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT`: if the write fails, the exit status is 1, and the file that is left must not be used. On standard output, a full disk or a closed pipe is not noticed: the report can be incomplete although the exit status is 0.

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
| `kubernetes` | `api-server`, `ca-file`, `namespaces`; optional `cluster-uid`, `page-size` (100), `max-items` (20,000), `request-timeout` (15 s) | `kubernetes_token` |
| `postgresql` | `host`, `user`, `ca-file`, `databases`; optional `port` (5432), `schemas`, `system-identifier`, `max-objects` (50,000), `connect-timeout` (10 s), `statement-timeout` (60 s) | `postgresql_client.pem`, `postgresql_client.pk8` |
| `active-directory` | `host`, `user`, `ca-file`, `base-dns`; optional `port` (636), `domain-sid`, `max-objects` (50,000), `page-size` (200), `member-range` (1000), `max-lookups` (1000), `connect-timeout` (10 s), `timeout` (60 s) | `active_directory_password` |

A property that is not in these two tables, or a setting of another connector type, stops the command with exit status 2 before the source or the core is contacted. The message gives the name, never the value. `cluster-uid`, `system-identifier` and `domain-sid` stop the discovery of a source that is not the expected one before its objects are read. They are optional: if one is left out, only the core makes this check, with the `source-identity` of its policy, when it receives the run.

| Exit status | Meaning |
| --- | --- |
| 0 | Complete and published |
| 2 | Wrong configuration |
| 3 | Partial and published. Nothing is concluded about what was not seen |
| 4 | The discovery failed |
| 5 | Delivery failed or refused: no publication is confirmed |
| 6 | The connector broke its contract: not published |
| 7 | The core received everything and has not decided yet |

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
