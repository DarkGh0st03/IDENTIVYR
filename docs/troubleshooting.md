# Troubleshooting

Look for the message first. Every script stops at the first problem and says which one. Running a command again does no damage, with these exceptions:

- `reset` and `teardown` delete the lab's data;
- `renew-keycloak` deletes the accounts that sign in and keeps the data;
- `kubernetes-discover`, `postgresql-discover` and `active-directory-discover` succeed only once on the same data: see [Reading a source again](#reading-a-source-again).

## Installation

| Message or symptom | Cause | Do |
| --- | --- | --- |
| `jar not found`, or `0 runnable jars of …` | The build was not done, or not for all five programs | Step 3 of [Install from zero](getting-started.md) |
| `… has SHA-256 …, not the pinned …` | Another version of kind or kubectl is in use | Step 2, and check `IDV_KIND` and `IDV_KUBECTL` in this shell |
| `UnsupportedClassVersionError` | An older Java | Set `JAVA_HOME` to JDK 25 and put its `bin` first on `PATH` |
| `permission denied` on the Docker socket | Your user may not use Docker | Add the user to the `docker` group and sign in again |
| `port is already allocated`, or `address already in use` | Something else uses the port, often a second lab | Stop it. Two labs cannot share the default ports |
| `could not build the PostgreSQL image` | No access to the packages of Alpine or of Go, or Docker does not answer. The lines above it do not say which: `docker build infra/postgresql-image` shows the whole output, with the host that did not answer | Correct the network or start Docker, then `up` again |
| `the image … is missing, or Docker does not answer` | The image was removed, or Docker stopped, between the build and the check of the host. It says nothing about FIPS | `docker info`, then `up` again |
| `container host in FIPS mode`, or `FIPS mode … not determined` | Docker's host is in FIPS mode, or its kernel does not say | Use another host. There is no option to skip the check |
| The cluster does not start: after more than a minute, `connection refused` on port 6443. A warning about cgroups may be far above it | A host with cgroup v1 (`stat -fc %T /sys/fs/cgroup` does not answer `cgroup2fs`), or without the needed capability | `export IDV_K8S_KIND_CONFIG=kind-config-restricted-host.yaml`, then `teardown` and `bootstrap` of the Kubernetes lab |
| A program stops at the start, and its log names `database_certificate.pem` or the certificate of the database | The lab was created before the databases had certificates, or the certificates were replaced | `admin-plane.sh bootstrap`, `up`, then `python3 infra/admin-plane/maintenance.py database-tls`. No data is lost. Then start the program again |
| PostgreSQL or Active Directory discovery cannot reach the core | On Linux a container cannot reach the host's loopback address | `export IDV_LAB_INGEST_BIND=gateway` |
| `a core already answers on port 18080` | An interrupted command left its core running | Find it with `ps aux \| grep core-app` and stop it |
| `OutOfMemoryError` in the log of the core, or a core that is running and does not answer | Its heap is below 512 MiB, or its sources are larger than what was measured | Start it again with [more memory](configuration.md#memory-of-the-core) |
| Certificates expired after 30 days | The lab's service certificates are short-lived | Delete `infra/admin-plane/.secrets/service-pki/`, run `service-pki`, then `demo.py stop` and `start` |

## Sign-in

| Message or symptom | Cause | Do |
| --- | --- | --- |
| The temporary password is refused | It was already changed at the first sign-in | Use the new one. If it is lost, stop the authority (`demo.py stop`), then `admin-plane.sh renew-keycloak`. It creates the three accounts again with temporary passwords and keeps the lab's data. It is refused while a correction waits for an approval. Then read "New identifiers" below |
| The browser warns about the certificate of `https://localhost:8180` | It does not know the lab's certificate authority | [Add it](channels.md#4-the-browser); do not pass the warning |
| Nobody can sign in, and the log says `The identity provider is not trusted: …` | The certificate at Keycloak's address is not the right one. Another program may be there | The [table of the reasons](channels.md#3-keycloak). Halting and revoking go on working |
| `up` says that the database of Keycloak has no TLS | The lab is older than the encrypted channels | [Upgrade](channels.md#5-upgrade) |
| `server.address (IDENTIVYR_BIND_ADDRESS) must be an address of this computer only` | The programs no longer listen on other addresses without TLS | [Why, and what to do](channels.md#2-what-stays-without-tls-and-why-it-stays-on-one-computer) |
| "Too many requests arrived together", or status 429 with `request-limit` | A script or another program of this computer asks too often. Nothing was done | Try again after the seconds that the answer says; [which limits there are](request-limits.md). Signing in, halting and revoking go on working |
| "This request was not carried out. Of your session, one that halts or revokes is running" | The button was pressed again before the first answer | Look whether the first one worked, then try again |
| The one-time code is refused | A code works once, or the clock of the phone or of the host is wrong | Wait for the next code; check the clocks |
| Keycloak refuses the authority's sign-in | The lab was created before the authority existed | Stop the authority (`demo.py stop`), then `admin-plane.sh bootstrap` and `renew-keycloak`. All three people enrol again; the lab's data stay. Then read "New identifiers" below |
| `identivyr.authority.same-person no longer exists`, and the authority does not start | Its configuration is of an older version | [Declare the people](using-governance-and-remediation.md#4-decide) under `identivyr.authority.people` and remove `same-person`. The demonstration does it by itself at `start` |
| `unknown setting identivyr.…`, or `identivyr.authority.protected-namespaces must list names of namespaces`, and the authority does not start | A name is misspelt or in the wrong place, or a text cannot be a namespace | Correct it: the [settings](configuration.md#approval-authority). Then check in the log which namespaces are protected |
| `identivyr.remediation.enabled (IDENTIVYR_REMEDIATION_ENABLED) must be true or false`, and the core does not start | The setting has another value, such as `off`, or is empty | Write `true` or `false`, or remove the setting: then the corrections are off |
| `execute: configuration error: unknown configuration property …`, or `… is written twice` | The same, for the executor | The [properties](configuration.md#executor) of the executor |
| `… is not declared as a person's in the authority's configuration`, at an approval | The account of who asked, or of who approves, is not declared | The same. If the accounts were made again, see below |
| `idv-approver` cannot use the console | It has no role there, on purpose | Sign in to the console as `idv-admin` |
| The approval pages do not open at `localhost:8083` | They answer on their own host name only | `http://approval.localhost:8083/approval`. If your browser does not resolve it, add `127.0.0.1 approval.localhost` to the hosts file |
| No **Audit** in the menu, or a 403 there | The audit record is for the role `platform-auditor` | Sign in as `idv-auditor`. [Roles](administrative-roles.md) |
| `secret 'initial_auditor_password' missing` | The laboratory is from before the three roles | `admin-plane.sh bootstrap`: it keeps the other secrets |
| Signed in to the approval pages as the wrong person | Two people share one browser session | Use two browser profiles |

**New identifiers.** After `renew-keycloak` every account has a new user ID. **Before** you start the authority again, add each new ID in its configuration (`identivyr.authority.people`) to the person who already has the old one, and keep the old one. Never write it as another person: that person could then approve their own request. More in [Upgrade from M1.5](hardening.md#10-upgrade-from-m15). In the demonstration, `demo.py start` declares the accounts that exist at that moment.

## Demonstration

| Message or symptom | Cause | Do |
| --- | --- | --- |
| `port 4200 is in use, and the console does not answer there` | Another program uses the address | Stop that program, then run the case again |
| The script prints `STAND-IN`, but you want to use the console | The console was not ready when the case reached step 3. It cannot start now: the script uses its address | Stop the script with Ctrl+C, start the console, open `http://localhost:4200/`, then run the case again |
| The script waits at step 3, and the console shows a failure | The page says why. If it asks for a newer sign-in, sign in again and propose again | The script goes on when the core has recorded the proposal |
| `the sign-in ended with 'access_denied'` | The sign-in was cancelled at Keycloak. Nothing was proposed | Run the case again |
| `the core refused the proposal: 403` | The sign-in is older than 5 minutes, or the account is not `idv-admin` | Run the case again and sign in as `idv-admin` |
| `the access verifier ended with status …` | See [Governance, approval and removal](using-governance-and-remediation.md#6-verify) | The log is `.lab-data/<project>/demo/verifier.log` |
| `port 8080 of the core is in use` | The demonstration is already started, or another core is running | `demo.py stop`, or stop the other program |
| `the core and the authority are not running` | `start` was not run, or the machine restarted | `demo.py stop`, then `start` |
| `no service certificates` | Step 4 is not complete | `admin-plane.sh service-pki` |
| `the operation is REJECTED`, `WITHDRAWN` or `EXPIRED` | A person decided so, or nobody decided in time | Nothing was deleted. Run the case again |
| `… was still there, from a case that did not end` | The last run was interrupted | Nothing: the script deleted it and goes on |
| `the executor ended with status …` | See the table of exit statuses in [Governance, approval and removal](using-governance-and-remediation.md#5-remove) | The log is `.lab-data/<project>/demo/executor.log` |
| `a discovery failed` | The log says why, in `.lab-data/<project>/demo/read-plane-*.log` | See the next table |

## Discovery

| Exit status of the read plane | Meaning | Do |
| --- | --- | --- |
| 2 | Wrong configuration | Read the message |
| 3 | Partial, and published. Nothing is concluded about what was not seen | The log says what could not be read |
| 4 | The discovery failed | See below |
| 5 | The delivery failed or was refused | Is the core running? See "The run was rejected" below |
| 6 | The connector broke its contract; not published | Report it: this is a defect. Up to v1.0.1, with Active Directory, look first for [a group that is a member of itself](lab/active-directory-lab.md#troubleshooting) |
| 7 | Delivered, and the core has not said yet whether it is published | Wait. Do not evaluate until it is published |

- **401 from the cluster.** The token lasts 10 minutes. `kubernetes-lab.sh token` makes a new one.
- **The run was rejected.** The core's configuration does not allow what the read plane sent: another namespace, another kind of object.
- **`source-identity-changed` in the core's log.** A source is bound to the cluster, database server or domain that was read first. If the lab's target was created again, it is another one, and the core refuses it. `postgresql-discover` and `active-directory-discover` do this on purpose at their end. See [Reading a source again](#reading-a-source-again).
- **A finding does not close after a correction.** Read the source again, completely, then evaluate. A failed or partial reading never closes a finding.

### Reading a source again

The commands `…-discover` read the source several times, change the laboratory in between, and check each result. Some of these checks hold only on data that they have not yet changed.

| Command | Again on the same data | The message |
| --- | --- | --- |
| `discover`, `identity-discover` | Succeeds. `identity-discover` no longer does after `active-directory-discover` | |
| `kubernetes-discover` | Ends with an error. **What it read is correct and published**: the check that follows expects a cluster that it had not changed yet | `objects were not all observed again by run …` |
| `postgresql-discover` | Refused: at its end it created one of the databases again | `PostgreSQL discovery failed (exit 5)`, and `source-identity-changed` in the log |
| `active-directory-discover` | Refused: at its end it created the domain again | `Active Directory discovery failed (exit 5)`, and the same in the log |

**If the command already succeeded once, there is nothing to do.** Its data are there, and the demonstration works also after a second `kubernetes-discover` that failed. The demonstration reads the cluster by itself.

**To start again from the beginning,** for example after a command that was interrupted, use this order. It deletes the lab's data, findings and decisions included, and all three people enrol again:

```bash
infra/demo/demo.py stop                                 # if the demonstration was started
infra/postgresql-lab/postgresql-lab.sh teardown         # only if you use PostgreSQL: before the reset
infra/admin-plane/admin-plane.sh reset
infra/admin-plane/admin-plane.sh executor-db
infra/postgresql-lab/postgresql-lab.sh bootstrap        # only if you use PostgreSQL
```

Then run the readings that you need, in the order of [Install from zero](getting-started.md), or `demo.py start`. For PostgreSQL the `reset` alone is not enough: its server stays as the last reading left it. If `postgresql-discover` still fails, repeat the whole order, and do not read between its steps. The cluster and the domain can stay.

## Where the logs are

| Component | Log |
| --- | --- |
| Demonstration: core, authority, read plane, executor, verifier | `.lab-data/<project>/demo/*.log` |
| Keycloak and the databases | `docker compose -p identivyr-admin -f infra/admin-plane/compose.yaml logs` |

The logs are meant to hold no secret. Before you share one, read it anyway: it has names and identifiers of the lab.
