# Watching a running installation

- **It needs** Linux and Python 3.11 or later. `jstat`, from a JDK, for the Java memory. Docker only for the containers.

## 1. What it does

`watch.py PLAN` looks at the services, the databases, the sources, the commands and the disks at an interval, compares what it sees with written limits, and says when something is wrong and when it is well again. It only reads, and it sends nothing: delivery belongs to the installation (§5).

Every check has one of three states. `ok` and `problem` are what they say. **`unobserved` is never `ok`:** it has a reason, closes no alert, and opens an alert of its own, `not-observed`, unless another check already says why.

| File in `work` | What it holds |
| --- | --- |
| `status.json` | The last round: outcome, open alerts, every check with its value, limit and reason, and what the plan does not watch. `next_by` says until when it counts: two intervals, twice the time that the round took, and a minute |
| `alerts.jsonl` | One line when an alert opens and one when it closes, with value, limit, why it matters and what to do. The same lines go to standard output |

| Exit status of `--once` and `--status` | Meaning |
| --- | --- |
| 0 | Everything in the plan was observed, and is well |
| 1 | There is a problem |
| 3 | No problem, but something was not observed |
| 2 | The plan is not valid, or another copy is running |
| 4 | There is no outcome, it is too old, or it could not be written: **nobody is watching** |

## 2. The plan

`watch.py --help` lists the keys. Every key is required; `null` or an empty list leaves something out, and every answer repeats it under `not_watched`.

```json
{
  "schema": "idv-watch/1",
  "interval_seconds": 30,
  "work": "/var/lib/identivyr/watch",
  "services": [
    {"name": "core", "kind": "core", "port": 8080, "ca_file": null, "metrics_port": 9464, "database_port": 15432, "pool": 5},
    {"name": "authority", "kind": "authority", "port": 8083, "ca_file": null, "metrics_port": 9465, "database_port": 15433, "pool": 5},
    {"name": "keycloak", "kind": "keycloak", "port": 8180, "ca_file": "/etc/identivyr/identity_provider_ca.pem", "metrics_port": null, "database_port": null, "pool": null}
  ],
  "databases": [
    {"name": "core-db", "port": 15432}, {"name": "authority-db", "port": 15433}, {"name": "executor-db", "port": 15434}
  ],
  "periodic": "/etc/identivyr/periodic.json",
  "commands": [
    {"name": "executor", "log": "/var/log/identivyr/executor.log", "max_age_seconds": 900, "run_seconds": 600},
    {"name": "verifier", "log": "/var/log/identivyr/verifier.log", "max_age_seconds": 900, "run_seconds": 600}
  ],
  "disks": ["/", "/var/lib/docker"],
  "jstat": "/usr/lib/jvm/temurin-25/bin/jstat",
  "docker": null,
  "containers": [],
  "limits": {}
}
```

- **Keycloak** speaks only TLS 1.3 ([its channel](channels.md#3-keycloak)). `ca_file` is a copy of the certificate authority that the core accepts from it (`IDENTIVYR_IDENTITY_PROVIDER_CA_FILE`), and is not a secret. The certificate must be for `localhost`, as in the laboratory: a Keycloak whose certificate has only another name is said to be down here, even where the core accepts it. A certificate that does not verify is `service-down`, with the reason `tls-failed`. A file that cannot be read is `unobserved`, with `ca-file-not-readable`.
- **Metrics** are off in the services as delivered. Start each with its own `IDENTIVYR_METRICS_PORT`.
- **Commands.** Each says how it ended on its standard error. Collect it in a file, one for each command: `… execute 2>> executor.log`.
- **Sources** are read from the journal of `periodic.py`. Without `periodic.py` nobody watches them here.
- **Which user.** The connections, the processor and the memory of another user's process cannot be read, and are then `unobserved`. If the core and the authority have two users, only root sees both. The journal of `periodic.py` can be read by its own user only, and the logs of the commands must be readable too.
- **The first round** has nothing to compare with: processor, Java memory and publications are `unobserved`, with the reason `first-measure`, and so after a restart of a service. The first `--once` can therefore answer 3 when all is well.

## 3. Alerts

"3 rounds" means bad rounds in a row, and such an alert closes after 2 good ones. "At once" means that one bad round opens it and one good round closes it. Where a row says something else, the row counts. A name in `code` is a limit that the plan can change, within bounds that `watch.py` checks.

| Alert | Opens when | Limit |
| --- | --- | --- |
| `service-down` | No answer within 10 s, or not the right one | 3 rounds |
| `service-not-ready` | Up, but readiness is not `UP` | 3 rounds |
| `service-slow` | Its health check takes longer than the limit; closes under half of it | `slow_milliseconds` 2000, 3 rounds |
| `database-down` | The port does not answer, or offers no TLS | 3 rounds |
| `source-failing` | The last two discoveries failed or have no known outcome | at once |
| `source-partial` | The last two that gave something were partial | at once |
| `source-old` | The last complete discovery is older than the limit, or there never was one for as long | `age_intervals` 3, times the interval of `periodic.py` or its last cycle, whichever is longer; at once |
| `collection-stuck` | A cycle has said nothing for longer than its commands may take | twice `timeout_seconds`, plus `settle_seconds`, plus 120 s; at once |
| `collection-stopped` | No cycle began when it was due | 120 s late; at once |
| `publication-stuck` | Runs wait to be published and none is concluded | `publication_seconds` 900, and 3 rounds; closes at once |
| `evaluation-failing`, `evaluation-old` | As for the sources | as for the sources |
| `evaluation-incomplete` | The last two evaluations that were recorded left a source out, because it exceeds a limit ([limits](using-governance-and-remediation.md#a-source-that-exceeds-a-limit)) | at once |
| `command-failing` | The last run did not exit with 0, or left no event after `run_seconds`. Executor 3 and 5, and any interrupted run: twice. Verifier 1: three times | at once |
| `command-old` | No run for longer than `max_age_seconds` | at once |
| `corrections-halted` | The authority lets no correction be carried out | at once |
| `heap-limit-low` | The most memory Java may use is under the declared minimum | `heap_mib` 512, at once |
| `memory-pressure` | Java stops the service for more of the time than the limit; closes 5 points lower | `collector_percent` 35, 3 rounds |
| `memory-high` | Machine, service or container over the limit; closes 5 points lower | `memory_percent` 90, 3 rounds |
| `cpu-high` | A service or container over the limit of what it may use; closes 10 points lower | `cpu_percent` 90 for `cpu_seconds` 900, and 3 rounds |
| `disk-low` | Under either limit, or few files left; closes a fifth higher | `disk_percent` 10, `disk_gib` 5, `inode_percent` 5, 2 rounds |
| `connections-high` | More connections to the database than `pool`, or none while the service says it is ready | 3 rounds |
| `container-not-healthy` | It does not run, or its own check fails | 3 rounds |
| `not-observed` | Something in the plan could not be observed | 3 rounds |

An alert that is open stays open when this program is started again, and is not said twice. After a pause longer than three intervals and a minute between two rounds, the rounds in a row are counted from the beginning. The time that a round takes is no pause.

Things are asked one after the other, and one that is silent takes up to 10 s for each question. When much is silent a round takes minutes, and the alerts come after that many rounds.

## 4. Why these limits

Measured on 2026-12-27 with four processors, Java 25 and G1. The core held Medium (27,560 objects, 49,980 relationships, 5,000 employees) and was asked about access by eight accounts and two evaluations of the identities, without a pause. The watch made a round every 15 seconds. One run for each row.

| Heap | Share of the time stopped to free memory: highest, highest held for 3 rounds | Health check, after the first round | What was said |
| --- | --- | --- | --- |
| 512 MiB | 13.3%, 11.5% | up to 27 ms | **nothing** |
| 320 MiB | 29.3%, 23.5% | up to 126 ms | `heap-limit-low` |
| 256 MiB | 88.4%, 46.3% | up to 196 ms | `heap-limit-low`, `memory-pressure`. The load then stopped, and it closed |
| 192 MiB | 29.3%, 24.0% | up to 121 ms, then no answer | `heap-limit-low`, then `service-down`. **`memory-pressure` did not open** |
| 192 MiB, an earlier run | not comparable, 77.2% | up to 1,108 ms, then no answer | `heap-limit-low`, `memory-pressure` 22 s before the first check without an answer, then `service-down` |

The earlier run measured the share with a small error in the time, corrected since. Its highest value was over 100% and is left out.

- **`collector_percent` 35** lies between 320 MiB, which holds, and 256 MiB, which does not. **It is no sure warning:** with 192 MiB the core once stopped answering within one round, before the share was high for three. The alert that always came first is `heap-limit-low`. In an earlier measure two evaluations of the identities alone, with 512 MiB, reached 27.6% in one window of 30 s and 20.7% in three.
- **`slow_milliseconds` 2000** is far above what a healthy core needs, even under load. The core with 192 MiB stopped answering before it was slow for three rounds, both times.
- **`heap_mib` 512** is the declared minimum of the core.
- **`publication_seconds` 900.** Before its correction the slowest publication measured at Large took 15 minutes; after it, less than 4. A queue is no problem by itself: the alert needs that no run is published or rejected meanwhile. An attempt that failed does not count as concluded, because the core tries it again.
- **`disk_gib` 5.** Ten collections at Large take about 4.5 GiB.
- The other limits are choices, not measures.

**Cost.** Three services, three databases, two containers, two disks and two sources every 15 seconds: 0.3% of one processor for the program, 2.9% for `jstat` and `docker`, 30 MiB of memory. The services of this measure only answered; the databases were real. In the logs of PostgreSQL it leaves no line.

## 5. Starting it, and being told

`periodic.py` and `watch.py` are two programs, so that one can say that the other stopped. A systemd unit restarts the watch:

```ini
[Service]
User=identivyr
ExecStart=/usr/bin/python3 /opt/identivyr/infra/admin-plane/watch.py /etc/identivyr/watch.json
Restart=always
```

With cron, use `--once` and set `interval_seconds` to how often cron starts it: the rounds in a row are counted against that.

**Somebody else must watch the watch.** Run `watch.py PLAN --status` from the tool that sends your messages, and treat 4 as a problem. That tool must run as the user of the watch, or as root: `status.json` can be read by its owner only, and anybody else always gets 4. If the machine is off, only something outside it can tell.

## 6. Security

- Only 127.0.0.1 is asked, without a proxy and without following a redirect. The plan has ports, not addresses.
- No credential is used. The databases are asked for TLS only: no name is said and nobody is authenticated.
- The environment and the arguments of the processes are never read. An alert holds codes, numbers and names from the plan, never text from an answer or a log.
- Every answer has a limit of size, and of time as a whole.
- **Docker is optional.** Whoever may use it is in practice an administrator of the machine: leave it `null` unless the user of the watch already may.

Risks to know, not accepted by anybody yet:

1. Whoever reads `work` learns when discoveries fail and corrections are halted. The files can be read by their owner only.
2. Whoever can write the journal of `periodic.py` or the log of a command can make something look well.
3. Another program on the same machine that takes the port of a stopped service, and answers like it, looks like the service.

## 7. Limits

1. **The age of a source comes from the journal of `periodic.py`, not from the core.** A discovery started another way is not seen. An outcome recorded as `settled` renews nothing, because it can be a refusal.
2. Health and coverage of a source, as the core judges them, are in the console and the API. They need the sign-in of a person, so they are not here.
3. A command that is killed before it writes anything leaves no trace: only `command-old` finds it.
4. The limits of a control group are read with cgroup v2 only; that was tried with made-up files, not on a machine that has it. With v1 a service is compared with the whole machine.
5. Without `jstat` nobody watches the Java memory. It cannot read a service started with `-XX:-UsePerfData`. **A Java service in a container** cannot be read from outside: its connections, processor and memory stay `not-observed` for good. List its container under `containers`, and expect that alert.
6. One collection that always fails, while others are published, does not open `publication-stuck`: the outcome of its source says it.
7. Of Keycloak it is only known whether it answers.
8. `alerts.jsonl` and the logs of the commands are not rotated here. `status.json` has one round: there is no history of the measures.
9. If the disk of `work` is full, the alerts still go to standard output and are written once there is space. `--status` answers 4.
10. When much falls silent at once, the first round that is much longer than the one before can make `--status` answer 4 until it ends.
11. Eight sources at Medium together were tried with made-up metrics only.
