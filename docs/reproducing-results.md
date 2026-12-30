# How to make the results again

One command starts every measurement of v1.0, keeps the raw results and writes one report from them: [`experiments.py`](../infra/m2-validation/experiments.py). It starts the scripts that exist and changes nothing of what they measure. Laboratory only: the targets are disposable and the data are generated.

## 1. The command

```
export JAVA_HOME=<JDK 25>
infra/m2-validation/experiments.py list
infra/m2-validation/experiments.py run OUT --scale reduced
infra/m2-validation/experiments.py run OUT
infra/m2-validation/experiments.py report OUT
```

- `list` says what is measured, with which parameters at each scale, and what is left out and why.
- `run` makes the measurements one after the other and then writes the report. Started again, it makes only what is missing, failed, changed, or from other code, another machine or other versions. `--only NAME,NAME` chooses some.
- `report` writes `OUT/results.json` and `OUT/report.md` again. The same files give the same report.
- `OUT` has to be outside the repository or ignored by git, otherwise the results would change the code that is measured.

It needs Linux, Docker, JDK 25 and the network for the images, the libraries and the Kubernetes programs. Nothing else should run on the machine: the report says how busy it was before each measurement. Do not edit the working tree meanwhile: a measurement during which the code changed is a failed one. `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` and `_JAVA_OPTIONS` must not set the heap; their other `-X` options are recorded.

If it is interrupted, it asks the scripts to stop and waits up to two minutes. If it is killed (`kill -9`), the measurement goes on alone, and a new run is refused until it has ended.

The PostgreSQL servers of the campaigns may stay, always after the faults: `infra/postgresql-lab/privileges/privileges.sh down` removes them.

## 2. What is measured

| Measurements | Script | Results of v1.0 |
| --- | --- | --- |
| Campaigns against Kubernetes, PostgreSQL and Active Directory (Samba), each made twice, and the faults put in on purpose | [`campaign.sh`](../infra/m2-validation/campaign.sh), [`faults.py`](../infra/m2-validation/faults.py) | [Comparison campaigns](architecture.md#comparison-campaigns) |
| The additional step in the answers of the access API: beside the direct evaluator, beside the servers, and with faults | the same two, `kubernetes-forward` and `postgresql-forward` | [Comparison campaigns](architecture.md#comparison-campaigns) |
| One question about access over HTTP | `AccessLatencyIT` | Not published apart |
| Projection, publication, identities, forward and inverse questions | the `*PerformanceIT` of the core | Not published apart |
| Several Medium sources together while people ask | [`SustainedLoadIT`](../infra/m2-validation/load/SustainedLoadIT.java) | [Load that was measured](architecture.md#load-that-was-measured) |

Left out, with the reason in the report too: a first measurement of one reference computer, whose script is not in this repository; the [security tests of the removal](security/remediation-tests.md), which are a gate and no measurement; `volume.py`, which needs a cluster (Kind, or on Linux the API server of `apiserver-lab.sh`); and tests whose optional timings leave no result.

## 3. What it keeps

`OUT/NAME/N` is attempt number N of a measurement:

- `run.json`: commit and exact content of the working tree, machine, versions, seed, parameters, command, start, end, exit code, and the SHA-256 of every file left;
- `raw/` and `log.txt`: what the measurement left.

Nothing is deleted there. An attempt that failed stays and is counted.

## 4. When a result counts

The exit code is 0, and the report says "Complete", only if **every** measurement of the list succeeded. The report starts with "NOT COMPLETE" and the reasons when:

- a measurement failed, was interrupted, was not made, or left no readable result;
- a file is not as the measurement left it;
- the results are from different commits, trees, scales, machines or versions;
- the working tree had changes that are in no commit;
- a gate of the campaigns (M2-13 in the report) is not met. At the reduced scale two things are allowed: the threshold of 50,000 answers is not reached, and faults are not tried.

The SHA-256 shows a file that changed by mistake. Who changes a result and its record together is not noticed.

## 5. Reduced scale

`--scale reduced` makes every measurement in a small form, to show that the command and the laboratories work. **Its numbers are not the results of v1.0**, and the report says so at its beginning. Active Directory is then tried without its faults, and of the other faults one for each domain.

On a machine in the cloud with 4 processors and 16 GB the reduced scale takes about 45 minutes. The full scale takes hours: each fault is a small campaign of its own, and the load of eight sources alone takes about 20 minutes.

## 6. Limits

- The times are of one machine and are not service levels. Compare only results of the same machine.
- The published numbers were made with the same scripts one by one, on earlier commits, and not with this command, except the [load](architecture.md#load-that-was-measured), which has both. On 24 December 2026 the command made all 34 measurements on the version before the last security correction, and the report said "Complete". Seven of them were made again on the source of this version. A new run gives new numbers for a new commit.
- `SustainedLoadIT` is the program of the [load that was measured](architecture.md#load-that-was-measured), cleaned up so that it can be kept here. It has the same sources, clients, limits and pauses. New: it ends with an error if a run is lost, if the stored data differ, or if an answer is neither the one from before a publication nor the one from after it.
