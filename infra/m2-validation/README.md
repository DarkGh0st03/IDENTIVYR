# M2-13: one campaign for the three domains

`campaign.sh` runs the comparison of each domain of M2 with its own system, on one commit, and `m2_report.py` puts the results into one report. Laboratory only: disposable targets, synthetic data. No build and no CI runs it.

```
infra/m2-validation/campaign.sh kubernetes OUT v1.37.0
infra/m2-validation/campaign.sh kubernetes OUT v1.36.8
infra/m2-validation/campaign.sh kubernetes-potential OUT v1.37.0
infra/m2-validation/campaign.sh postgresql OUT
infra/m2-validation/campaign.sh postgresql-potential OUT
infra/m2-validation/campaign.sh postgresql-rows OUT
infra/m2-validation/campaign.sh active-directory OUT          # tries the faults of its domain too
python3 -I infra/m2-validation/faults.py run kubernetes OUT
python3 -I infra/m2-validation/faults.py run kubernetes-potential OUT
python3 -I infra/m2-validation/faults.py run postgresql OUT
python3 -I infra/m2-validation/faults.py run postgresql-potential OUT
python3 -I infra/m2-validation/faults.py run postgresql-rows OUT
infra/m2-validation/campaign.sh report OUT
```

The answers of the access API with their additional step (M2-11-b) are checked apart, and are not in that report:

```
IDV_M2_K8S_SAMPLES=60 IDV_M2_K8S_EVERY=1 infra/m2-validation/campaign.sh kubernetes OUT v1.37.0     # many questions beside the direct evaluator
infra/m2-validation/campaign.sh kubernetes-forward OUT v1.37.0                                      # the steps beside the server
infra/m2-validation/campaign.sh postgresql-forward OUT                                              # both
python3 -I infra/m2-validation/faults.py run kubernetes-forward OUT
python3 -I infra/m2-validation/faults.py run postgresql-forward OUT
```

They put the question to the domain of the API and not over HTTP. Two campaigns beside each other need values of `IDV_M2_K8S_PORT` that are 100 apart. Results: [`results/forward.json`](results/forward.json).

For gate 5, run a campaign again into another directory and copy its `kubernetes-*.json`, `postgresql*.json` or `active-directory-*.json` to `OUT/repeat-*.json`.

[`results/`](results/report.md) has the report of the final run, the numbers as JSON, the measured latency, and `raw.tar.xz` with what each comparison left. Its commit is in the report; the [architecture overview](../../docs/architecture.md#comparison-campaigns) sums it up.

## All measurements with one command

[`experiments.py`](experiments.py) starts these campaigns, the faults, the repetitions of gate 5 and the other measurements of v1.0 one after the other, keeps the raw results of each and writes one report: [how to make the results again](../../docs/reproducing-results.md).

## Who answers

| | Kubernetes | PostgreSQL | Active Directory |
| --- | --- | --- | --- |
| Target | kube-apiserver and etcd, no nodes | servers 16, 17, 18, 19 | Samba domain controller. **Not Windows** |
| Made from the seed | RBAC objects and questions, 1,000 samples | clusters and questions, 50 on each server | accounts, groups and memberships, once |
| The target's own answer | SubjectAccessReview, and real requests where it judges only the literal name | `has_*_privilege`, and the statements themselves | stored memberships and `tokenGroups` |
| Whole way (connector, store, projection, loader) | one sample of 50 | 15 samples of each server; the connector in all | every answer, in seven states of the directory |

## What the report counts

- A question that no request of the target can make is counted apart. It is no agreement.
- An answer is CONFIRMED, DENIED, POTENTIAL or UNKNOWN. Every share is a share of **all** answers.
- UNKNOWN is counted by reason and by partition. For Kubernetes and PostgreSQL the partition is that of what is asked for, for Active Directory that of the entry that is missing, where the reason names one.
- The threshold of 50,000 counts, for Kubernetes, only questions about what is wholly known, as in M2-5. Each campaign has to reach it by itself. For PostgreSQL it is a threshold for the questions about privileges; those about rows (M2-7) are a campaign of their own, whose number is declared.
- A result whose numbers do not add up is refused, and a gate without evidence is not met.
- Potential access of Kubernetes (M2-10) is a campaign of its own. Every step is a real request; without nodes a pod is only admitted (dry run) and does not run. The evaluator gets what is read back from the server and not what the connector delivers, and nothing is withheld from it, so an UNKNOWN counts as wrong.
- Potential access of PostgreSQL (M2-10) too: every `SET ROLE` and every grant to itself is really made by every role, and rolled back. The real connector delivers the facts, and they do not go through the store.
- A question about rows is one login and one statement. A statement that fails for everybody, such as writing to a sequence, is counted with the questions that no request can make. A layer that is wrong under a right answer is a wrong answer too.
- In Active Directory the inverse questions of M2-9 are compared for two groups in every state. They are not in the numbers: one that disagrees stops the campaign.
- The digests are over names and never over ids, because every new target gives new ids.

## Limits

A target made by a generator shows what the generator can make. Samba is not Windows. PostgreSQL 18 and 19 are not told apart in the projection. The size Large is not measured here.

`experiments.py run OUT --set scale` is another set: one operation after the other at Small, Medium and Large. [What it gave](../../docs/architecture.md#large-sources). It changes nothing of the measurements of v1.0.
