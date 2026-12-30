# Kubernetes workloads: who runs as each service account, and what it cites

A setting of the Kubernetes connector, off by default, a command of the core, `workloads-report`, and an optional part of the declarations, `resources`. Nothing here writes to a cluster.

The RBAC objects say what a service account may do. They do not say whether anything runs as it, or which Secrets those programs depend on. With this the connector also lists the workloads of the configured namespaces, and the report puts them beside their account.

**Read section 7 before you turn it on.** The right to list pods shows whoever has the discovery token any secret that somebody wrote in clear text in a pod's specification. This risk is described there and **has not been accepted**.

## 1. Turn it on

In this order. Until step 4 nothing changes.

1. **Update the core.** A boundary may now have 640 entries instead of 512. A core at 512 refuses a larger one with the message `a boundary exceeds 512 entries` in its log, and the read plane ends with exit status 5, `delivery.rejected`; nothing is published and what was stored stays as it was.
2. **Allow the new types in the core**, in the grant of the namespace partitions: object types `k8s.workload`, `k8s.workload-reference`; relationship types `k8s.runs-as`, `k8s.cites`. While they are missing, a collection with the setting on is refused whole.
3. **Update the read plane, then give the discovery identity the rights** in each configured namespace. They are a ClusterRole of their own, so that whoever does not want them does not apply it, and taking them away touches nothing else:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: identivyr-discovery-workloads
rules:
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
    verbs: [list]
  - apiGroups: [batch]
    resources: [jobs, cronjobs]
    verbs: [list]
  - apiGroups: [""]
    resources: [pods]
    verbs: [list]
---
# One for each configured namespace. Never a ClusterRoleBinding: it would open every namespace.
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: identivyr-discovery-workloads
  namespace: app
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: identivyr-discovery-workloads}
subjects:
  - {kind: ServiceAccount, name: identivyr-discovery, namespace: identivyr-system}
```

4. **Turn on the setting:** `connector.setting.workloads=true`. Only `true` and `false` are accepted; missing means `false`.

**To turn it off**, set `false`, then delete the RoleBindings. The history stays: the report goes on showing the workloads that were seen, with their old date, and says `workloads-not-asked` for each namespace. **To go back to the older release**, turn the setting off first: its core reads what is stored, also a collection of 608 entries, but takes no new one above 512, and its read plane does not know the setting.

With the setting off a collection is the same as before this function, observation by observation.

## 2. What is read, and what is kept

Lists only, seven for each namespace: Pods, ReplicaSets, Jobs, Deployments, StatefulSets, DaemonSets, CronJobs. Each page is reduced as it arrives; the rest of the answer is dropped. Never read: Secrets, ConfigMaps, claims, logs.

| Type | Kept |
| --- | --- |
| `k8s.workload` | kind, namespace, name, creation time, service account (and whether it was left out, so `default`), `automount`, whether a token volume is mounted and for whom, whether a path of the node is mounted, idle, finished, whether something below it still runs, the kind of its controller, whether a pod cites more than it does, whether a pod has a token that it does not tell, whether a citation could not be read |
| `k8s.workload-reference` | kind, namespace and name of the cited object, the ways it is cited, whether every one is optional |
| `k8s.runs-as` | from a workload to its service account |
| `k8s.cites` | from a workload to a reference |

**Never kept:** the value or the name of a variable, a key of a Secret, a command, an argument, an image, a path, a label, an annotation, a probe. An error keeps a code and a UID, never the text.

**Ways to cite.** Secret: `env`, `env-from`, `volume`, `projected-volume`, `image-pull`, `volume-credential` (the credential of a storage driver). ConfigMap: `env`, `env-from`, `volume`, `projected-volume`. PersistentVolumeClaim: `volume`. PersistentVolumeClaimTemplate: `claim-template`, `ephemeral-volume`. Init and ephemeral containers count too.

**Pods.** A pod changes its name at each restart, so one is left out when the controller above it was read and runs as the same account. The pairs that count are the ones Kubernetes makes: Pod with ReplicaSet, StatefulSet, DaemonSet or Job; ReplicaSet with Deployment; Job with CronJob. A pod is listed by itself when:

- it has no controller, or one that is not read, such as an Argo Rollout;
- it still runs as another account than its controller asks for now;
- its reference to a controller is not one of those pairs, or names nothing that was read.

**Earlier revisions of a Deployment.** A ReplicaSet of a Deployment is listed only if its account is another one. Of these only the account is read, not what they cite; the line says `citations_incomplete`.

**If something cannot be read,** only the workload entries are affected, and the RBAC part stays complete:

| Case | Entries of that namespace |
| --- | --- |
| One of the seven rights is missing | `PARTIAL`, `kubernetes.forbidden`. Pods whose controller could not be read are counted under `kubernetes.controllers-not-read` and not listed |
| All of them are missing | `FAILED` |
| A cited name is not valid (the API server accepts some in volumes) | The workload stays, that citation is lost: citations `PARTIAL`, `citations_incomplete` |
| More than 200 citations in one workload | None of them is kept, with the same sign |
| The time is over, the token expired, or the cluster changed meanwhile | `PARTIAL` or `FAILED` |

## 3. The command

```
IDENTIVYR_GOVERNANCE_DECLARATIONS=declarations.json \
  java -jar core-app.jar workloads-report --spring.config.additional-location=file:core.yml \
  [--identivyr.workloads-report.format=json|text] \
  [--identivyr.workloads-report.source=<key>]
```

It reads the last collections with the configuration and the database role of the core, and writes nothing in the database. The report goes to standard output, or to the file named by `IDENTIVYR_WORKLOADS_REPORT`; an existing file is replaced. The declarations are optional; present but invalid, the command refuses.

| Exit status | Meaning |
| --- | --- |
| 0 | Written, **even when nothing was read**: `missing` says so |
| 3 | Refused, no report, the code on standard error: `option-not-valid`, `declarations <reason>`, `unknown-or-not-a-source-with-resources`, `too-many-rows-use-source-to-narrow` (over 50,000 lines), `too-many-items-use-source-to-narrow`, `too-many-coverage-entries` (over 10,000, all sources together), `time-limit` (the reading took longer than `identivyr.access.loading.max-duration`, 60 s) |
| 1 | Failed: do not use what may have been written |

## 4. The report (`workloads-report/1`)

| Field | Content |
| --- | --- |
| `limits` | What the report cannot say |
| `sources` | Each Kubernetes and PostgreSQL source. For each namespace how the accounts, the workloads and the citations were read, and `workloads_not_seen_again`: workloads that the last collection did not find |
| `missing` | What was not read, **before** the lists |
| `service_accounts` | Each account: its conclusion, its workloads, the workloads that cite a Secret the account lists (they may use its token), and what it `depends_on` |
| `resources` | Each resource with its nature, its declared classes and who cites it |
| `resource_counts` | How many resources of each type |
| `declared_resources_not_matched` | Resources of the declarations that no line shows, and why |

**Readings:** `whole`, `whole-but-old`, `in-part`, `not-read`, `never-read`, `not-asked`. Only `whole` allows a conclusion from an absence.

**Conclusions on an account:**

| Conclusion | Meaning |
| --- | --- |
| `workloads-observed` | At least one workload that runs, or is asked to run, used it **in the last collection that read them**. Look at its `observed_at` and at `missing`: after the setting was turned off this can be old |
| `only-not-running` | Workloads name it, all of them are at zero replicas, suspended or finished, and nothing below them was seen running |
| `none-observed` | The workloads of the namespace were read whole and recently, and none names it |
| `not-determinable` | None was seen, and the reading does not allow to say more |

**`none-observed` is not "unused".** The token of an account also works outside the cluster, and a pod that starts and ends between two collections is not seen. Do not delete an account on this alone.

**The same holds for a resource.** `no-observed-workload-cites-it` does not mean that a Secret is not used: an Ingress, an operator, or a program that asks the API server for it does not cite it in a pod. Do not delete it on this alone.

**Reasons in `declared_resources_not_matched`:**

| Reason | Meaning |
| --- | --- |
| `source-not-read` | The report has nothing of that source |
| `not-among-what-was-read` | A namespace, a database, a schema or a relation that the last collection did not show |
| `no-observed-workload-cites-it` | The citations of the namespace were read whole and recently, and none names it |
| `citations-not-read-whole-and-recently` | They were not: nothing can be said |
| `a-pod-cites-more-than-its-workload` | In that namespace a pod cites something that its workload does not: it may be this |
| `a-replica-set-of-a-deployment-is-not-read-further` | In that namespace there is one whose citations are not read |

**State of a workload:** `running`, `still-running`, `idle` (zero replicas or suspended), `finished`, `kept-revision` (a ReplicaSet at zero that names a Deployment). A Deployment is `running` when it is asked to run, whether or not its pods start. `still-running` is a workload that asks for nothing now, or has finished, while a Job or a pod below it has not: suspending a CronJob does not stop the Jobs it started, and pods take time to end. It counts as a use of the account.

**Token:** `mounted`; `not-mounted`; `custom-audience` (mounted for somebody else than the API server); `not-determinable`. Of a pod it is what the pod really mounts. Of a template it is what a pod made now would get, from the template and then from the account: a change of the account's `automountServiceAccountToken` changes the templates at once, and the pods only when they are made again. **`a_pod_still_mounts_the_token`** says that a pod that has not finished still has a token for the API server, although the line does not say `mounted`: after you take the token away from a template or an account, make its pods again, collect, and check that this is gone **and** that the workloads of the namespace were read `whole`: what was not read is not said.

## 5. Nature and class of a resource

**The nature comes from the type alone:** `credential-or-secret` (Secret), `configuration` (ConfigMap), `stored-data` (claims), `namespace`, `database`, `database-schema`, `database-relation`. A ConfigMap that holds a password is still `configuration`.

**The class is what you declare**, and nobody verifies it. A name never decides it. In the declarations:

```json
"resources": [
  {"source": "k8s-prod", "type": "Secret", "namespace": "app", "name": "db", "classes": ["critical", "personal-data"]},
  {"source": "k8s-prod", "type": "k8s.namespace", "name": "app", "classes": ["critical"]},
  {"source": "pg-prod", "type": "pg.relation", "database": "sales", "schema": "public", "name": "customers", "classes": ["personal-data"]}
]
```

| Type | Where it is |
| --- | --- |
| `Secret`, `ConfigMap`, `PersistentVolumeClaim`, `PersistentVolumeClaimTemplate` | `namespace` |
| `k8s.namespace`, `pg.database` | nothing more |
| `pg.schema` | `database` |
| `pg.relation` | `database`, `schema` |

`source` is a cluster or a database server that the same file already names. Classes: `critical`, `personal-data`, `ordinary`; `ordinary` stands alone. Without a line a resource is `not-declared`, not `ordinary`. The relations of a database are counted, and listed only if declared.

**Adding `resources` changes the digest of the declarations.** No rule reads it and no finding changes, but the first evaluation after it cannot be compared with the one before, as after any change to the file. An older core refuses a file with this key: update the core first.

## 6. Size

Seven more lists for each namespace, with the same page size and item limit as the others. A connector takes at most 40 namespaces: with workloads 608 entries of the 640 allowed. Measures of the laboratory are in section 8.

- A collection with workloads stores one row for each workload, one for each different object it cites, and one for each link. Pods made again by a controller that is read leave no object behind.
- **Pods of a controller that is not read are kept one by one**, and the history never deletes: each new pod adds one object, and one for each thing it cites. With 60 such pods citing three things each, every round of restarts added 240 objects. Leave such namespaces out, or the setting off.
- **Large pods:** one page of a list may have 8 MiB. If it has more, that list is not read, the entries of the namespace are `PARTIAL` and the problem is `kubernetes.io-error`. Then make `page-size` smaller. With the default, 100, the pods of a page may have about 80 KB each on average: 200 pods of 100 KB fail with pages of 500 and of 100, and are read with pages of 50, with 256 MiB of heap.
- The new lists are read last and have at most half of the time that is left, so that they cannot take it from the RBAC part.
- **Neither a question about access to the cluster nor `governance-evaluate` reads the new entries,** so they do not count towards their limits. The check after a remediation reads everything of the cluster: there they count towards `identivyr.access.loading.max-items` (100,000 objects and relationships together), also those that the last collection no longer found, because the history never deletes. Beyond it that check concludes nothing. Before you turn the setting on, count the objects and relationships of the cluster in `projection-report`. **Turning the setting off does not bring the number down:** the only way back is a higher limit, with the memory that the core then needs. This comes from reading the code; it was not tried.

## 7. Risk, not accepted: the discovery token can read the specifications of the pods

Kubernetes has no right to list pods without their specification. Many specifications hold passwords or tokens in clear text, in a variable, an argument or an annotation. The connector drops them, but **whoever steals the discovery token can list the same pods and read them all**. Without this function that token cannot read any secret.

What limits it: the setting and the rights are off until somebody gives them; only the configured namespaces; only `list`; the token lasts 10 minutes in the laboratory. What does not: the audit log of the cluster shows the reads, not that they were not ours.

Before turning it on, look for clear-text secrets in those namespaces, move them into Secrets, and leave out the namespaces where you cannot.

Also new: whoever reads the report sees which workloads use which Secret, by name. That is a map for an attacker, not the contents.

## 8. How it was tried

- **Against two real API servers**, Kubernetes 1.36.8 and 1.37.0 ([workloads_differential.py](../infra/kubernetes-workloads-lab/workloads_differential.py)): 120 generated samples, 3,338 objects, 2,176 listed workloads (108 stopped ones with something below that still runs, 35 with a pod that keeps a token taken away), 5,412 citations, 1,114 tokens compared with the volumes that the server itself gives a pod made from the same template. Real connector, real store, real report, compared both ways with a separate reading of `kubectl get -o json`: no difference. The program first asks the server for its schema and stops if a field that names a Secret, a ConfigMap or a claim is not known.
- **With the real core, read plane and database** ([workloads_lab.py](../infra/kubernetes-workloads-lab/workloads_lab.py)): 20 namespaces, 2,040 workloads and 6,120 pods beside the RBAC of the Medium profile, on Kubernetes 1.36.8.
  - *Upgrade:* release before this one, then the new core with the old read plane, then both new with the setting off: the same observations, the same coverage, no new version of any object.
  - *Cost:*

    | Collection | Time | Rows | Growth of the database |
    | --- | --- | --- | --- |
    | Setting off | 33–34 s | 78,826 | 60–91 MB |
    | Setting on | 36–40 s (the first 48 s) | 95,146 | 67–80 MB (the first 91 MB) |

    Read plane with 512 MiB of heap. The report took 2.7 s and wrote 2.1 MB. One workstation, not a service level.
  - *Restarts:* all 6,120 pods made again 20 times, a collection after each: no object left behind.
  - *Rights:* each of the seven removed alone, then all together: the RBAC part complete and the same each time, no workload entry complete, and no account said to have nothing.
  - *Secrets:* a recognisable value in 21 places of the specifications, looked for in the whole database (1.96 GB of dump), in the logs of the core, in the output of the read plane and in the report: not found. In each place a value that had to be there was found first.
  - *Limit:* 608 entries refused by the core at 512, taken by the new one; 41 namespaces refused before anything is read. Back to the older release afterwards: it reads the state and publishes.
- **113 deliberate faults** in the connector, the reader, the command and the declarations (`tools/mutation/kubernetes_workloads_connector.py`, `kubernetes_workloads_access.py`, `workloads_report.py`, `declared_resources.py`): all noticed.
- **What no laboratory here has:** pods that really run. The API servers have no scheduler and no node; the pods, their controllers' references and their phases are written by the programs. Clusters of other vendors were not tried.
