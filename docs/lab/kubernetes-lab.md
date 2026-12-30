# Kubernetes lab (M1.2)

A dedicated, disposable Kind cluster that is the target of the read plane's `kubernetes` connector. Design record: ADR-039 (see [design records](../architecture.md#design-records)).

## What it is, and what it never touches

| Item | Value |
| --- | --- |
| Cluster | Kind cluster `identivyr`, one control-plane node `identivyr-control-plane` |
| Context and kubeconfig | `kind-identivyr`, in `infra/kubernetes-lab/.secrets/admin/kubeconfig` (git-ignored). Every `kubectl` call names both explicitly |
| Docker network | `identivyr-kind` (removed at teardown if no other container uses it) |
| Exposure | API server published on `127.0.0.1:<random port>` only; the node publishes nothing else and is attached to `identivyr-kind` only (checked by `exposure` after bootstrap). Outbound traffic through Docker's NAT remains possible. The node is a privileged container, as Kind requires |
| Image vulnerabilities | Scanned in CI with full reports; gate report-only for this lab image's approved digest only (Project Owner decision, `infra/admin-plane/lab-image-gate.json`); a new digest needs a reassessment: [assessment](../security/kind-node-image.md) |
| Resources | Node container limited to 2 GiB and 2 CPUs (`IDV_K8S_NODE_MEMORY`, `IDV_K8S_NODE_CPUS`); about 625 MiB in use after the full discovery run on the reference host |
| Data | Synthetic only: fixtures generated from the synthetic organization of the lab project (`.lab-data/<project>/synthetic-org`) |

**Never read or changed:** the user's default kubeconfig (`~/.kube/config`), its current context, and any other Kind cluster (for example another project's `kind-*` cluster). No other container, network or volume is touched; the admin-plane Compose project is handled by `admin-plane.sh` as before.

## Pinned tools

`infra/kubernetes-lab/versions.env` pins kind v0.33.0 and kubectl v1.37.3 by SHA-256 (Linux and Windows amd64, from the published checksum files) and the node image `kindest/node:v1.37.0` by digest, with provenance. `kubernetes-lab.sh tools` checks both binaries before anything else runs. On a workstation, pass the pinned binaries explicitly; unpinned `kind` or `kubectl` on `PATH` are refused by the checksum check:

```
export IDV_KIND=~/.toolchains/kind-v0.33.0/kind.exe
export IDV_KUBECTL=~/.toolchains/kubectl-v1.37.3/kubectl.exe
```

CI downloads the same versions and checks the same SHA-256 values.

## Commands

All commands use the lab project of the admin plane (`IDV_LAB_PROJECT`, default `identivyr-admin`; use another name such as `identivyr-m03-check` to keep a separate lab).

| Command | Does |
| --- | --- |
| `infra/kubernetes-lab/kubernetes-lab.sh tools` | Verify kind and kubectl against their pinned SHA-256 |
| `… bootstrap` | Create the cluster with the pinned node image, the dedicated network and kubeconfig; bound memory and CPU; check exposure |
| `… fixtures` | `generate.py export-kubernetes` from the lab dataset, then apply the fixtures. The **evaluation manifest** goes to `.lab-data/<project>/kubernetes/evaluation` and is never given to discovery |
| `… identity` | Create the discovery identity (below) |
| `… token` | Mint a 10-minute token for the discovery identity into the read plane's credential directory (`kubernetes_token`, mode 0600) and write the connector's non-secret settings (API server, cluster CA, namespaces, cluster UID) |
| `… denials` | With a discovery token, check 20 operations the API server must refuse (403) and 5 SelfSubjectAccessReview answers that must be "no" (below) |
| `… executor-identity` / `executor-token` / `executor-denials` | M4-B: create the executor's identity (below); mint its 10-minute token and target settings into `.secrets/executor`; check that the API server refuses it everything else |
| `… recreate <ns> <name>` | Delete and recreate a service account under the same name (a new UID); `kubernetes-discover` then checks that every link of the old UID is `ENDPOINT_NOT_OBSERVED` and the new UID's namespace link is newly resolved in `source_relationship_applicability` |
| `… facts` / `status` / `exposure` | API server URL and cluster UID; node and resource use; published ports and networks |
| `… teardown` | Delete the cluster, the network if unused, `infra/kubernetes-lab/.secrets`, `.lab-data/<project>/kubernetes` and the read plane's `kubernetes_token`. Nothing else |
| `python3 -I infra/kubernetes-lab/volume.py --profile small\|medium` | Complete discoveries at volume, with a Compose project of its own, each compared with what the cluster returns. It adds namespaces `vol-*` to the cluster: use a new cluster, and tear it down afterwards. Run locally, not in CI |

End to end, through the admin plane (which runs the core and the read plane jars):

```
infra/admin-plane/admin-plane.sh kubernetes-lifecycle   # bootstrap, up, migrate, seed, kind bootstrap, kubernetes-discover, teardown
infra/admin-plane/admin-plane.sh kubernetes-discover    # on a running lab: fixtures, identity, denials, four runs, comparison, refusal
```

## Credentials

| Credential | Holder | Never reaches |
| --- | --- | --- |
| Cluster admin kubeconfig (Kind's, the lab's **provisioning identity**) | `infra/kubernetes-lab/.secrets/admin` | The read plane, the core, any log |
| Discovery token (TokenRequest, 10 minutes, default audience) | The read plane's credential directory, by file reference (`kubernetes_token`); removed after the run | The core, any setting, any log |
| Probe kubeconfig for `denials` | `infra/kubernetes-lab/.secrets/discovery-probe`, removed when the check ends | Anything else |
| Evaluation manifest (ground truth) | `.lab-data/<project>/kubernetes/evaluation` | The connector (it reads only the cluster) |

The read plane holds no kubeconfig and cannot mint its own tokens (no TokenRequest permission). The core holds no target credential: its policy names the cluster's UID and the partitions, never a credential.

## Discovery identity

Service account `identivyr-system/identivyr-discovery` (automount off):

| Grant | Scope |
| --- | --- |
| `get` `namespaces` | resourceNames `kube-system` and the covered namespaces only (ClusterRole `identivyr-discovery-cluster`) |
| `list` `clusterroles`, `clusterrolebindings` | Cluster (same ClusterRole) |
| `list` `serviceaccounts`, `roles`, `rolebindings` | Each covered namespace, through a RoleBinding `identivyr-discovery` to the ClusterRole `identivyr-discovery-namespace` |

Nothing else: no cluster-admin, wildcard, write, workload access, RBAC modification, `bind`, `escalate`, impersonation, TokenRequest, `pods/exec`, `pods/portforward`, and no access to Secrets of any kind. Metadata-only requests are not relied on: Secrets are simply not readable. Privileges are not expanded to improve coverage: a read the identity cannot do is a failed coverage entry.

With `IDV_LAB_WORKLOADS=1` the lab also gives it `list` on the workloads of the covered namespaces, through the separate ClusterRole `identivyr-discovery-workloads`, and turns on the connector's setting ([guide](../kubernetes-workloads.md)). It is off by default. `workloads-rbac NAMESPACES` prints that role and its bindings.

### Target-side denial checks (`denials`)

A control read (list service accounts in a covered namespace) must succeed first, so that a refusal is known to come from authorization and not from the network or the client. Then each of these must be **403 Forbidden from the API server** (a connection failure, time-out or 401 fails the check instead):

- Secrets: get the canary Secret; list; watch; list in all namespaces.
- Writes: create a ConfigMap; create a Deployment.
- Workloads: list Pods (with `IDV_LAB_WORKLOADS=1`: in all namespaces and in `idv-outside`; and the seven kinds may be listed but not got, watched, changed or deleted); `pods/exec`; `pods/portforward`.
- RBAC: delete a RoleBinding; create a Role; create a ClusterRoleBinding to cluster-admin.
- Identity: impersonate `system:admin`; mint a token (TokenRequest).
- Scope: list ServiceAccounts and Roles in `idv-outside`; get namespace `idv-outside`; list Roles in all namespaces; list Namespaces; get (not list) a ServiceAccount.

And the API server's own answer (SelfSubjectAccessReview) must be "no" for `escalate roles`, `bind clusterroles`, `impersonate users`, `create serviceaccounts/token` and `* *`.

## Executor identity (M4-B)

Service account `identivyr-system/identivyr-executor` (automount off), apart from the discovery's (ADR-053):

| Grant | Scope |
| --- | --- |
| `get`, `delete` `rolebindings` | Each covered namespace, through a RoleBinding `identivyr-executor` to the ClusterRole `identivyr-executor-namespace` |
| `get` `namespaces` | resourceName `kube-system` only |

The admission policy `identivyr-executor-limits` narrows this identity further: it cannot delete a binding that is protected, that has another kind of subject or more than one, or that is outside the covered namespaces.

`executor-denials` first checks that a granted read works, then expects 403 for 18 operations and "no" for 10 questions: create, modify, list or delete-all RoleBindings; delete a Role, a ClusterRoleBinding or a ServiceAccount; Secrets and Pods; other namespaces; impersonation and new tokens; the policy itself. Then 7 deletions that RBAC allows must be refused by the policy, the discovery's own binding first, and an ordinary one must succeed.

`admin-plane.sh kubernetes-executor` then runs `ExecutorLabCheck`: the executor with this identity against the real API server, with a stand-in for the approval authority. It creates and removes only bindings of its own.

## Fixtures and the independent comparison

`generate.py export-kubernetes` derives, from `organization.json` only: four namespaces `idv-<namespace>` of the dataset; service accounts from the dataset's Kubernetes non-human identities; roles with core-group, sub-resource, resourceName and wildcard rules; RoleBindings from the dataset's grants, a dangling roleRef and a binding to a ClusterRole; ClusterRoles with an aggregation label and an aggregated ClusterRole; ClusterRoleBindings with User, Group and ServiceAccount subjects, one outside the boundary; a namespace `idv-outside` that is never granted; a canary Secret whose value must never be observed. It writes the fixtures and the evaluation manifest to **different directories** and refuses the same one.

`infra/kubernetes-lab/compare.py EVALUATION STORE` compares the manifest with what the platform database holds for the source (extracted by `admin-plane.sh`): exact namespaces, service accounts (plus each namespace's `default`), roles and rules as sets, lab ClusterRoles with their aggregation, bindings (plus the discovery identity's RoleBindings and, once `executor-identity` has run, the executor's) with roleRef, subjects and resolved links, no object from `idv-outside`, no canary value in any fact, no User or Group object.

## Troubleshooting

- **`kind` or `kubectl` checksum mismatch:** set `IDV_KIND`/`IDV_KUBECTL` to the pinned binaries.
- **A cluster `identivyr` already exists:** `bootstrap` keeps it if its kubeconfig is in the lab directory, and refuses otherwise (delete it first, or run `teardown`). The lab never creates, changes or deletes a cluster of another name.
- **`403 source-identity-changed` after re-creating the Kind cluster:** the platform database already holds an inventory of the previous cluster (another `kube-system` UID) under the source `k8s-lab`, and a source system stays bound to its cluster (ADR-039 §3). Start from an empty lab database (`admin-plane.sh reset`, or `kubernetes-lifecycle`, which tears down its volumes); history is never rewritten to fit a new cluster.
- **Docker Desktop on Windows:** the API server port is random on 127.0.0.1; `facts` prints it. The connector's settings are rewritten by every `token`.
