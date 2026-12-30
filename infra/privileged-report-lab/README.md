# privileged-report — real-source laboratory

This directory checks the `privileged-report` command against three **real** systems, so the FR-054 claim
("every criterion on every system is compared with the system's own authority") can be verified from the
repository, not only from a report. It is a laboratory, not part of the product build: nothing here is a Maven
module, and the command's own unit and integration tests live under `backend/`.

## Method (the same for all three systems)

1. A real target receives known privileged accesses.
2. The **real connector** discovers it as the discovery identity (the same connector the product runs).
3. The result is put through the **real** observation store, projection and loader of the core
   (`PublishedPostgresql` / `PublishedSource`), exactly as a published collection would be.
4. The **same reader the command uses** runs over the loaded facts: `PostgresqlPrivileges`,
   `KubernetesPrivileges`, `DirectoryPrivileges`.
5. Every row is compared with what the system itself answers, in **both directions**: no row too many, no row
   missing.

## What it answered (captured runs)

- **`postgresql-real.txt`** — real `postgres:18-alpine`. One role per criterion and its opposite, plus the normal
  cases (a plain `GRANT`, which yields both `pg-predefined` and `pg-can-set-role`) and the heaviest targets
  (`SET ROLE` to a superuser and to a `CREATEROLE` role; `ADMIN OPTION` through an inherited role; `ADMIN OPTION`
  on a superuser, which emits **no** row because only a superuser may grant a superuser). Compared with
  `pg_roles`, `pg_has_role(..., 'USAGE'|'SET')` toward any powerful role, and `pg_auth_members.admin_option`.
  Result: `pg-superuser 3, pg-bypassrls 1, pg-createrole 2, pg-createdb 1, pg-replication 1, pg-predefined 4,
  pg-can-set-role 4, pg-can-grant-itself 3` — all MATCH, both directions.
- **`kubernetes-real.txt`** — real `kube-apiserver` (authorizers `Node,RBAC`). Eight cluster ServiceAccounts (one
  per criterion) and two namespaced RoleBindings in `app`. The 24-row report is checked against
  `kubectl auth can-i` for every subject of every kind, including the subjects the API server creates for itself.
  Forward: every row confirmed by `can-i`. Reverse: the subjects are taken **from the cluster's own bindings**
  (not from the report), so a subject the report forgot would be caught; RoleBinding subjects in namespaces the
  connector does not read are listed apart and not counted. Result: all MATCH, both directions, cluster and
  namespaced.
- **`directory-real.txt`** — real Samba AD domain controller over LDAPS. A declared privileged group with direct
  members, a nested group, and a member tied only by `primaryGroupID` (which `LDAP_MATCHING_RULE_IN_CHAIN` over
  `member` does not see, but the report does). Ground truth = IN_CHAIN ∪ `primaryGroupID`. Result: the `ad-member`
  rows match the domain controller's transitive membership, both directions.

## How to re-run

Needs Docker and a JDK 25 (`JAVA_HOME`). `lab-classpath.sh` compiles the core and read-plane modules and this
folder's programs, and prints the classpath the scripts use.

- **PostgreSQL:** `./privileged-postgresql-vero.sh` — starts and removes its own disposable server.
- **Kubernetes:** bring up an API server, then run the script. Kind does not run in every environment (it needs
  cgroup v2); `infra/kubernetes-lab/apiserver-lab.sh up v1.37.0 16443 "$IDV_K8S_LAB_DIR"` brings up a real
  `kube-apiserver`+`etcd` without a kubelet. Then
  `IDV_K8S_LAB_DIR=... IDV_KUBECTL=... ./privileged-kubernetes-vero.sh`. Tear down with
  `apiserver-lab.sh down "$IDV_K8S_LAB_DIR"`.
- **Active Directory:** `infra/active-directory-lab/ad-lab.sh bootstrap && ad-lab.sh identity && ad-lab.sh
  credential`, create the group and its members with `samba-tool` (including `frank` with `primaryGroupID` = the
  group's RID, then removed from the `member` attribute), then `./privileged-directory-vero.sh`. Tear down with
  `ad-lab.sh teardown`.

In an environment where the projection-store image is prebuilt, set `IDV_LAB_PREBUILT_IMAGES=1` so the store is
not rebuilt.

## Which code this verifies

The command's readers — `PostgresqlPrivileges`, `KubernetesPrivileges`, `DirectoryPrivileges` and
`PrivilegedGroups` — are unchanged since the command's code was approved; re-run the laboratory if any of them
changes. The PostgreSQL and Kubernetes logs here were produced by the scripts in this directory. The Active
Directory log was captured by a functionally-equivalent earlier version of `privileged-directory-vero.sh` (only
path handling and environment variables changed; the connector, projection, reader and comparison are identical);
re-running it needs the controller's sample group and members in place.

`privileged-directory-vero.sh` adds one line to `/etc/hosts` to resolve the controller's certificate name to its
current address, replacing any earlier entry, and removes that line again when it finishes.
