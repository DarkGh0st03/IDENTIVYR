# PostgreSQL lab (M1.3a)

The target of PostgreSQL discovery is a dedicated, disposable PostgreSQL cluster. It is not the admin plane's PostgreSQL, not `platform-db` and not Keycloak's database. Design record: ADR-040 (see [design records](../architecture.md#design-records)).

## What it is, and what it never touches

- **Scope.** One cluster, one network, no published port: the Compose project `<IDV_LAB_PROJECT>-pg`, which contains the container `postgres` (alias `idv-pg-target`), its volume and its network. A second alias, `idv-pg-wrongname`, is not in the certificate; the wrong-name test uses it.
- **Image.** The same as the admin plane's: `identivyr-postgresql:18.7-r1`, built from the official PostgreSQL image ([built images](../security/container-image-findings.md#8-built-images)).
- **TLS.** `ssl=on`, `ssl_min_protocol_version=TLSv1.3`, and the lab CA's server certificate for `idv-pg-target`. `pg_hba.conf` accepts exactly one network login: `hostssl` for `idv_discovery` with a client certificate (`cert`). No password login over the network exists.
- **Files.** Only `infra/postgresql-lab/.secrets` (lab CA, server key, probe certificate), `.lab-data/<project>/postgresql` (fixtures, evaluation manifest, connector settings) and the read plane's credential directory `read-plane-postgresql`.

## Commands

```
infra/postgresql-lab/postgresql-lab.sh bootstrap | fixtures | identity | credential | rotate | denials
                                       accepts DIR
                                       recreate-table | recreate-database | access DB on|off
                                       connections none|usual
                                       facts | status | teardown
infra/admin-plane/admin-plane.sh postgresql-discover     # the scenario below, on a running lab
infra/admin-plane/admin-plane.sh postgresql-lifecycle    # admin plane + target + scenario + teardown (CI)
```

## Identities

- **Provisioning: the image's superuser.** It logs in only through the Unix socket inside the container (`docker exec`). Its password exists only because the image requires one; no `pg_hba.conf` line accepts it.
- **Discovery: `idv_discovery`.**
  - No attribute: no SUPERUSER, CREATEROLE, CREATEDB, REPLICATION, BYPASSRLS or LOGIN password.
  - No membership, not even `pg_read_all_data`, `pg_write_all_data` or `pg_monitor`.
  - Owns nothing.
  - `CONNECT` on the covered databases (`finance`, `analytics`) only; `PUBLIC`'s CONNECT is revoked on the fixture databases, and `pg_hba.conf` admits the identity to the covered ones only.

  It logs in only with its client certificate. The read plane receives the certificate, the key and the lab CA, and stages the key in a private tmpfs with mode 0600 (pgjdbc refuses a readable key).

**Rotation.** `rotate` gives the read plane a new certificate, puts the serials of all the others in the target's revocation list (`ssl_crl_file`) and restarts the target, because a connection opened before keeps the old list. `accepts DIR` says what the target answers to a copy of a credential (`client.pem`, `client.key`): `accepted` or `revoked`. A target started before `rotate` existed needs `bootstrap` first. Order, interruptions and limits: [Credentials of the connectors](../hardening.md#credentials-of-the-connectors).

### Target-side denial checks (`denials`)

Every statement runs from a probe container on the lab network, with the discovery identity's certificate, in its own autocommit session (not read-only: what is tested is the target's own refusal). The checks:

- **Controls:** reading the catalog succeeds; the identity is not a superuser.
- **Data, refused (42501):**
  - reading a dataset table, a ledger table, a view granted to PUBLIC, or the uncovered schema;
  - calling a function.
- **Writes, refused (42501):** INSERT; creating a table in `public`, a schema, a temporary table, a database or a role.
- **Credentials and files, refused (42501):**
  - reading `pg_authid` or `pg_user_mapping`;
  - `pg_read_file`, `pg_ls_dir`, `lo_import`, `COPY TO PROGRAM`;
  - reading `data_directory`.
- **Escalation, refused (42501):**
  - `ALTER ROLE … CREATEDB`;
  - granting itself a role or a table privilege;
  - `SET ROLE` to an owner;
  - changing another role's password.
- **Security and replication, refused (42501):** disabling RLS, dropping a policy, creating a replication slot.
- **Boundary and login, refused (28000):**
  - connecting to `outside_db` or `postgres`;
  - the certificate presented as another role;
  - a password without a certificate;
  - a connection without TLS.
- **Visibility:** other sessions' statements are hidden.

**Residual (recorded):** a role may set its own password. No `pg_hba.conf` line accepts a password, and the lab verifies that the identity holds none.

## Fixtures and the independent comparison

`tools/synthetic-org/generate.py export-postgresql` writes the SQL fixtures and, in a separate directory, `evaluation.json`. The manifest is never given to discovery. For the `small` lab dataset the fixtures contain:

- **Databases:** `finance` (schemas `payments` from the dataset, `ledger`, `restricted`), `analytics` (covered) and `outside_db` (not covered).
- **Roles:**
  - 106 roles, among them a superuser, a BYPASSRLS role and a NOINHERIT role;
  - nested group roles.
- **Memberships:** 105, with ADMIN, NOINHERIT, NOSET and non-default grantors.
- **Relations:** 91 in all, covering tables, views, sequences, a materialized view and a partitioned table.
- **ACL entries:** 422, including:
  - grants to PUBLIC, column grants and grant options;
  - NULL, empty and explicit ACLs.
- **Other:** 2 default privileges, 3 RLS policies (FORCE RLS on one table).
- **Canary values:** rows, a function body and a policy expression, which must never appear in a log or in the store.

`infra/postgresql-lab/compare.py` compares the store with the manifest, entity by entity.

## The discovery scenario (`postgresql-discover`)

1. **Setup.** Fixtures, identity, credential and denials run first. The core starts with a policy for `finance-db-1` that grants `cluster`, `database:finance`, `database:analytics` and the four covered schemas, POINT_IN_TIME, pinned to `<system identifier>:<oid>.<oid>`.
2. **Run 1.** COMPLETE, 54 coverage entries, all POINT_IN_TIME. The comparison with the manifest is equal.
3. **Run 2.** Unchanged: no new version (768), and every object is observed again. Then `rotate`, with a session and five connections already open that must not read anything afterwards (`rotation_sessions.py`, on Linux), and one more run: the same facts with the new certificate, and `denials` again. Then no connection is left for the role (`connections none`):
   - for good: the run fails with `postgresql.too-many-connections`, nothing is published and nothing is marked not observed;
   - for a moment: a discovery refused at first is complete once a connection is allowed, with the same facts.
   - **Login roles (G02, design record ADR-051).** The HR data are discovered too, then `governance-evaluate` runs three times. With nothing declared, every role that can log in is a finding (54 of 124 roles), and no other is. One is then declared a person's and one gets an owner in service: both findings close. A third gets an owner who left, and its finding changes. It then loses `LOGIN`, and one more run closes the finding. `postgresql_governance.py` computes the expected answer from the server's own list of roles and from the declarations. After the second evaluation, `owners-report` must give the same answers ([its page](../reports.md#who-answers-for-what)).
4. **Run 3, recreated table.** A table of `payments` is dropped and recreated: it is a new object with a new OID. The old OID and each of its links are `NOT_OBSERVED_IN_COMPLETE_RUN`.
5. **Run 4, partial.** CONNECT on `analytics` is revoked: its 17 entries FAILED, the run is PARTIAL, and nothing is concluded absent.
6. **Run 5, narrower.** Without `schema:finance.ledger`, the run is published as another boundary, and nothing is concluded.
7. **Refused partition.** `schema:finance.restricted` is refused by the core before anything is read or stored.
8. **Recreated database.** `analytics` is dropped and recreated (new OID).
   - The old pin refuses the run at completion (`source-identity-mismatch`). That run is closed `REJECTED`, unpublished, with the reported and the expected identity as evidence, and does not block the source. The scenario asserts this.
   - The re-pinned policy is refused at run start by the source binding (`source-identity-changed`).

   Each cause is checked in that step's own log lines (not `run-in-progress`). The inventory stays bound to the original identity.
9. **Wrong TLS name.** `idv-pg-wrongname`: health DOWN and "Server name validation failed" in the read plane. The run has no source identity and is refused by the core. Nothing is published.
10. **Hygiene.** No store password, private key or canary value appears in a log, and none is stored.

## Source identity and the covered databases

The source identity is `<system identifier>:<oid>.<oid>…`: the cluster, plus the OIDs of the **covered databases**, in configured order. Adding, removing or recreating a covered database changes it, even on the same cluster. A source system already bound to the old identity then refuses the new one (`source-identity-changed`). Such a change may therefore require **configuring a different logical source** (a new source system and policy). No migration procedure exists (ADR-040 §3).

Every connection of a run, one per database, must report the same system identifier as the first one; otherwise the run fails (`postgresql.cluster-changed`).

## Troubleshooting

- **`private key file … has group or world access`.** The key was used from a bind mount: Docker Desktop shows bind mounts as mode 0777. The read-plane container copies it to a 0600 tmpfs first (`STAGE_CREDENTIALS` in `admin-plane.sh`).
- **The healthcheck never turns healthy.** The image uses `gosu`, not `su-exec`.
- **The comparison misses CONNECT entries after a code change.** `fixtures` always rewrites the evaluation manifest. Run it again before `postgresql-discover`.
