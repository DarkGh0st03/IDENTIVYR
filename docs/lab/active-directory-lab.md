# Active Directory lab (M1.3b)

A disposable Samba AD domain controller is the target of Active Directory discovery. Its definition comes from an earlier feasibility experiment on Samba AD. Design record: ADR-040 (see [design records](../architecture.md#design-records)).

## What it is, and what it never touches

- **One DC, one network, no published port.** The Compose project `<IDV_LAB_PROJECT>-ad` contains the container `dc` (host name `dc1.lab.identivyr.test`), its volume and its network. The network also gives the DC the alias `idv-ad-wrongname`, which is used to prove that a wrong TLS name is refused. Nothing is published to the host.
- **Image.** `identivyr-ad-dc:m1.3`, built from [`infra/active-directory-lab/Dockerfile`](../../infra/active-directory-lab/Dockerfile): Debian trixie-slim pinned by digest, and Samba pinned to `2:4.22.11+dfsg-0+deb13u2`. The image is built and scanned with a failing gate in CI ([built images](../security/container-image-findings.md#8-built-images)).
- **Hardened DC configuration:**
  - TLS 1.3 only, with the lab CA's certificate for `dc1.lab.identivyr.test`;
  - `ldap server require strong auth = yes` and `restrict anonymous = 2`;
  - machine account quota 0;
  - `cap_drop ALL` plus only the capabilities Samba needs to start (CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, NET_BIND_SERVICE), and `no-new-privileges`;
  - 768 MiB memory, 1 CPU, 512 PIDs.
- **What the lab touches.** Only the files under `infra/active-directory-lab/.secrets` (lab CA, DC key), `.lab-data/<project>/active-directory` (fixtures, evaluation manifest, connector settings) and the read plane's credential directory `read-plane-active-directory`. It touches no other container, volume, network or directory.

## Commands

```
infra/active-directory-lab/ad-lab.sh bootstrap | fixtures | identity | credential | denials
                                     delete-user SAM | reader-changes USN | churn SECONDS | usn
                                     reprovision | facts | status | teardown
infra/admin-plane/admin-plane.sh active-directory-discover    # the scenario below, on a running lab
infra/admin-plane/admin-plane.sh active-directory-lifecycle   # admin plane + DC + scenario + teardown (CI)
```

## Credentials

- **Provisioning identity.** Local root on the DC's database (`docker exec` and the ldb tools on `sam.ldb`). No administrator password is chosen or kept: `provision` runs without `--adminpass`, and its log is deleted.
- **Fixture accounts** have no password and cannot log in.
- **Discovery identity `svc-idv-discovery`.** Its password is random and goes to files only, never to an argument. The read plane is the only component that receives it, as `active_directory_password` in its Active Directory credential directory, together with the lab CA.
- No secret value is printed. The scenario checks that the password, the store passwords and any private key are absent from the logs.

## Discovery identity

`svc-idv-discovery` is an ordinary domain user in `OU=Platform`, outside the covered subtree. Domain Users is its only group (its primary group), it has no `adminCount` and no delegation, and `userAccountControl` is 66048 (normal account, password never expires). The connector also checks its `tokenGroups` and refuses to run if it holds a privileged group.

### Target-side denial checks (`denials`)

A probe container runs on the lab network with the DC image: read-only, `cap-drop ALL`, as the invoking uid. It binds over LDAP with strong authentication and checks the following:

- **Controls (must succeed):** reading the covered users, and reading rootDSE's `highestCommittedUSN`.
- **Refused (12):**
  - modifying another user, adding a user, deleting an object, resetting another user's password;
  - joining a computer, in two ways;
  - adding itself to a group or to Domain Admins;
  - changing its own `userAccountControl`, its own `description` or its own SPN;
  - modifying domain policy.
- **Credential attributes (7):** `unicodePwd`, `dBCSPwd`, `supplementalCredentials`, `ntPwdHistory`, `lmPwdHistory`, `msDS-ManagedPassword` and `msDS-KeyCredentialLink`. The search must succeed, return users, and return no value for the attribute.
- **Deleted objects:** with `show_deleted`, no tombstone is visible. Only the Deleted Objects container itself is.

**Residuals, recorded:**
- The identity can change its own password (every user's SELF right).
- It can read the directory beyond the covered subtree, because Samba offers no OU-scoped read delegation. The coverage reports only the queried bases.

## Fixtures and the independent comparison

`tools/synthetic-org/generate.py export-active-directory` writes `fixtures.ldif` and, in a separate directory, `evaluation.json`, which is never given to discovery. The fixtures for the `small` lab dataset contain:

- **103 users:**
  - 100 from the dataset, 7 of them disabled;
  - 5 orphans without `employeeNumber`;
  - 3 service accounts, two with an SPN and one disabled.
- **6 computers**, one disabled.
- **64 groups:**
  - global security groups (the dataset's 50 plus department groups);
  - nested groups at two levels, among them `grp-bank-all-departments` (universal security);
  - `grp-branch-distribution` (universal distribution) and `grp-local-printers` (domain local);
  - `grp-orphan-empty`, an empty group;
  - `grp-all-staff`, with more than 100 members, read in several range windows;
  - `grp-external-audit`, with a member in `OU=Outside`.
- **5 OUs** and 742 direct memberships.
- One account (`svc-batch-payments`) whose primary group was changed to `grp-service-accounts`.

`infra/active-directory-lab/compare.py` compares the store with the manifest:
- objects and their facts, OUs and direct memberships;
- members outside the subtree (endpoint `<outside>`);
- primary groups;
- `never_observed` (`ext-auditor`, outside the boundary);
- objects that must be absent (`--absent`).

## The discovery scenario (`active-directory-discover`)

1. Fixtures, identity, credential and denials. The core starts with a policy for `corp-ad-dc1`: partition `subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test`, consistency `BRACKETED`, capabilities FULL_DISCOVERY, PAGINATION and CHANGE_BRACKETING, and the source identity pinned to the domain SID.
2. **Run 1.** PUBLISHED, COMPLETE, BRACKETED. Six coverage entries, all COMPLETE BRACKETED. The source version is `invocation=<guid>;usn=N-N`. The comparison with the manifest is equal.
3. **Run 2.** Unchanged directory: no new version, and every object is observed again.
4. **Incremental evidence.** After a user is deleted, a `uSNChanged` query by the read identity sees no tombstone, not the user, and **not the groups it belonged to**, whose `uSNChanged` does not move. See ADR-040 §4.
5. **Run 3.** The deleted user is `NOT_OBSERVED_IN_COMPLETE_RUN`, and none of its memberships is still observed. The comparison holds with `--absent`.
6. **Run 4, under concurrent change.** A second user is deleted, then one group's description changes every 200 ms during the scan:
   - the run is COMPLETE and FUZZY, and the bracket moved;
   - every observation carries `CONCURRENT_CHANGE_POSSIBLE`;
   - no new absence is concluded: the second user is still OBSERVED.
7. **Run 5, quiet again.** BRACKETED; the second user is concluded absent.
8. **Unauthorized subtree.** `ou=outside,…` is refused (`boundary-not-authorized`) and nothing is recorded.
9. **Re-provisioned domain.** `reprovision` creates a new domain with the same name (another SID).
   - The old pin refuses the run at completion (`source-identity-mismatch`). That run **stays OPEN**, unpublished, until abandoned, and the scenario asserts this (a recorded residual).
   - The re-pinned policy is refused at run start by the source binding (`source-identity-changed`) and opens nothing.

   Each cause is checked for that step (not `run-in-progress`). Exactly one published source identity remains.
10. **Wrong TLS name.** The connector reaches the DC as `idv-ad-wrongname`. The read plane refuses the certificate: health is DOWN with problem AUTHENTICATION. The run has no source identity and is refused by the core. Nothing is published.
11. **Hygiene.** No password and no private key appears in the logs. No stored fact holds `unicodePwd`, `supplementalCredentials`, `ntPwdHistory` or `description`.

## Troubleshooting

- **`run-in-progress` (409) after a failed attempt.** The failed run is still OPEN in the platform database and blocks the source for `abandon-open-runs-after` (15 minutes). In the lab, `admin-plane.sh teardown` followed by `up` resets the platform database.
- **The core refuses a failed run with `source-identity-mismatch`.** A failed run has no source identity. A policy pinned to the bound identity refuses its completion, and the run stays OPEN until abandoned: the next run of the source gets `409 run-in-progress` for `abandon-open-runs-after`. The read plane's output (`health DOWN (…)`) and its exit code give the cause.
- **`entrypoint: no such file or directory` when the DC starts.** A file was checked out with CRLF line endings. `.gitattributes` forces LF; rebuild after a fresh checkout.
- **Package version no longer available when building.** Debian security updates replace versions in place. Update the pin in the Dockerfile (see the [image assessment](../security/container-image-findings.md)).
