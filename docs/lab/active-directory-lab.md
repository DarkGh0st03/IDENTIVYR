# Active Directory lab (M1.3b)

A disposable Samba AD domain controller is the target of Active Directory discovery. Its definition comes from an earlier feasibility experiment on Samba AD. Design record: ADR-040 (see [design records](../architecture.md#design-records)).

## What it is, and what it never touches

- **One DC, one network, no published port.** The Compose project `<IDV_LAB_PROJECT>-ad` contains the container `dc` (host name `dc1.lab.identivyr.test`), its volume and its network. The network also gives the DC the alias `idv-ad-wrongname`, which is used to prove that a wrong TLS name is refused. Nothing is published to the host.
- **Image.** `identivyr-ad-dc:m1.3`, built from [`infra/active-directory-lab/Dockerfile`](../../infra/active-directory-lab/Dockerfile): Debian trixie-slim pinned by digest, and Samba pinned to `2:4.22.11+dfsg-0+deb13u3`. The image is built and scanned with a failing gate in CI ([built images](../security/container-image-findings.md#8-built-images)).
- **Hardened DC configuration:**
  - TLS 1.3 only, with the lab CA's certificate for `dc1.lab.identivyr.test`;
  - `ldap server require strong auth = yes` and `restrict anonymous = 2`;
  - machine account quota 0;
  - `cap_drop ALL` plus only the capabilities Samba needs to start (CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, NET_BIND_SERVICE), and `no-new-privileges`;
  - 768 MiB memory, 1 CPU, 512 PIDs.
- **What the lab touches.** Only the files under `infra/active-directory-lab/.secrets` (lab CA, DC key), `.lab-data/<project>/active-directory` (fixtures, evaluation manifest, connector settings) and the read plane's credential directory `read-plane-active-directory`. It touches no other container, volume, network or directory.

## Commands

```
infra/active-directory-lab/ad-lab.sh bootstrap | fixtures | identity | credential | rotate | denials
                                     accepts DIR
                                     delete-user SAM | reader-changes USN | churn SECONDS | usn | membership STEP
                                     relay once|binds|none | relay-stop
                                     reprovision | facts | status | teardown
infra/admin-plane/admin-plane.sh active-directory-discover    # the scenario below, on a running lab
infra/admin-plane/admin-plane.sh active-directory-lifecycle   # admin plane + DC + scenario + teardown (CI)
infra/admin-plane/admin-plane.sh active-directory-membership  # nested groups against tokenGroups (not in CI)
```

## Credentials

- **Provisioning identity.** Local root on the DC's database (`docker exec` and the ldb tools on `sam.ldb`). No administrator password is chosen or kept: `provision` runs without `--adminpass`, and its log is deleted.
- **Fixture accounts** have no password and cannot log in.
- **Discovery identity `svc-idv-discovery`.** Its password is random and goes to files only, never to an argument. The read plane is the only component that receives it, as `active_directory_password` in its Active Directory credential directory, together with the lab CA.
- **Rotation.** `rotate` sets a new password and gives it to the read plane; the DC refuses the old one at once. `accepts DIR` says what the DC answers to a copy of a password (file `password`), first for a simple bind over LDAPS and then for NTLM. Order, interruptions and limits: [Credentials of the connectors](../hardening.md#credentials-of-the-connectors).
- No secret value is printed. The scenario checks that the password, the store passwords and any private key are absent from the logs.

## Discovery identity

`svc-idv-discovery` is an ordinary domain user in `OU=Platform`, outside the covered subtree. Domain Users is its only group (its primary group), it has no `adminCount` and no delegation, and `userAccountControl` is 66048 (normal account, password never expires). The connector also checks its `tokenGroups` and refuses to run if it holds a privileged group.

### What it must be able to read

Since connector 0.2.0 a run is `COMPLETE` only if the identity may read every requested attribute and list every container of the subtree: it needs Read Property on those attributes, Read Permissions and List Contents. In this lab the default permissions of the domain are enough. A `PARTIAL` run with a problem `active-directory.unreadable.…` names what is missing.

`ReadAccessTest` compares the check with the controller, for 400 groups with generated permissions. No list that Samba withheld is taken as readable. For 11 of the 169 lists that it returned the check finds no proof, and counts them as unread.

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
3. **Run 2.** Unchanged directory: no new version, and every object is observed again. Then `rotate` and one more run: the same facts with the new password, and `denials` again. Then the DC answers "busy" (51) to some requests. Samba cannot be told to: `relay` stands in front of it on another port, with its certificate, and passes on everything else ([busy_relay.py](../../infra/active-directory-lab/busy_relay.py)).
   - Always, at the bind: five binds (one of the health check, four of the run), then the run fails with `active-directory.busy`. Nothing is published, and nothing is marked not observed.
   - Once at a bind, a search and a further page: the run is complete and bracketed, with the same facts.
   - A wrong password: one bind of the health check, one of the run.
4. **Incremental evidence.** After a user is deleted, a `uSNChanged` query by the read identity sees no tombstone, not the user, and **not the groups it belonged to**, whose `uSNChanged` does not move. See ADR-040 §4.
5. **Run 3.** The deleted user is `NOT_OBSERVED_IN_COMPLETE_RUN`, and none of its memberships is still observed. The comparison holds with `--absent`.
6. **Run 4, under concurrent change.** A second user is deleted, then one group's description changes about 30 times a second during the scan ([why](#concurrent-change)):
   - the run is COMPLETE and FUZZY, and the bracket moved;
   - every observation carries `CONCURRENT_CHANGE_POSSIBLE`;
   - no new absence is concluded: the second user is still OBSERVED.
7. **Run 5, quiet again.** BRACKETED; the second user is concluded absent.
8. **Unauthorized subtree.** `ou=outside,…` is refused (`boundary-not-authorized`) and nothing is recorded.
9. **Re-provisioned domain.** `reprovision` creates a new domain with the same name (another SID).
   - The old pin refuses the run at completion (`source-identity-mismatch`). That run is closed `REJECTED`, unpublished, with the reported and the expected identity as evidence, and does not block the source. The scenario asserts this.
   - The re-pinned policy is refused at run start by the source binding (`source-identity-changed`) and opens nothing.

   Each cause is checked for that step (not `run-in-progress`). Exactly one published source identity remains.
10. **Wrong TLS name.** The connector reaches the DC as `idv-ad-wrongname`. The read plane refuses the certificate: health is DOWN with problem AUTHENTICATION. The run has no source identity and is refused by the core. Nothing is published.
11. **Hygiene.** No password and no private key appears in the logs. No stored fact holds `unicodePwd`, `supplementalCredentials`, `ntPwdHistory` or `description`.

## Membership comparison

`active-directory-membership` is run locally, not in CI. It adds nested groups to the domain, discovers it with the real connector, and compares the answers of the [membership evaluator](../architecture.md#active-directory-membership) with the stored memberships and with `tokenGroups` of the domain controller. It does so in seven states of the directory: complete, a member group outside the subtree, a foreign member, a change during the scan, a group whose members the discovery identity may not read, the same group readable again, and an organizational unit that it may not list. Where something could not be read, the run is partial and no `DENIED` may be given. The controller is Samba; nothing here is evidence about a Windows domain controller.

## Unusual members

[`unusual-members.sh`](../../infra/active-directory-lab/unusual-members/unusual-members.sh) asks the running domain controller, after `bootstrap`, `identity` and `credential`, for what an administrator can do and a test directory does not have: a group that is a member of itself, two groups in each other, and members with 21 unusual names, inside and outside the subtree that is read. The real connector runs as the discovery identity, and every membership is compared with what the controller stores. The run must be COMPLETE, with one problem: `active-directory.member-of-itself`, for the first group.

## Troubleshooting

- **`connector contract violation … the run is not published` (exit code 6).** Up to v1.0.1 a group that is a member of itself did this, in every run, and nothing named the group. On such a version, find the group and remove it from itself; the next run needs nothing else.
- **`run-in-progress` (409).** An interrupted run is still OPEN in the platform database and blocks the source for `abandon-open-runs-after` (15 minutes), or a received run is not published yet. In the lab, `admin-plane.sh teardown` followed by `up` resets the platform database.
- **The core refuses a failed run with `source-identity-mismatch`.** A failed run has no source identity. A policy pinned to the bound identity refuses its completion, and the run is closed `REJECTED`. The next run of the source can start. The read plane's output (`health DOWN (…)`) and its exit code give the cause.
- **`entrypoint: no such file or directory` when the DC starts.** A file was checked out with CRLF line endings. `.gitattributes` forces LF; rebuild after a fresh checkout.
- **Package version no longer available when building.** Debian security updates replace versions in place. Update the pin in the Dockerfile (see the [image assessment](../security/container-image-findings.md)).

## Concurrent change

Run 4 needs a change to fall inside the scan. Until 2026-12-23 the laboratory started one process for each change, about three a second with gaps of up to 1.2 s, and a scan could fall between two changes. One process now makes one transaction for each change: in 14 measured scans, each saw 6 to 15 changes. The check itself is unchanged.
