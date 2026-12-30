# midPoint as a source, and what differs in Active Directory

The connector `midpoint` reads what one midPoint decided: people, roles, assignments, and the accounts and groups that it keeps of one Active Directory domain. The rule **G09** then compares this with the directory that IDENTIVYR observes, for the groups that you say midPoint governs.

**IDENTIVYR asks midPoint and Active Directory to change nothing.** midPoint does take a note by itself: at every request it writes the time and address of the sign-in on the reader's own user (section 5).

Tested with midPoint 4.11.2 and Samba 4.22, with a few people. Not with Windows Server, nor with other versions of midPoint. How a large organization behaves was not measured on a real midPoint.

> **The midPoint image in this repository is for the laboratory and CI only.** It is the vendor's image with some libraries replaced, so midPoint calls itself an "unofficial build". Don't run it in production: use the one your vendor supports.

## 1. Prepare midPoint

Make a role for IDENTIVYR with **exactly** these five authorizations. `ROLE-OID` is the identifier of this same role, so choose it before you import the file:

```xml
<role xmlns="http://midpoint.evolveum.com/xml/ns/public/common/common-3" xmlns:q="http://prism.evolveum.com/xml/ns/public/query-3"
      oid="ROLE-OID">
  <name>IDENTIVYR reader</name>
  <authorization>
    <name>identivyr-rest</name>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-rest-3#getSelf</action>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-rest-3#searchObjects</action>
  </authorization>
  <authorization>
    <name>identivyr-people</name>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-model-3#read</action>
    <object><type>UserType</type></object>
    <item>employeeNumber</item>
    <item>activation/administrativeStatus</item>
    <item>activation/effectiveStatus</item>
    <item>assignment/targetRef</item>
    <item>assignment/activation/effectiveStatus</item>
    <item>assignment/@metadata/provenance</item>
    <item>assignment/@metadata/storage/createTimestamp</item>
    <item>roleMembershipRef</item>
    <item>linkRef</item>
    <item>@metadata/storage/createTimestamp</item>
    <item>@metadata/storage/modifyTimestamp</item>
  </authorization>
  <authorization>
    <name>identivyr-roles</name>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-model-3#read</action>
    <object><type>RoleType</type></object>
    <item>name</item>
    <item>activation/effectiveStatus</item>
    <item>linkRef</item>
    <item>@metadata/storage/createTimestamp</item>
    <item>@metadata/storage/modifyTimestamp</item>
  </authorization>
  <authorization>
    <name>identivyr-own-role</name>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-model-3#read</action>
    <object>
      <type>RoleType</type>
      <filter><q:inOid><q:value>ROLE-OID</q:value></q:inOid></filter>
    </object>
    <item>authorization</item>
    <item>inducement</item>
    <item>assignment</item>
  </authorization>
  <authorization>
    <name>identivyr-accounts</name>
    <action>http://midpoint.evolveum.com/xml/ns/public/security/authorization-model-3#read</action>
    <object><type>ShadowType</type></object>
    <item>resourceRef</item>
    <item>kind</item>
    <item>intent</item>
    <item>primaryIdentifierValue</item>
    <item>exists</item>
    <item>dead</item>
    <item>activation/administrativeStatus</item>
  </authorization>
</role>
```

Then make a user for IDENTIVYR alone:

1. Give it that role and nothing else: no other role, organization, archetype or delegation.
2. Give it a password of 16 to 512 printable ASCII characters without spaces.
3. Put the password alone in a file `midpoint_password`, in a credential directory that only this read plane can read.

**To replace the password,** between two discoveries: give the user a new one in midPoint, then write it in the file. midPoint refuses the old one at once, and the connector holds no session that could go on. The connector reads the file at each run, so nothing has to be restarted. With midPoint's factory settings, three wrong passwords within three minutes lock the user for 15 minutes, so don't let discoveries start with the old file. If it happens, a new password is not enough: wait the 15 minutes, or clear `behavior/authentication` on the user. midPoint notes the change on the user, so the next run gives it a new `modified_at`. How it was measured, and the command that does it in the laboratory: [Credentials of the connectors](hardening.md#credentials-of-the-connectors).

**Why not a narrower role?** For a field or a type that the reader may not see, midPoint answers with a shorter list and no error. The comparison would then call decided memberships "not given by midPoint". So the connector reads the definition of its own role, and stops if a right is missing as well as if there is one too many.

**Why not a wider one?** With a right to read whole users, midPoint also sends their encrypted passwords and their names.

## 2. Configure

One read plane for each midPoint, on a network that reaches it. Settings, with the prefix `connector.setting.`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `server` | Required | `https://host[:port]`, **without a path**. midPoint must answer under `/midpoint`, its own default; another path is not supported. The name must be in the certificate, and the server, or the proxy in front of it, must offer **TLS 1.3** |
| `user` | Required | The user of section 1: at most 100 letters, digits, `.`, `_`, `@` and `-`, the first a letter or a digit |
| `ca-file` | Required | The only certificate authority trusted for this server |
| `directory-resource` | Required | The identifier (OID) in midPoint of the resource that is the Active Directory domain |
| `instance-identity` | None | The expected identity. Another midPoint stops the run before its people are read |
| `page-size` | 500 | 1 to 1,000 |
| `max-observations` | 500,000 | Over it the run is refused |
| `max-requests` | 20,000 | For both readings together. Over it the run is refused |
| `request-timeout` | `PT60S` | One request |

In the core's policy the instance needs:

- the partition `source` and all the types of section 3;
- the capabilities `FULL_DISCOVERY`, `PAGINATION`, `CHANGE_BRACKETING` and `TRANSITIVE_MEMBERSHIP`, or the core refuses the run (`capability-not-authorized`);
- the consistency `BRACKETED`;
- the `source-identity`: 64 hexadecimal digits, the SHA-256 of `00000000-0000-0000-0000-000000000004|` and the instant at which midPoint created its role `Superuser`, in UTC, with three digits after the second, or none if they are all zero:

  ```
  printf '%s' '00000000-0000-0000-0000-000000000004|2026-01-15T09:30:00.123Z' | sha256sum | cut -c1-64
  ```

  The instant is `createTimestamp` in the metadata of that role. An administrator sees it in midPoint.

The groups and accounts are those of kind `entitlement`, intent `group`, and kind `account`, intent `default`. Others that midPoint keeps under another intent are not read. An account of another resource or intent is only counted (`other_accounts`).

**Schedule midPoint after Active Directory.** G09 answers only if midPoint was read after the directory. In the other order everything is "not evaluable" until the next reading of midPoint. By default a reading of either is too old after 6 hours.

**Keep the clocks together.** The comparison allows five minutes for the clocks of midPoint and of the platform, and for the time that midPoint takes to act on the directory. If the clocks are further apart, an assignment given a moment ago can look like a difference.

## 3. What is read

| Object | Facts |
| --- | --- |
| `midpoint.person` | `employee_number`, `administrative_status`, `effective_status`, `created_at`, `modified_at`, `other_accounts` |
| `midpoint.role` | `name` (without its translations, if it has any), `effective_status`, `created_at`, `modified_at` |
| `midpoint.assignment` | `origin`, `to_role`, `effective_status`, `created_at` |
| `midpoint.account`, `midpoint.directory-group` | `directory_object_guid`, `exists`, `dead`, `administrative_status` |

| Relationship | From, to |
| --- | --- |
| `midpoint.has-assignment` | Person to assignment |
| `midpoint.gives` | Assignment to a role that the person has because of it, also through another role |
| `midpoint.has-role` | Person to role, directly or through another |
| `midpoint.has-account` | Person to account |
| `midpoint.projects-to` | Role to the group that midPoint keeps for it |

The roles that a person has are midPoint's own last computation. If somebody changes a role and midPoint doesn't compute its people again, the old answer stays.

| `origin` | Meaning |
| --- | --- |
| `given` | Somebody gave it, in midPoint's pages or over its REST service |
| `by-rule` | A rule in midPoint gives it, for example from the department in the HR data |
| `from-directory` | A rule copied it from this directory: it says what the directory held, not what anybody decided |
| `initial` | Made with midPoint's database |
| `unknown` | Anything else, also two sources that say different things |

An inbound rule that writes a **property** of the person, from which another rule then gives the role, looks like `by-rule`.

**A run reads midPoint twice.** A type that is alike in both is `BRACKETED`; one that changed is `FUZZY`, and nothing is held to be gone from it.

## 4. When a run is refused or partial

| Code | Cause | What to do |
| --- | --- | --- |
| `midpoint.identity-not-as-expected` | The reader's rights are not exactly those of section 1, or it has another assignment, or its role holds another role | Import the role again; take the rest away |
| `midpoint.unexpected-field` | midPoint sent a field that was not asked for. Usually the reader has a much wider right | As above |
| `midpoint.forbidden` | The authorization `identivyr-rest` is missing or incomplete | As above |
| `midpoint.server-error` | midPoint answered 500 or more, three times. It also does so when the whole authorization `identivyr-people` is missing | Check the role, then midPoint's log |
| `midpoint.unauthenticated` | Wrong user or password, or the user is disabled or locked | Check them |
| `midpoint.tls` | The certificate is not trusted or has another name, or there is no TLS 1.3 | Check `ca-file`, `server` and the proxy |
| `midpoint.directory-resource-not-found` | There is no such resource, or no midPoint at this address | Check `directory-resource` and `server` |
| `midpoint.instance-mismatch`, `midpoint.instance-changed` | Not the expected midPoint, or another one answered during the run | A new midPoint is a new source |
| `midpoint.identity-not-readable` | midPoint doesn't say when the role `Superuser` was created | Not supported |
| `midpoint.unreachable`, `midpoint.timeout`, `midpoint.throttled` | midPoint doesn't answer, or not in time | Run it again; raise `request-timeout` |
| `midpoint.too-many-requests`, `midpoint.too-many-observations` | Over a limit of section 2 | Raise it, or a larger `page-size` |
| `midpoint.answer-too-large` | One answer is over 16 MiB, a fixed limit | A **smaller** `page-size` |
| `midpoint.invalid-response`, `midpoint.unexpected-status` | Something else answered, or an unknown version | Check the proxy and the version |
| `source-identity-mismatch`, in the core's log | The core's policy expects another midPoint | See `source-identity` above |

These leave the run partial. What was read is published, nothing is held to be gone, and **G09 judges nothing** until a complete run:

| Problem | Cause |
| --- | --- |
| `midpoint.count-differs` | midPoint counts more or fewer objects than it lists |
| `midpoint.invalid-record` | A record that can't be recorded faithfully, such as a name with control characters |

A refused run opens and closes nothing. The findings of G09 stay open, not verifiable, until midPoint is read again.

## 5. What midPoint notes about the reader

With midPoint's factory settings **every request, not every run, leaves a note on the reader's own user**: the time and address of the last sign-in and of the one before, the time of the last attempt, and a new version number. The first one also notes that the account is not locked. This was measured by comparing all the tables of midPoint's database before and after: nothing else changed, and nothing was added to the audit trail.

You don't have to change a setting. If you want no note at all, midPoint can keep only failed sign-ins (`focusBehaviorUpdate` set to `failureOnly` in the security policy). The connector works the same way.

In its log file midPoint 4.11.2 writes a warning (`not compatible with the classification`) for each question about accounts and groups. It is harmless: the reader has no right to the field that midPoint looks for.

A refused request, for example after somebody changed the reader's role, is recorded by midPoint in its audit trail.

## 6. The comparison: G09

Say in the [declarations](using-governance-and-remediation.md) which groups midPoint governs, and which role gives each of them:

```json
"midpointGroups": [
  {"group": {"source": "corp-ad", "name": "payments-create"}, "midpoint": "corp-midpoint",
   "role": "5f0c1a52-8f0e-4b8e-9d3c-0a1b2c3d4e5f", "reason": "Governed by midPoint since June", "approvedBy": "ciso"}
]
```

`role` is the role's identifier (OID) in midPoint. It must be the role that keeps this very group: midPoint's group and the observed one must have the same `objectGUID`. One role for each group, and at most 64 groups.

| Finding | Severity | Meaning |
| --- | --- | --- |
| `NOT_GIVEN_BY_MIDPOINT` | High | An enabled account is in the group, and midPoint gave its person no such role; or midPoint doesn't know the account |
| `COPIED_FROM_DIRECTORY` | High | An account, enabled or not, is in the group, and midPoint has the role only because a rule copied the membership from the directory. Nobody decided it |
| `GIVEN_BUT_MISSING` | Medium | midPoint gives the role to an active person whose account is not in the group, or who has no account |
| `ENABLED_AGAINST_MIDPOINT` | High | midPoint recorded the account as disabled, and it is enabled |
| `DISABLED_AGAINST_MIDPOINT` | Medium | The reverse |

Nested groups and the primary group count. The last two compare the account with the state that midPoint last recorded **for the account**, not with the person's. They are looked at only for accounts of people with an entrusted role, or that are in an entrusted group.

**What to do.** Decide who is right. Then:

- **Ask midPoint, not Active Directory.** A membership that you take away directly in the directory is put back by midPoint, at its next reconciliation or at any other change of that person. Take the role away in midPoint.
- A membership that midPoint didn't give can be removed in the directory, or given in midPoint. A reconciliation may also remove it, depending on how the resource is configured.
- For `COPIED_FROM_DIRECTORY`, also turn the inbound rule off. As long as it is on, whoever can write the group in the directory gives themselves a role in midPoint.
- IDENTIVYR offers no correction for these findings.

A group can be entrusted to midPoint and be in `privilegedGroups` too. G04 then says whether a member is admitted. Where it accuses one, G09 doesn't also say `NOT_GIVEN_BY_MIDPOINT`. It still says `COPIED_FROM_DIRECTORY`, because that is about midPoint's assignment.

### When it doesn't answer

| Reason | Cause, and what to do |
| --- | --- |
| `midpoint-read-before-directory` | The directory was read last. Read midPoint again |
| `midpoint-changed-since-directory-was-read` | The person, or one of their roles, changed in midPoint less than five minutes before the directory was read, or after. Read both again later |
| `midpoint-not-completely-read` | The last run was partial, fuzzy or too old. Read midPoint again |
| `midpoint-role-is-not-of-this-group` | That role keeps another group, or none. Check `role` in the declarations |
| `midpoint-role-not-current` | No such role was read |
| `entrusted-group-not-current` | The group was not read in the directory |
| `midpoint-origin-not-known` | midPoint doesn't say where the assignment comes from, or says it in a way the connector doesn't know, or it was made with midPoint's database (`initial`) |
| `midpoint-change-time-not-observed` | midPoint has no time for that object. This happens to an object that was overwritten through the REST service with raw data |
| `midpoint-account-not-there` | midPoint believes that the account was deleted, and it is in the directory. Reconcile |
| `midpoint-account-of-several-people` | Two people in midPoint have the same account |
| `directory-account-not-observed` | midPoint knows an account that was not read, perhaps in another part of the directory |
| `midpoint-account-not-current`, `midpoint-membership-not-current`, `midpoint-observation-not-current`, `midpoint-account-without-identifier`, `midpoint-person-state-not-observed`, `midpoint-account-state-not-observed` | midPoint's last reading doesn't settle it, or midPoint doesn't say. Read it again, then look at that object in midPoint |
| `account-state-not-observed`, `accounts-not-completely-read`, `member-not-observed`, `membership-not-established` | The directory was not completely read. Read it again, then midPoint |

Other codes beside these are the ones that every rule uses for an old or partial observation. `judged-by-g04` and `judged-by-g01` are not doubts: the other rule already accuses the same account of the same thing.

If you take a group out of `midpointGroups`, the next evaluation closes its findings with the reason `entrustment-withdrawn`. It doesn't say that anything was put right. To take out the last group, leave an empty list. A core from before this version refuses a file that has this part.

All the midPoints compared have a limit of their own, 300,000 objects and relationships together (`identivyr.governance.midpoints.max-items`). **Beyond it the largest midPoint is left out**, and its groups are not judged: their open findings stay open, G05 reports the control with the limit `midpoints-too-many-items`, and the command ends with status 4. The other sources are judged as always.

## 7. Personal data

| Data | Collected | Note |
| --- | --- | --- |
| Employee number, active or not, roles, how many other accounts | Yes | |
| When the person, their role and their assignments were made or changed | Yes | |
| `objectGUID` of the account | Yes | The proof of the link with the directory |
| Whether somebody gave an assignment | Yes | **Not who**: midPoint sends that identifier, and the connector skips it |
| Login name, name, surname, email, telephone, descriptions, passwords | **No** | The reader has no right to them, so they are not in the answers |

They are kept without an end, like every observation. A finding of G09 links an account, and so a person, to a group. The name of a role is recorded: don't put a person's name in it.

## 8. Limits

- Requests, approvals, certification campaigns, organizations and the resources of other systems are not read.
- G09 doesn't judge who gave an assignment, nor whether they were allowed to.
- The state of an account is the one that midPoint last recorded for it. What happens if midPoint reads an account that somebody changed and doesn't correct it was not tested: the difference may disappear without a decision.
- **It believes midPoint.** Whoever administers midPoint can write a false origin.
- A copy of midPoint's database passes for the original.
- A right given by midPoint's system configuration, outside roles, isn't seen.
- A change made and undone between the two readings isn't seen.
- **The reader is one of the people it reads**, with its one role. It has no account in the directory, so G09 has nothing to say about it unless you entrust a group to that role: don't.

**Risks that nobody has accepted:**

1. **The reader's password shows who has which role** in the whole organization, to whoever takes it.
2. **midPoint's administrators can write a false origin.** The comparison would then say "as decided".
3. **A copy of midPoint passes for the original.**
4. **New personal data** are kept without an end: employee numbers, states, roles, and the identifiers of accounts. A finding of G09 links a person to a group.
5. **Whoever reaches midPoint can lock the reader:** with the factory settings three wrong passwords within three minutes lock it for 15 minutes, and no run succeeds meanwhile.
6. **A right given by midPoint's system configuration isn't seen**, so the check of the reader's rights doesn't refuse it.

## 9. The laboratory

`infra/midpoint-lab/` uses a midPoint with the Active Directory laboratory's Samba. It uses about 3 GB of memory.

```
IDV_LAB_PROJECT=identivyr-mine infra/admin-plane/admin-plane.sh midpoint-lifecycle   # everything, then teardown
IDV_LAB_PROJECT=identivyr-mine infra/admin-plane/admin-plane.sh midpoint-discover    # the scenario on a running lab
IDV_LAB_PROJECT=identivyr-mine infra/admin-plane/admin-plane.sh midpoint-volume      # a generated midPoint; needs up, migrate and seed
infra/midpoint-lab/midpoint_lab.py                                                   # its commands
IDV_LAB_PROJECT=identivyr-mine infra/midpoint-lab/midpoint-lab.sh rotate             # a new password for the reader
```

The scenario replaces midPoint at the end, so before you repeat it, start again from `down` and `reset`.

It compares what was published with midPoint's database **and** the findings with Samba's database, both read apart and both ways. It checks that:

- midPoint's database is the same before and after a run, apart from the sign-in of the reader; that sign-in must be there, which shows that the comparison sees a write;
- after `rotate`, the old password is refused, and a run with the new one finds the same facts, but for the time at which the reader's own user was modified;
- each right taken away, one at a time, is refused, and so is each kind of addition that was tried: a right to write, a prohibition, a role inside the reader's own, a second role;
- a wrong certificate, password, directory or midPoint, and midPoint stopped while it is read, leave nothing wrong behind;
- G09 finds what others changed in the directory, after midPoint is read again and not before: accounts made, added, taken out, enabled, disabled and deleted;
- a refused run opens and closes nothing, and after a reconciliation the right findings close;
- no password, surname, email address or description is in midPoint's answers, the platform's database or the logs.

**Size.** `midpoint-volume` reads a **generated** midPoint of 7,500 people, 500 roles and 22,500 assignments, in the form that 4.11.2 answers with. Measured once in a cloud container shared with other work, with a heap of 512 MiB for the core and 384 MiB for the read plane's container: 96 seconds the first time and 89 when nothing had changed, 75 requests, 38,504 objects and 90,503 relationships, all equal to what was generated. The core held up to 324 MB. A real midPoint adds its own time, which this doesn't show.
