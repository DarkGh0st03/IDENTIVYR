# Enterprise Keycloak: discovery and trust report

The connector `keycloak` reads one realm of a company's Keycloak: its groups and roles and, only if you ask for each, whom it trusts, its accounts and its clients. The command `trust-report` then says whom that realm trusts. Neither touches the Keycloak that IDENTIVYR's administrators sign in to.

**With the settings as they come, the connector sends no question that is known to change anything in Keycloak.** Reading accounts is different: Keycloak itself can change them when somebody asks for them. Section 5 says how, and what to check before you turn it on.

Tested with Keycloak 26.8.4, on its own and federated with Samba 4.22. Not with Windows Server, nor with other versions of Keycloak.

## 1. Prepare the realm

Make a client for IDENTIVYR alone:

1. Confidential, **service account on**, every other flow off. Give it no other use.
2. Keep the client scope `kc-admin-api` among its default ones. Since Keycloak 26.8.2 every administrative answer is 401 without it.
3. Give its service account these roles of the client `realm-management`: `view-users`, `view-realm`, `view-clients`. Add `view-identity-providers` only if you turn on `read-trusts`.
4. **Take the role `default-roles-<realm>` away from its service account.** Keycloak gives it to every new account, and it lets an account change itself, so the connector refuses it.
5. Put the client's secret alone in a file `keycloak_client_secret`, in a credential directory that only this read plane can read. It must have at least 16 characters, without quotes (`"`) or backslashes.
6. Leave **"Use refresh tokens for client credentials grant" off** in the client's advanced settings. With it on, Keycloak would keep a session at every sign-in, and the connector refuses to run.

**To replace the secret,** between two discoveries: give the client a new secret, then set its "not before", and write the new secret in the file. Without the second step, a token issued with the old secret goes on working until it expires; done before the first, it leaves the tokens obtained in between. The administration console of 26.8.4 has no "not before" for one client: use the command line, with the client's internal identifier and the next second, `kcadm.sh update clients/ID -r REALM -s notBefore=$(($(date +%s) + 1))`. Run it where the clock agrees with Keycloak's: if it is ahead, the new tokens are refused for as long; if it is behind, some old ones go on working. The one in the console (Sessions, Action, Revocation) is that of the whole realm, so it concerns everybody's tokens. The connector reads the file at each run, so nothing has to be restarted. How it was measured, and the command that does it in the laboratory: [Credentials of the connectors](hardening.md#credentials-of-the-connectors).

The realm must not use fine-grained administrative permissions, in either version. If version 2 was ever turned on, the realm stays refused even after you turn it off.

## 2. Configure

One read plane for each realm, on a network that reaches that Keycloak. Settings, with the prefix `connector.setting.`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `server` | Required | `https://host[:port]`, without a path. The name must be in the server's certificate. The server, or the proxy in front of it, must offer **TLS 1.3**: the connector accepts nothing older |
| `realm` | Required | The realm. `master` and `identivyr-admin` are refused |
| `client-id` | Required | The client of step 1 |
| `ca-file` | Required | The only certificate authority trusted for this server |
| `read-trusts` | `false` | Also read identity providers and directories. See section 5 before you turn it on |
| `read-accounts` | `false` | Also read accounts, their groups and realm roles, and what they are linked to. Needs `read-trusts`. **Can change accounts in Keycloak**: see section 5 |
| `read-clients` | `false` | Also read clients and their roles. See section 5 before you turn it on |
| `realm-identity` | None | The expected identity. Another realm stops the run before its accounts are read |
| `page-size` | 200 | 1 to 1,000 |
| `max-observations` | 500,000 | Over it the run is refused |
| `max-requests` | 20,000 | For both readings together. Over it the run is refused |
| `request-timeout` | `PT30S` | One request |

In the core's policy the instance needs:

- the partition `source` and the types of section 3. Those of a setting go in only if it is on. A type that is read and not in the policy makes the core refuse the run (`boundary-not-authorized`);
- the capabilities `FULL_DISCOVERY` and `CHANGE_BRACKETING`;
- the `source-identity`. The connector writes it as `<realm identifier>:<32 hexadecimal digits>`, the digits being the start of the SHA-256 of the issuer:

  ```
  printf '%s' 'https://sso.example.com/realms/corp' | sha256sum | cut -c1-32
  ```

`infra/admin-plane/admin-plane.sh` writes a complete example for the lab (`keycloak_connector_policy`).

## 3. What is read

| Object | Facts |
| --- | --- |
| `keycloak.realm` | `name`, `issuer` |
| `keycloak.user`ᴬ | `username`, or `username_withheld` if it contains `@`; `enabled`, `created_at`, `service_account`, `directory_object_guid` |
| `keycloak.group` | `name`, `path` |
| `keycloak.realm-role`, `keycloak.client-role`ᶜ | `name`, `composite` |
| `keycloak.identity-provider`ᵀ | `alias`, `protocol`, `enabled`, `configuration_read`, `trust_email`, `link_only`, `issuer`, `validate_signature`, `sign_in_server` |
| `keycloak.user-federation`ᵀ | `name`, `provider`, `enabled`, `vendor`, `edit_mode`, `import_enabled`, `deletes_missing_accounts`, `servers`, `users_dn`, `account_identifier`, `trust_email` |
| `keycloak.client`ᶜ | `client_id`, `enabled`, `public_client`, `bearer_only`, `protocol`, `authentication`, `service_account`, `standard_flow`, `implicit_flow`, `direct_grant`, `full_scope` |

| Relationship | From, to |
| --- | --- |
| `keycloak.subgroup-of` | Group to its parent |
| `keycloak.member-of`ᴬ | Account to group |
| `keycloak.has-realm-role`ᴬ, `keycloak.has-client-role`ᴬᶜ | Account or group to role |
| `keycloak.includes-realm-role`, `keycloak.includes-client-role`ᶜ | Composite role to a role it contains |
| `keycloak.role-of-client`ᶜ | Client role to its client |
| `keycloak.trusts-identity-provider`ᵀ, `keycloak.trusts-directory`ᵀ | Realm to provider or directory |
| `keycloak.linked-to-identity-provider`ᴬ, `keycloak.from-directory`ᴬ | Account to provider or directory |

ᵀ Only with `read-trusts`. ᴬ Only with `read-accounts`. ᶜ Only with `read-clients`; `keycloak.has-client-role` needs both of the last two. Without `read-accounts` the roles of groups are not read either.

Which account a client uses is **not read**: asked for it, Keycloak creates the account again if it is gone. The client says whether it has one (`service_account`), and an account with such a name is marked `service_account=undetermined`.

Assignments are the direct ones, as Keycloak holds them. Nothing is expanded: who has a role through a group or a composite role is not worked out.

**A run reads the realm twice.** A type that is alike in both is `BRACKETED`; one that changed is `FUZZY`, and nothing is held to be gone from it. A realm in heavy use will often have a fuzzy type.

## 4. When a run is refused or partial

| Code | Cause | What to do |
| --- | --- | --- |
| `keycloak.rights-missing` | One of `view-users`, `view-realm`, `view-clients` is not there | Give it |
| `keycloak.identity-can-write` | The reader has another role, is in a group, or may change something | Take it away; see step 4 of section 1 |
| `keycloak.rights-not-proven` | Keycloak doesn't say what the reader may do | Check the roles and the version |
| `keycloak.fine-grained-permissions` | The realm uses, or has used, fine-grained permissions | Not supported |
| `keycloak.secrets-visible` | Keycloak shows a client's secret to those who only look | Update Keycloak, then change the secrets that this role could see |
| `keycloak.version-not-supported` | This version ignores a condition the connector needs | Update Keycloak |
| `keycloak.realm-mismatch`, `keycloak.realm-changed`, `keycloak.other-issuer` | Not the expected realm, a realm made again while it was read, or an issuer of another name | Check the address; a new realm is a new source |
| `keycloak.unauthenticated` | Wrong secret, client off, or the scope `kc-admin-api` is missing | See section 1 |
| `keycloak.tls` | The certificate is not trusted or has another name, or the server doesn't offer TLS 1.3 | Check `ca-file`, `server` and the server's protocols |
| `keycloak.too-many-requests` | Over `max-requests` | Raise it, or a larger `page-size` |
| `keycloak.too-many-observations` | Over `max-observations` | Raise it |
| `keycloak.answer-too-large` | One answer is over 8 MiB, a fixed limit | A **smaller** `page-size`. An answer without pages, such as the content of a composite role, has no remedy |
| `keycloak.reader-keeps-sessions` | The reader's client has refresh tokens on | Step 6 of section 1 |
| `keycloak.directories-changed` | A directory was added, removed, turned on or told to delete accounts while they were read | Run it again |
| `setting.read-accounts-without-read-trusts` | `read-accounts` needs `read-trusts` | Turn both on |
| `keycloak.administrative-realm` | `realm` is `master` or `identivyr-admin` | Name the company's realm |
| `keycloak.forbidden`, `keycloak.unexpected-status`, `keycloak.invalid-response` | Keycloak, or a proxy in front of it, answered something else than expected | Check the proxy, the rights and the version |

These leave the run partial. What was read is published, and nothing is held to be gone from the entry:

| Problem | Cause |
| --- | --- |
| `keycloak.accounts-left-out` | Keycloak counts accounts that it doesn't list, for example those of a directory that was removed, which it deletes when asked. The next run is usually complete |
| `keycloak.directory-deletes-accounts` | A directory in use deletes the accounts it no longer has. No account was asked for: see section 5 |
| `keycloak.unknown-user-store` | A user store in use is not of the type `ldap`, and nobody knows what reading does there. No account was asked for |
| `keycloak.members-by-directory`, `keycloak.roles-by-directory` | A directory mapper that isn't in the mode `IMPORT`: asking would make Keycloak copy accounts |
| `keycloak.accounts-not-stored` | Accounts that Keycloak doesn't keep (import turned off) |
| `keycloak.unreadable.…` | That part was refused, or went away while it was read. Without `view-identity-providers`, only the providers are missing |
| `keycloak.invalid-record` | A record that can't be recorded faithfully, such as a name with control characters |

## 5. Before you turn on a setting

### `read-trusts` and `read-clients`: secrets in free fields

Keycloak masks the fields that it knows to be secret, but **not a secret that somebody wrote elsewhere**: an attribute of a client, a field added to an identity provider's configuration, or a plain-text field of a directory, such as its user filter. Keycloak has no form of these answers without them, so such a value crosses the connector's memory. It is skipped, and never becomes an observation, a log line or an error. Look first for secrets in those places.

Leaving a setting off doesn't take the right away: `view-users` and `view-clients` are needed in any case. On a version of Keycloak with a defect, `view-clients` alone may be enough to see secrets.

### `read-accounts`: what Keycloak does when asked

Keycloak checks an account with its directory every time it answers with it, whoever asks. A discovery asks for all of them at once.

| Account | What Keycloak does | What the connector does |
| --- | --- | --- |
| Gone from its directory, with **Remove invalid users during searches** on (the default) | Deletes its copy, with the roles, groups and credentials given in Keycloak | **Asks for no account**: `keycloak.directory-deletes-accounts` |
| Gone from its directory, with it off | Keeps it and answers it as disabled, while its database still says enabled | Records it as disabled |
| Moved in its directory | Corrects the place (`LDAP_ENTRY_DN`) that it keeps. No setting stops this | Nothing: it can't be known before |
| Tied to a directory that is no longer in the realm | Deletes it, whatever the settings. Only a restored or edited database has such accounts | Nothing: it can't be known before. The run is partial (`keycloak.accounts-left-out`) |

Before you turn it on:

1. In Keycloak, turn **Remove invalid users during searches** (`removeInvalidUsersEnabled`) off for every directory in use. Then accounts that left stay until you delete them: decide who does.
2. Check that no account is tied to a directory that was removed. An administrator's list of users would delete them too, so look in the database:

   ```
   select count(*) from user_entity u
    where u.federation_link is not null and not exists (select 1 from component c where c.id = u.federation_link);
   ```

3. Accept that the place kept of moved accounts is corrected.

The connector looks at the directories before the first account and after the last. If somebody turns the deletion on and off again between the two, it doesn't notice.

If the realm keeps its events, each run leaves the reader's sign-ins there, with any setting.

**Turning a setting off deletes nothing.** What was collected stays, and the report goes on showing it with the time it was observed.

## 6. The trust report

```
java -jar core-app.jar trust-report --spring.config.additional-location=file:core.yml \
  [--identivyr.trust-report.format=json|text] [--identivyr.trust-report.source=<key>]
```

It reads the last discoveries with the core's own configuration and writes nothing to the database. The report goes to standard output, or to the file named by `IDENTIVYR_TRUST_REPORT`; an existing file is replaced.

| Exit status | Meaning |
| --- | --- |
| 0 | Written, **even if no realm was read**: `missing` says so |
| 3 | Refused, no report. The reason is on standard error: `option-not-valid`, `unknown-or-not-a-keycloak-source`, `too-many-items-use-source-to-narrow` or `time-limit` |
| 1 | Failed. Don't use what was written |

Fields of `trust-report/1`:

- **`limits`**: what the report doesn't say.
- **`sources`**: each realm, with its issuer, its identity, whether trusts, accounts and clients are read, and in `effects` what reading its accounts may have changed in Keycloak.

  These say what some discovery **asked for**. After you turn a setting off they stay as they were: look at `observed_at` and, after six hours, at `entry-stale`. They are also there when the connector gave up before it asked Keycloak for any account (`keycloak.directory-deletes-accounts`, `keycloak.unknown-user-store`): the problems of the run say so.
- **`missing`**: what was not read, before the list. An empty list never means "trusts nobody".
- **`trusts`**: one row for each trust, with `trusts`, `id`, `facts`, `certainty` (`observed` or `uncertain`), `proof` (the observed relationship or object), `run`, `observed_at`, `consistency` and `coverage`.

| `trusts` | Also has |
| --- | --- |
| `identity-provider` | `linked_accounts` or `not_counted` |
| `directory` | `imported_accounts` or `not_counted`; `observed_directory` |
| `client-with-service-account` | Nothing more; only with `read-clients`. Its `proof` is the client itself; which account it uses is not read |

`not_counted` stands where a number would mislead: `accounts-not-read` if no discovery asked for accounts, `accounts-not-read-completely` if one did and can't prove that it has them all, because the entry was partial or changed while it was read.

**A row is not a trust in use.** Providers, directories and clients that are turned off are listed too: look at `enabled` in `facts`. A provider with `link_only` doesn't let anybody in by itself; it only links accounts that exist.

### How large a realm

The report refuses to run over `identivyr.access.loading.max-items`, 100,000 by default (`too-many-items-use-source-to-narrow`). Each account with an `objectGUID` counts once, and once more if it is found in a domain, so a federated realm of about 50,000 accounts can be refused. `source` helps only when there is more than one realm; with one, raise that setting and the core's memory.

### Which directory it is

`observed_directory` compares the `objectGUID` that Keycloak keeps of each imported account with the accounts of the Active Directory domains that IDENTIVYR observes:

| `state` | Meaning |
| --- | --- |
| `proven` | At least one identifier was found, and all those found are in one domain. `domains` has its SID, `identifiers_found` and `identifiers` say how many of how many |
| `not-proven` | With a `reason`: `no-directory-observed` (none was ever read), `no-account-with-an-identifier`, `no-identifier-found`, or one of the two reasons of `not_counted` |
| `contradictory` | The identifiers are in different domains. No domain is chosen |

`computers` counts the computers among those found. In Active Directory a computer is also a user, and the usual filter of a federation imports it.

Whoever can write to Keycloak's database can also write such an identifier. The link is between accounts, never with a person.

### Reasons in `missing`

| Reason | Meaning |
| --- | --- |
| `no-realm-read`, `source-never-read` | No realm, or a configured one that was never read |
| `trusts-not-read`, `accounts-not-read`, `clients-not-read` | No discovery ever asked for them. Nothing is known of them, and the report counts nothing |
| `service-accounts-undetermined` | So many accounts have the name of a client's service account. Whether they are is not read |
| `entry-not-covered` | The core's policy doesn't allow this type |
| `entry-…` | A type that was not read completely (such as `entry-partial`), or not recently (`entry-stale`) |
| `provider-configuration-not-read` | An identity provider of a type the connector doesn't know |
| `run-in-progress` | A discovery is open |

## 7. Personal data

**With `read-accounts` off, which is the default, none of these data is collected.**

| Data | Collected | Note |
| --- | --- | --- |
| Username | Yes | Often made from a person's name. Not if it contains `@`: then only `username_withheld` |
| Creation date, enabled or not | Yes | |
| Groups, roles and linked providers of an account | Yes | |
| `objectGUID` of the directory account | Yes | Proof of the link with a domain |
| Name, surname, email address | **No** | Skipped while the answer is read |
| Free attributes, the account's DN, its identifier at an external provider | **No** | Skipped, or not asked for |

They are kept without an end, like every observation. The report counts accounts and names none.

## 8. Limits

- Fine-grained permissions, organizations, authentication flows, client scopes and token mappers are not read. Who may enter which application is not worked out.
- An account of a directory that never signed in may not be in Keycloak yet, and can still enter.
- Trusts between Active Directory domains, and those of Kubernetes towards external issuers, are not read.
- A run reads everything twice and compares. A change made and undone between the two readings isn't seen.

**Risks that nobody has accepted:**

1. **A secret in a free field crosses the connector's memory.** With `read-trusts`: a field that an identity provider's type doesn't declare, or one that a user store declares as plain text, **also when clients are not read**. With `read-clients`: a free attribute of a client.
2. **`view-clients` is a wide right**, and is needed with every setting off. On a version of Keycloak with a defect it may be worth the clients' secrets. The check on the reader's own client covers the known defects only.
3. **Reading accounts can change them** (section 5): the place of who was moved, and the end of accounts whose directory was removed, with their roles and credentials. Between the two looks at the directories, somebody can also turn the deletion of missing accounts on and off again; the accounts gone from the directory in that time are then deleted, and the run doesn't notice.
4. **New personal data** are kept without an end: usernames, creation dates, group memberships, and the identifiers of directory accounts.

## 9. The laboratory

`infra/enterprise-keycloak-lab/` starts a second Keycloak with a realm, a database, credentials and networks of its own, and no published port. It is another Compose project than the administrative Keycloak, and its scripts never touch that one.

```
IDV_LAB_PROJECT=identivyr-mine infra/admin-plane/admin-plane.sh keycloak-lifecycle   # everything, then teardown
IDV_LAB_PROJECT=identivyr-mine infra/admin-plane/admin-plane.sh keycloak-discover    # the scenario on running labs
infra/enterprise-keycloak-lab/keycloak-lab.sh                                        # its commands
```

The scenario makes the realm again at the start, and the store stays bound to the old one: before you repeat it, run `admin-plane.sh reset`.

It compares what was published with Keycloak's administrative API **and** with its database, both ways, with nothing asked for, with trusts, with everything, federated, and in pages of two. It checks that:

- Keycloak's database is the same before and after a run, apart from sessions and events; also when a client has lost its service account;
- after one person was moved in the directory and another left it, only the place of the first changed;
- an account tied to a removed directory is deleted while it is read, and the run says it is partial;
- a directory that deletes accounts, and a reader for which Keycloak keeps sessions, are refused before any account is asked for;
- only the listed addresses were asked for;
- after `rotate`, the old secret and a token issued with it are refused, and a run with the new one finds the same facts;
- each right taken away or added gives the result of section 4;
- a change while reading gives a fuzzy type;
- none of the secrets put in every place of the realm that can hold one is in the platform's database, the logs or the reports.

### A larger realm

`admin-plane.sh keycloak-volume [USERS GROUPS ROLES]` makes a generated realm, reads it twice and compares it like the scenario. Measured with everything asked for, 12,000 accounts, 500 groups and 300 roles, on a cloud machine with 4 processors, with a heap of 512 MiB for the core and 384 MiB for the whole read-plane container:

| Measure | Value |
| --- | --- |
| First run | 70 s, 3,947 requests |
| Run with nothing changed | 47 s, 3,947 requests |
| Published | 12,870 objects, 36,591 relationships; no difference from the API or the database |
| The core's highest resident memory | 323 MiB |
| `trust-report` | 2 s, without a directory to compare |

The times depend on the machine: an earlier run on such a machine took 329 s and 216 s, while other work was running for part of the first run.

The realm wasn't federated. A large federated realm was not measured; expect it to be slower, because Keycloak also asks the directory.
