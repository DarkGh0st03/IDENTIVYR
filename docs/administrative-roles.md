# Administrative roles

## 1. Who does what

| Role | For whom | In the console |
| --- | --- | --- |
| `platform-viewer` | Reads what was observed and found, people included | Everything but Audit, no action |
| `platform-operator` | The same, and closes a discovery left open or proposes a correction, with a sign-in at most 5 minutes old | The same, with the action |
| `platform-auditor` | Reads and verifies the record of what was done | Audit and Session only |
| `platform-admin` | Installations from before the three roles. All the rights above | Everything |

- Reading rights add up. **`platform-auditor` also takes away: with it, no other role lets you act in the core.** Do not give it to somebody who also operates.
- **Do not give it to a requester or an approver either.** The authority has roles of its own and does not look at these: there, that person could still confirm or approve.
- The menu follows the roles that you had when you signed in. The console does not decide: an address typed by hand gets the core's answer.
- A role that is taken away stops actions at once. Readings can go on for at most 330 seconds, until the token expires.

A new laboratory has three people: `idv-admin` (`platform-operator`, and requester at the authority), `idv-approver` (approver, no role in the core) and `idv-auditor` (`platform-auditor`). Nobody has `platform-admin`. The first password of the auditor is in `.secrets/initial_auditor_password`.

## 2. Separate roles in an installation that exists

Upgrading the core changes nobody's access: whoever has `platform-admin` keeps it, with the same rights. The roles have to be added to the realm, because Keycloak imports the realm file only once.

**While somebody has `platform-admin`, that person acts and reads the record of it.** The separation begins when the last one is taken away.

1. Stop the core, the authority, the executor and the read planes, and leave the containers running. Copy the databases and Keycloak ([backup](hardening.md#1-backup)). If you come from v1.0, these steps are part of [its upgrade](hardening.md#12-upgrade-from-v10).
2. Create the two new secrets, start the new Keycloak container, apply the migration. The other secrets are kept.

   ```bash
   cd infra/admin-plane
   ./admin-plane.sh bootstrap && ./admin-plane.sh up && ./admin-plane.sh migrate
   ```

   Then start the new core, authority and console. **Do not go on with the old core:** it knows only `platform-admin`, and whoever loses that role is shut out of it.

3. Add the roles, the client that reads the events, and the recording of the changes. No account changes. `auditor` creates `idv-auditor`: leave it out to give the role to an account you have.

   ```bash
   ./admin-plane.sh roles prepare auditor
   ```

4. Give each person their role, then take the old one away. Steps are done in order, and the last of the four roles of a person is never taken away.

   ```bash
   ./admin-plane.sh roles give idv-admin platform-operator
   ```

   Let them sign out and in again. **Session must show `platform-operator` among the roles:** if it opens and does not show it, the old core is still running. Then:

   ```bash
   ./admin-plane.sh roles take idv-admin platform-admin
   ```

5. `./admin-plane.sh roles` alone lists who has which role. It must show nobody at `platform-admin`, and no line `WARN`. It asks Keycloak about each account, a few seconds for each. **`(not directly)`** is a role that comes through a group or from inside another role: it gives the same rights, and has to be taken away there, in Keycloak's own console. The list does not look at the mappers of the clients: whoever administers Keycloak could use one to put a role in everybody's token.

Each call restarts Keycloak, one or two minutes in which nobody signs in: put several steps on one line if you can. The command creates a temporary administrator, because there is no standing one (ADR-033), and the administrator deletes itself at the end. If it says `NOT deleted`, delete that client from the realm `master`.

**To go back,** give `platform-admin` again, with the same command. The core of before reads only that role. Never start it on the migrated database: [restore the copy](hardening.md#2-restore).

## 3. Check it periodically

```bash
./admin-plane.sh administration-checks
```

It runs three commands once, in this order. To repeat them, give the plan it writes to `administration_checks.py`, which has the interval inside. Without `--cycles` it goes on until it is stopped, so its exit status is seen only with `--cycles`.

| Command | Does | Exit status |
| --- | --- | --- |
| `idp-events-collect`, of the core | Copies the changes made in Keycloak into the ledger | 0 complete, 3 complete with a gap, 1 not completed, 2 not configured |
| `core-positions`, of the authority | Prints the positions of the core's ledger that it was told of | 0 printed, 1 not all printed, 2 not run |
| `verify-ledger --identivyr.verify-ledger.positions=FILE`, of the core | Checks the whole chain and each position, and records the outcome | 0 equal and recorded, 1 different, 2 not done or not recorded, 3 nothing to compare |

`administration_checks.py` ends with 0 if all is well, 1 if the ledger **differs**, 2 if its plan is not valid, 3 if something was not done or changes may be missing. The outcome is also in `report.json`, outside the database. Keep an eye on both: **a check that nobody runs leaves no sign.**

- **Different (1).** The reasons are under `differences`, in the output and in the ledger event `ledger.compared`:

  | Name | Meaning |
  | --- | --- |
  | `chain-not-verified` | The chain of the ledger is broken |
  | `position-not-reached` | The ledger ends before a position that the authority keeps: its last events are gone |
  | `other-event` | Another event is at a position: the ledger was written again |
  | `list-cut` | The authority no longer has positions that it had at an earlier comparison: look at the authority |

  Act the first time. None of the four goes away by itself. `report.json` keeps the last run that did not end well under `lastProblem`, also when a later one does. Do not restore or clean anything: stop the core, copy the databases, and look at the numbers in the output. A restore of an older copy looks the same, and **stays different at every later run:** compare the reasons and `firstDifferent` with those written down after the restore.
- **To accept a shorter list,** only after a restore of the authority that you can explain, run the last of the three commands once by hand with `--identivyr.verify-ledger.accept-list=true`. In the laboratory it is `verify` in `.lab-data/PROJECT/administration/plan.json`, with the file `checks/positions.log` of the same directory in place of `{positions}`. The ledger records it as `listAccepted`. It accepts the list, not a ledger that differs.
- **Nothing to compare (3).** The authority was never told of a position: no correction was ever proposed. This is normal in a new installation, and `administration_checks.py` does not count it as a problem.
- **After a good comparison** the running core sends its newest position to the authority, if remediations are on. What can be lost without a sign is then only what came after.
- **`list-cut` compares two things only:** how many positions there are, and whether the last one of the time before is still there. With the core running, the number grows by one after each good comparison. So a position deleted from the middle of the authority's list before the next comparison is not noticed. A ledger that was written again is still found up to the last position of the comparison before: that one has to be there, and is bound to all the events before it. A position that arrived after that comparison can be deleted without a sign, and what the ledger holds after the last position of that comparison is then not protected.

**How long it takes.** On a ledger of one million events, `verify-ledger` with 100,000 positions took 10 seconds and 270 MB of memory, with `-Xmx512m`, on 4 CPUs; with 1,000,000 positions, the most it accepts, 12 seconds and 450 MB. Without positions it took 9 seconds.

### What a gap means

| Name | Meaning |
| --- | --- |
| `admin-events-not-recorded`, `user-events-not-recorded` | Recording is off, or a kind that is needed is not recorded: changes made now are lost. `roles prepare` turns it on |
| `admin-event-details-not-recorded` | The changes are recorded without their details: which role was given is not known. `roles prepare` turns the details on |
| `recording-changed` | Since the last collection somebody turned off the recording, or its details, or changed the realm while the details were off: what they did is not known |
| `admin-events-missing`, `user-events-missing` | An event that was collected is gone, and could not have expired: somebody deleted events |
| `admin-events-expired`, `user-events-expired` | The last good collection is older than the life of the events (30 days). Collect more often |
| `event-not-readable` | An event has a form that the core does not know. The others are collected |

**What nobody sees:** changes written directly in Keycloak's database or made in its realm `master`; and events deleted when none had been collected yet, or when the last one had already expired. An event that Keycloak writes more than ten minutes after its own time, when a later one was already collected, is not found.

In the console, `idv-auditor` finds the changes under **Audit**: search the actions `idp.admin_event`, `idp.user_event`, `idp.events_collected` and `ledger.compared`. An account is shown by its Keycloak identifier, never by name. A role given to a group is about an `idp_group`, and whoever joins has the same identifier under `group`; a role put inside another names the other one under `into`.

## 4. Configuration of the collection

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTIVYR_IDP_EVENTS_SECRETS_DIR` | `/run/secrets/identivyr-idp-events` | Directory of `idp_events_client_secret`. Give it to this command only, never to the core at work |
| `IDENTIVYR_IDP_EVENTS_CLIENT_ID` | `identivyr-event-reader` | The client |
| `IDENTIVYR_IDP_EVENTS_ADMIN_LIFETIME` | `30d` | How long Keycloak keeps the events of the administration, `0` for ever, at least one hour. Keycloak does not tell the reader: **change it together with the realm,** or a deletion can pass for an expiry |

It also uses the core's database settings, `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` and `IDENTIVYR_IDENTITY_PROVIDER_CA_FILE`, as the core does: with another certificate at Keycloak's address it collects nothing and ends with 1 ([channels](channels.md#3-keycloak)). To replace the client's secret, delete `.secrets/idp-events/idp_events_client_secret`, then `bootstrap`, `up` and `roles prepare`.

## 5. Personal data

| Data | Of whom | Where | For how long | Who reads |
| --- | --- | --- | --- | --- |
| Keycloak identifier of who changed an account and of whose account it is, with time and kind of change | Administrators, viewers, operators, auditors, requesters, approvers | Ledger of the core | Without an end | `platform-auditor`, `platform-admin` |
| First name, last name and e-mail in the details of an event | The same | Keycloak's database only | 30 days | Who administers Keycloak, and the client that reads the events |

The core never stores or logs the second row.
