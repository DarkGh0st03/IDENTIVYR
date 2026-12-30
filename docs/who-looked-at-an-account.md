# Who looked at an account

- **What it is:** the ledger says which account, or which person, each reading was about. Whoever knows the account can find who looked at it and when.

## 1. Search

With a role that reads the ledger, `platform-auditor` or `platform-admin` ([roles](administrative-roles.md)). The auditor cannot open accounts, so somebody else has to give them the identifier.

In the console: Audit, "Search the ledger", "Who looked at an account, a group or a person". The page adds up the numbers of §2 and says what they allow. With the API:

```bash
curl -s -G -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/admin/audit-events \
  --data-urlencode objectSource=corp-ad --data-urlencode objectType=ad.user --data-urlencode objectNativeId=THE-IDENTIFIER
```

`objectSource`, `objectType` and `objectNativeId` go together, and the identifier is the one of the source, not the name that a person sees. For a person use `objectIdentity` alone, with the identifier that the identity pages show. The other filters can be added: who, when, outcome.

**Opening a person shows their accounts,** and that reading is recorded under the person. The neighbours of their HR record show their relationships and lead to the person, and are recorded under that record. To know who looked at somebody, make a search for each: the person, their HR record (type `hr.employee`), and every account.

## 2. What the answer allows you to say

One request examines at most 25,000 numbers. Go on with `nextAfter` until `complete` is true, and add up two numbers of `search`:

| Number | What it counts | Why it is there |
| --- | --- | --- |
| `otherKeys` | Readings of the same source named with a key that this core does not have. For a person, of any person | Any of them can be of this account |
| `unnamed` | Readings of one object of the same source that do not say which: those of before this version, or of an older program used again | The same |

- **Both zero, and `complete` true in the last part:** "no reading of this account by these routes is recorded". Only if the search started from position 0 and had no other filter: **the two numbers follow the other filters too**, and with one of them the sentence has to name it.
- **Only with the exact identifier.** The search does not check that the account exists. A misspelt one, or one in capitals, also gives no result and two zeros. Copy the identifier from the source or from the page of the account; an auditor who cannot open accounts asks for it.
- **Otherwise:** "not found, and N readings do not say".
- **Never "nobody looked at it".** §3 says why.

**From when it holds:** from the first start of this version. Rows written before are not changed. If an older program is used again, its rows do not say which account: that is why `unnamed` is counted, and why the first new row is not a safe date.

For an identity `unnamed` is always 0: the older rows have its identifier in clear, and the search finds them.

## 3. What is not found

1. **Lists.** Whoever pages through objects, relationships, the inventory, the findings or the neighbours of another object sees accounts that the ledger does not name. A row says what was asked, not everything that was shown.
2. **Questions about access.** They record a plain digest of the question. The search does not find them.
3. **Findings and corrections.** `governance/findings/{id}` and a proposed correction record the key of the finding, a plain digest of rule, source, type and identifier. For a finding that was read, and a proposal that was refused, a search with that key as `targetId` finds the row. A proposal that succeeded is recorded under the number of the operation: the key of the finding, the namespace and the name of the binding are in its content, which no search looks into. `governance/changes?finding=…` does not record which finding.
4. **`GET /remediations` and `/remediations/{operation}`** leave no row.
5. **The report commands** (`access-report`, `owners-report` with a person, and the others) leave no row in this ledger that says who was looked at.
6. **A reading that ends with an error of the database** leaves no row, and a refusal for capacity can leave none if the ledger does not answer. They give no data.
7. **Whoever does not go through the core:** in its database, in a copy of it, or on the pages of the approval authority, which show the accounts of the corrections.
8. Whoever controls the core can leave a row out, or write a false one.
9. **`GET /access/credentials` and `GET /governance/non-human-identities`.** For the credentials of one object the row says that one was asked for (`oneObject`), and not which. For a search by name of the non-human identities it says that `name` was used, and not the text. The numbers of §2 do not count these rows.

## 4. The keys

`infra/admin-plane/.secrets/core-viewed-objects/viewed_object_keys`, readable by its owner only. The variable `IDENTIVYR_VIEWED_OBJECT_KEYS_FILE` tells the core where it is.

**`admin-plane.sh bootstrap` makes the first key. Copy the file, and keep the copy apart from those of the database.** Whoever has both can look for every account they know. Without the key, nobody can look for any.

```bash
python3 infra/admin-plane/maintenance.py list-viewed-keys                    # names and number of rows, never the keys
python3 infra/admin-plane/maintenance.py rotate-viewed-key                   # then restart the core, and copy the file again
python3 infra/admin-plane/maintenance.py forget-viewed-key NAME --destroy    # cannot be undone; then restart the core
```

- **Rotation** puts a new key first. The older ones still search. At most eight.
- **Destruction** ends the link between the rows of that key and the accounts, from the restart: until then the core has the key in memory. Destroy the copies of the file too.
- The core reads the file only at the start.
- The key that writes cannot be destroyed: rotate first.

## 5. When the core does not start

`APPLICATION FAILED TO START`, with the name of the file and the reason.

| Reason | What to do |
| --- | --- |
| It is missing, and this installation never had one | `admin-plane.sh bootstrap` |
| It is missing, and there was one | Put it back from its copy. `bootstrap` refuses to make another when the ledger has rows of the lost one |
| The key is lost for good | `maintenance.py create-viewed-key --without-the-old-rows`. The older rows stay, are counted in `otherKeys`, and can never be searched again |
| A line is wrong | Put the file back from its copy. Do not write keys by hand |

If the database does not answer, `bootstrap` cannot know whether there was a key: it makes one and warns.

## 6. Upgrade, copy and restore

- **Upgrade:** run `bootstrap` before starting the new core, as the [steps](hardening.md#12-upgrade-from-v10) already say. There is no migration.
- **Searches that change:** the new readings of one object are no longer under `targetType=source_system` or `targetType=identity`. Whoever has such a search adds `observed_object` and `observed_identity`.
- **Restore:** it warns if the ledger has rows of keys that are not in the file, and names them. Put the file of that time back; if a newer key is there, keep it first and add the older ones below.
- **Back to an older program:** it reads and verifies the new rows, and writes rows that do not say which account.

## 7. Personal data and risks, not accepted

| Data | Of whom | Where | How long | Who can link it |
| --- | --- | --- | --- | --- |
| Name with a key of the account or identity that was looked at | Whoever was looked at | The core's ledger and its copies | Without end | Whoever can search, or has the ledger and the key |
| That one person looked at another | Both | The same row | The same | The same |

1. **Smaller than before, not gone:** a person can still be followed. Now it leaves a trace, except for the ways of §3.
2. **A lost key** makes its rows useless for a search.
3. **The names are not anonymous.** The rows of one account have the same name. Whoever can read the ledger and open an account finds their own row, and so those of the others. In the ledger, a plain digest recorded in the same minutes (§3, points 2 and 3) can say which account it was, also after the key is destroyed; a proposed correction has the namespace and the name of the binding in clear. So can the source, the time and the number of entries.
4. **The older rows of an identity** can still be recomputed from employee numbers.
5. The parameters of a search are in the address of the request. A proxy that logs whole addresses keeps them.

## 8. Evidence

| What | How |
| --- | --- |
| The names | `ViewedObjectsTest`: values computed apart with Python; text moved between the parts, other sources and types, invalid Unicode, every wrong file |
| The readings | `ViewedObjectsIT`, whole cores on PostgreSQL: twelve answers of the four routes, each with its row; with the ledger closed, twelve times 503 and no body; the account and the key looked for in every row and in the whole log |
| The search | The same: one account and not another, rows of an older program, rotation, a missing key, 19 wrong requests |
| The commands | `infra/admin-plane/tests/test_viewed_keys.py`: an interrupted rotation, the ninth key, the key that writes, no key printed |
| On a running lab | `infra/admin-plane/viewed_keys_check.py`: a core of before, the upgrade, rotation with the core running, destruction, a restore without the key |
| Deliberate faults | `tools/mutation/viewed_objects.py`: 50, all detected, and one control that changes nothing and passes. In the first run one was missed, a history that disagrees, whose refusal looks the same with and without its record, and one did not compile and was written again |

**Time at Medium** (`NeighbourPerformanceIT`, opt-in: 25,100 objects and 50,000 relationships for each of four sources, core with a heap of 512 MiB, 4 logical CPUs, over HTTP), two runs before and two after this change, in turn, on the same host. The range is that of the runs and of the two moments measured:

| Request | Before: median, 95% (ms) | After: median, 95% (ms) |
| --- | --- | --- |
| Neighbours of a group, 200 entries | 58-66, 68-84 | 58-66, 70-79 |
| The groups of one account | 15-17, 19-23 | 16-19, 18-22 |
| Four requests at once, 200 entries each | 99-129, 131-174 | 106-130, 137-198 |
| 25,000 numbers of the ledger, searched for one account | | 34-40, 43-44 |
| The same, searched for one actor | | 11-13, 16-18 |

No difference beyond the noise of the host. The identity routes were not measured.

**Not tried:** a real installation, an account whose readings fill a ledger of millions of rows, and Windows.
