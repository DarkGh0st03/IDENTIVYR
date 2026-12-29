# Governance, approval and removal

How to declare the approved state, read the findings, propose and decide a removal, run the executor, and verify the result. The [demonstration](demo.md) shows all of it at work. This page is for whoever wants to do it by hand or change it.

## 1. Declare the approved state

The approved state is one JSON file. IDENTIVYR reads it and never writes it: keep it under version control and review its changes, because whoever can change it decides what is a violation.

`demo.py start` writes a complete example in `.lab-data/identivyr-admin/demo/declarations.json`. This is its shape, with one entry of each kind:

```json
{
  "schema": "identivyr.governance-declarations/v1",
  "id": "example",
  "version": 1,
  "people": "hr",
  "directories": ["corp-ad"],
  "clusters": ["k8s-lab"],
  "nonHumanOwners": [
    {"source": "k8s-lab", "type": "k8s.service-account", "namespace": "idv-ns-2", "name": "reports", "owner": "E000001"}
  ],
  "roleBindings": [
    {"source": "k8s-lab", "namespace": "idv-ns-2", "name": "reports-read",
     "roleRef": {"kind": "Role", "name": "reader"},
     "subjects": [{"kind": "ServiceAccount", "namespace": "idv-ns-2", "name": "reports"}]}
  ],
  "privilegedGroups": [
    {"source": "corp-ad", "name": "grp-admins", "members": [{"type": "ad.user", "name": "a.rossi"}]}
  ],
  "exceptions": []
}
```

- Every key of the example is required. The only optional ones are `rules` (below), and `id` for a member of a privileged group. A repeated key is refused.
- `people`, `directories` and `clusters` are names of sources, as the core's configuration spells them. A source that was never read is refused: it would look clean.
- `owner` is an employee number.
- Increase `version` at every change. Each evaluation keeps the version and the digest of the file, not the file.

| Rule | Reports |
| --- | --- |
| G01 | An enabled directory account whose holder has left |
| G02 | A non-human identity without a valid owner |
| G03 | A RoleBinding that is not declared, or differs from its declaration |
| G04 | A member of a privileged group who is not declared. Where the product cannot be sure of a membership, it says that it is not evaluable |
| G05 | What the other rules could not evaluate |

**Exceptions.** To accept one finding for a time, copy its `findingKey` and its `condition`, and add `reason`, `approvedBy` and `expiresAt` (UTC). It covers that condition only: if the problem changes, it is reported again. The finding stays visible with its exception. The product does not check that `approvedBy` is a real person.

**Stopping a rule, or changing its severity.** Add `rules` to the file:

```json
"rules": [
  {"rule": "G02", "enabled": false, "reason": "owners are being collected", "approvedBy": "E000001"},
  {"rule": "G03", "enabled": true, "severity": "MEDIUM", "reason": "laboratory cluster", "approvedBy": "E000001"}
]
```

`severity` may be left out: the rule then keeps its own. A stopped rule closes nothing: its open findings stay open, not verifiable, with the reason `rule-disabled`. It is stopped for all its sources. G05 cannot be stopped. The console shows it as "Switched off".

## 2. Evaluate

Evaluate after a discovery was published. With the files that the demonstration wrote:

```bash
IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/demo/core-runtime \
IDENTIVYR_GOVERNANCE_DECLARATIONS=.lab-data/identivyr-admin/demo/declarations.json \
  java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar governance-evaluate \
  --spring.config.additional-location=file:.lab-data/identivyr-admin/demo/core.yml
```

It evaluates once, stores the result and ends. Exit status 0 means recorded. 4 means recorded, but [a source exceeded a limit](#a-source-that-exceeds-a-limit), and what depends on it was not judged. 3 means refused with nothing recorded, and the reason is a code on standard error. 1 means failed.

To repeat the discoveries and the evaluation at an interval, use [periodic.py](architecture.md#at-an-interval). It is a program beside the product. Your installation must start it, and must renew the credentials that expire, such as the token of the cluster.

A `platform-admin` reads the findings in the console, under **Findings**, or through the API, `GET /api/v1/admin/governance/findings` ([API reference](api-reference.md)). Nobody can close or assign a finding there. Every answer says how many controls and objects could not be evaluated: a list without findings alone does not mean that all is well. In the lab, without a token, the open ones are also in the database:

```bash
docker compose -p identivyr-admin -f infra/admin-plane/compose.yaml exec -T -u postgres platform-db \
  psql -d identivyr -c "select rule, severity, change, object_source, object_id from identivyr.governance_finding where open order by rule"
```

| Change | Meaning |
| --- | --- |
| `OPENED`, `UNCHANGED`, `CHANGED` | The problem was seen in this evaluation |
| `NOT_VERIFIABLE` | It was open, and now nobody can tell. It stays open |
| `CLOSED_COMPLIANT` | The object was read again and is as declared |
| `CLOSED_ABSENT` | A complete reading no longer has the object. It may still exist outside what is read |

**Who changed it?** For a RoleBinding with a finding, `GET /api/v1/admin/governance/changes` says whether each observed change came from the correction path (`THROUGH_REMEDIATION`), was made outside it (`OUTSIDE_REMEDIATION`), is no change of the binding (`NO_CHANGE_OBSERVED`), or cannot be determined. It never says who made a change outside the path: that is not observed. See [Observed changes](api-reference.md#observed-changes).

### A source that exceeds a limit

It does not stop the others. What depends on it is not evaluable, and nothing is cut in silence: rule G05 reports its controls, with the reason and the name of the limit, and its open findings stay open as `NOT_VERIFIABLE`. No finding closes because of it. The command ends with exit status 4 and names the source and the limit. Once the source is within the limits, the next evaluation judges it as before.

| Limit | What is not evaluable | Reason |
| --- | --- | --- |
| `access.loading.max-items`, all the declared sources together. Also 10,000 coverage entries together, and `access.loading.max-duration` for each source alone | Every source that was left out | `source-over-bound` |
| `identity.bounds.*`, for each directory alone with the people | Whatever needs to know whose an account of that directory is: G01 | `correlation-over-bound` |
| 1,000,000 steps for one question about a membership, and 1,000 times as many for all those about one directory | G04 on that group, from that question on | `membership-over-bound` |

If the declared sources are together above `max-items`, the largest one is left out, then the next, until the rest is within it. The people are left out only if they do not fit alone, because the other sources are judged with them. Of a cluster only service accounts, RoleBindings and their subjects count. An object that was deleted still counts.

**Keep the normal total plus the largest source (the people apart) below `max-items`.** Then a source that grows can only leave out itself. Otherwise it can take the place of a larger one. The source of the people is the exception: it is left out last, so if it grows, the others are left out first. If you raise a limit, the core needs more memory. The properties are in the [configuration](configuration.md).

Questions about access do not work in this way: they are refused if what they read exceeds a limit.

## 3. Propose

In the console, open the finding and choose **Propose its deletion…**. Only an open finding of rule G03 can be corrected; for the others the page says why not. You must be a `platform-admin` who signed in with the second factor in the last 5 minutes: otherwise the console asks you to sign in again, and you send the proposal once more.

The console sends the key of the finding and nothing else. Through the API it is `POST /api/v1/admin/remediations` with `{"finding": "G03:…"}`.

The core writes the document from its last complete reading, never from the request, and submits it to the Approval Authority. It refuses when the RoleBinding is not in that reading, has more than one subject, or already has an open proposal. The answer names the reason.

**Corrections** in the console, and `GET /api/v1/admin/remediations`, list the latest 100. If the corrections are switched off in the core, which is the default, the page says so and the API answers `404`. The page of one shows the exact document with its digest, to compare with the authority's page, the course and the evidence of the result. The state goes from `PROPOSED` to `SUBMITTED`, `VERIFYING` and `CLOSED`.

## 4. Decide

The Approval Authority is a separate program with its own database, its own signing key and its own pages, at `http://approval.localhost:8083/approval`. The core can propose. It cannot approve.

| Role | May |
| --- | --- |
| Requester (`idv-admin`) | Confirm or withdraw a request made in their name; revoke its approval; halt all grants |
| Approver (`idv-approver`) | Approve or reject the request of someone else; revoke an approval; halt all grants; lift the halt |

Before you approve:

1. Read "What will be deleted". That part is exact, and the approval is tied to it: any change needs a new operation.
2. Do not decide on "Analysis by the core". The authority shows it and cannot check it.
3. Ask the owner of the namespace. The page cannot prove that the RoleBinding is unwanted.

An approval lasts one hour. **Revoke** stops it for one operation, **Halt all grants** stops everything. A permission that the executor already holds stays usable for at most 60 seconds.

**Whose account each one is.** The authority cannot recognise two accounts of one person, so you declare the people. Under `identivyr.authority.people`, write one entry for each person who requests or approves, with the Keycloak user IDs of all their accounts:

```yaml
identivyr:
  authority:
    people:
      - [<user ID>, <another user ID of the same person>]
      - [<user ID>]
```

An operation is approved only when requester and approver are accounts of two declared people. Without this property nothing can be approved; the page says why. A declaration taken away also stops the operations already approved. The authority believes what you write: two accounts of one person on two lines count as two people. If Keycloak's accounts are made again, their IDs change: add each new one to the same person, next to the old one. The older property `same-person` no longer exists, and the authority does not start while it is there.

**Protected namespaces.** If IDENTIVYR, or anything else that must never lose access, runs in a namespace whose name does not begin with `identivyr` or `kube-`, write it in both places: `identivyr.authority.protected-namespaces` for the authority and `kubernetes.protected-namespaces` for the executor. The first protects the bindings in the namespace, the second the access of its service accounts. A name that the program does not know in its configuration file (for the authority, under `identivyr`), or a text that cannot be a namespace, stops the start. **A protection can still be missing without an error.** Both accept a valid but wrong name, such as `platfrom`. Both ignore, without a word, a variable whose name does not begin with `IDENTIVYR_`, such as `IDENTVYR_…`, and one that begins with it but does not have `PROTECT` in the name, such as `IDENTIVYR_PROTCTED_NAMESPACES`. The authority checks every name that begins with `IDENTIVYR_AUTHORITY_`; the executor ignores them, because they are not its own. The authority also ignores a list written outside `identivyr` in a file. After every change compare both lists with `kubectl get namespaces`. The authority writes its own in the log at the start.

**The record of the decisions** is a hash-chained ledger. To check it:

```bash
IDENTIVYR_APPROVAL_SECRETS_DIR=infra/admin-plane/.secrets/approval-runtime \
IDENTIVYR_APPROVAL_DB_URL=jdbc:postgresql://127.0.0.1:15433/approval \
  java -jar backend/apps/approval-authority-app/target/approval-authority-app-0.1.0-SNAPSHOT-exec.jar verify-ledger
```

Exit status 0 means intact, 1 not intact, 2 not readable. It cannot detect that the newest events were cut off, or that everything was rewritten by whoever controls the database server.

## 5. Remove

The executor makes one pass and ends. It asks the authority for work, checks the signed permission, reads the RoleBinding again, and deletes it only if it is exactly the approved one. It never retries blindly: after an answer that was lost, it looks at the cluster first.

The demonstration runs it for you. Its configuration is `.lab-data/identivyr-admin/demo/executor.properties`. By hand, while the demonstration is running:

```bash
infra/kubernetes-lab/kubernetes-lab.sh executor-token
install -m 600 infra/kubernetes-lab/.secrets/executor/kubernetes_token infra/admin-plane/.secrets/demo/executor-runtime/
IDENTIVYR_EXECUTOR_CONFIG=.lab-data/identivyr-admin/demo/executor.properties \
IDENTIVYR_EXECUTOR_SECRETS_DIR=infra/admin-plane/.secrets/demo/executor-runtime \
  java -jar backend/apps/executor-app/target/executor-app-0.1.0-SNAPSHOT-exec.jar execute
```

The token lasts 10 minutes.

| Exit status | Meaning | Do |
| --- | --- | --- |
| 0 | Nothing left to do or to report | – |
| 2 | Wrong configuration; nobody was contacted | Read the message |
| 3 | The outcome of an attempt is not known | Wait 75 seconds and run it again |
| 4 | The authority does not answer, or refused a report | Start the authority, run it again |
| 5 | The executor's database does not answer, or another executor is running | – |
| 6 | The local halt is in force | Remove the halt file |

| Outcome in the authority | Meaning |
| --- | --- |
| `APPLIED` | The cluster acknowledged the deletion |
| `FOUND_ABSENT` | It is gone, and nobody can tell whether this attempt removed it |
| `PRECONDITION_CHANGED` | It is no longer what was approved. Nothing was changed |
| `REFUSED` | The executor never does this: a protected object, or a namespace that it does not cover |
| `NOT_APPLIED` | It is still there. Another attempt may follow |
| `UNKNOWN` | Not known. No other attempt starts until the cluster was read |

**To stop the executor on its own machine**, create the file named by `executor.halt-file` in its configuration. While it exists, nothing new starts.

**If it stays at 3**, look at the RoleBinding on the cluster. If nobody can tell any more, run the same command with `abandon <operation-id>` instead of `execute`, and revoke the approval in the authority. The operation is never attempted again.

## 6. Verify

The outcome of the executor is not the result. The core concludes on three conditions, and only on evidence that began at least 10 seconds after the outcome:

| Condition | Evidence |
| --- | --- |
| `bindingAbsent` | A new complete discovery no longer has the RoleBinding |
| `notRecreated` | The same discovery has none of that name that gives the same role to the same ServiceAccount |
| `accessRemoved` | The cluster denies every permission that the role gave. The access verifier asks it, with an identity that can do nothing else |

Neither the discovery nor the verifier starts by itself after a removal. By hand, while the demonstration is running:

```bash
infra/kubernetes-lab/kubernetes-lab.sh verifier-token
install -m 600 infra/kubernetes-lab/.secrets/verifier/kubernetes_token infra/admin-plane/.secrets/demo/verifier-runtime/kubernetes_token_k8s-lab
IDENTIVYR_VERIFIER_CONFIG=.lab-data/identivyr-admin/demo/verifier.properties \
IDENTIVYR_VERIFIER_SECRETS_DIR=infra/admin-plane/.secrets/demo/verifier-runtime \
  java -jar backend/apps/access-verifier-app/target/access-verifier-app-0.1.0-SNAPSHOT-exec.jar
```

Exit status 0 means that every question was asked and delivered, 1 that something waits for the next pass, 2 a wrong configuration, 3 that the core did not answer.

| Conclusion | Meaning |
| --- | --- |
| `VERIFIED` | All three conditions hold |
| `NOT_SATISFIED` | At least one does not. `stillGivenBy` names the bindings that still give the access, if they were found |
| `PARTIALLY_VERIFIED` | The RoleBinding is gone, and the rest cannot be told. `gaps` says why, for example a wildcard in the role, or another binding that gives a part of it on single names |
| `UNKNOWN` | Nobody can tell whether the RoleBinding is gone |
| `NOT_CHANGED` | Rejected, withdrawn, revoked, expired, or concluded by the executor without a change |
| `NOT_ACCEPTED` | The authority refused the document |

Without the missing evidence the verification ends after 24 hours with what it has. The finding is closed by the next evaluation only, never by a conclusion.

## 7. Not in this version yet

- Undoing a removal. To give the access back, someone creates the RoleBinding again and declares it.
