# Demonstration

About 15 minutes. A ServiceAccount receives a permission that nobody approved. IDENTIVYR finds it, one person proposes its removal, another approves it, the executor removes it, and IDENTIVYR verifies whether the access is really gone.

One script drives it: `infra/demo/demo.py`. It never decides for a person.

## What is real and what is not

| Step | Done by |
| --- | --- |
| Reading HR and the cluster | The product: read plane and core |
| Finding the difference from the approved state | The product: governance rules |
| Sending the proposal | A person, on the finding's page in the console; the core writes the proposal. **If you do not start the console, a stand-in for that page:** the script opens the console's sign-in and sends the request with that person's token |
| Confirmation and approval | Two people, in the product's Approval Authority, each with a second factor |
| Deletion | The product: executor, with a signed permission for one attempt |
| Verifying the access afterwards | The product: the access verifier asks the cluster, the read plane reads it again, and the core concludes |
| Closing the finding | The product: a new reading and a new evaluation |

The script prints `STAND-IN` if it takes the place of the console. It also starts the commands that a schedule or an operator would start: readings, evaluations, the executor and the verifier. It never sees a password or a code of a second factor.

## 1. Prepare

Complete steps 1 to 5 of [Install from zero](getting-started.md), in the same shell. Then:

```bash
infra/demo/demo.py start
```

It creates the identities of discovery, executor and verifier in the cluster, takes the RoleBindings that exist now as the approved state, starts the core and the Approval Authority, and makes a first evaluation. It ends with `Ready` and the address of the approval pages.

In an organization, people write the approved state and review it. Here it is copied from the lab, so that the only difference is the one that the demonstration makes.

**Start the console,** in another shell. It needs Node.js:

```bash
cd frontend
npm ci
npm start
```

It answers at `http://localhost:4200/` after about a minute. Run a case only when the page opens: until then the script takes the place of the console and uses its address. Without Node.js, leave it out: nothing else may use that address, and step 3 has one page less to look at.

Prepare two browser profiles, or a normal and a private window: one for `idv-admin`, one for `idv-approver`. Two accounts in the same window would share one session.

**Expect to sign in more than once.** The console and the approval pages ask for a sign-in each, and every proposal and every decision needs a recent one. A code of the authenticator app works once: if it was just used, wait for the next, up to 30 seconds.

## 2. The permission is found and removed

```bash
infra/demo/demo.py run successful
```

| Step | What to look at |
| --- | --- |
| 1 | `idv-demo-unapproved` lets the ServiceAccount `idv-demo-reports` read Secrets. The cluster answers `yes` |
| 2 | A new finding of rule G03: this RoleBinding is not in the approved state |
| 3 | The script prints an address and waits. As `idv-admin`, open it and sign in. The console shows the finding: choose **Propose its deletion…**, read what it says, then **Send the proposal**. The core writes the operation from what it observed. It gives nobody a right. If the core wants a newer sign-in, the page says so: sign in again, then propose again. Without the console, signing in is enough |
| 4 | The script prints another address and waits. As `idv-admin`, open it and choose **Confirm my request**. The script prints the address again. As `idv-approver`, open it, read what will be deleted, and choose **Approve this deletion** |
| 5 | The executor made one attempt, and the cluster acknowledged it. The core says `VERIFYING`: a deletion is not yet a result |
| 6 | Three conditions, each with evidence that began after the deletion: the RoleBinding is absent, it was not created again, and the cluster denies the access. All three `SATISFIED`: the conclusion is `VERIFIED` |
| 7 | A new evaluation closes the finding. In the console, **Corrections** shows the whole course, the document and the evidence of the result |

Before you approve, look at the page of `idv-admin` once more: it offers no approval. Whoever asks cannot approve. If the last sign-in is more than 5 minutes old, the page asks for a new one before the decision.

To see a refusal, run the case again and choose **Reject**: nothing is deleted, and the script ends with `NOT COMPLETED`. The RoleBinding, and the access with it, stays in the cluster until the next case or `demo.py stop`.

## 3. The object is gone, the access is not

```bash
infra/demo/demo.py run access-remains
```

The steps are the same. This time the ServiceAccount, `idv-demo-batch`, also has an approved RoleBinding to the same role. The deletion succeeds and the finding closes, but the cluster still allows the access. `accessRemoved` is `VIOLATED`, the conclusion is `NOT_SATISFIED`, and the evidence names the RoleBinding that still gives it. A deleted object is not a removed access. For this reason the last word belongs to a question about the access, not to the outcome of the deletion.

## 4. When it cannot be known

```bash
infra/demo/demo.py run undeterminable
```

The steps are the same. This time the role allows every verb, written as `*`. The RoleBinding is deleted, but a wildcard also stands for verbs that nobody can list, so nobody can ask the cluster about all of them. `accessRemoved` is `UNDETERMINED`, with the reason `WILDCARD`, and the conclusion is `PARTIALLY_VERIFIED`. The product says what it does not know. It does not call the removal verified.

## 5. End

```bash
infra/demo/demo.py stop
```

It stops the two processes that it started and deletes from the cluster the objects named `idv-demo-*`, then its private files. The history of the findings and of the decisions stays in the databases until the lab is torn down. The logs stay in `.lab-data/<project>/demo/`.

## What the demonstration does not show

- It uses one cluster with synthetic data. It says nothing about size, speed or production use.
- It removes one kind of permission: a RoleBinding with one ServiceAccount as its only subject. The product changes nothing else.
- The verification is about the permissions that the role gave, at the moment of the question. It does not say that the ServiceAccount has no other access.
- An approval is as good as the two people who give it. The authority accepts only accounts that an operator has declared, and believes the declaration: one person declared as two counts as two.

If a step ends with `NOT COMPLETED`, see [Troubleshooting](troubleshooting.md).
