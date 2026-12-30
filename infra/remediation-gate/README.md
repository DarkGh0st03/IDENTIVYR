# Remediation gate (M4-D)

Hostile tests of the verified remediation: deleting one unauthorised RoleBinding after two people have approved it. Laboratory only, on a Kind cluster of its own with audit on. Results, limits and open risks: [security tests of the verified removal](../../docs/security/remediation-tests.md).

```bash
export IDV_KIND=... IDV_KUBECTL=...     # the binaries pinned in ../kubernetes-lab/versions.env
./gate.sh all                           # everything, from nothing to nothing
./gate.sh up && ./gate.sh contracts     # then, as often as needed:
./gate.sh run --cases O,F01             # some cases
./gate.sh run --cases K --repeat 20     # the executor killed at each step
./gate.sh run --negative                # every deliberate fault must be detected
./gate.sh down
```

| File | What it is |
| --- | --- |
| `cases.json` | The catalogue: who attacks, how, expected result, invariants, component needed, status. One case of the project is not published, so the numbers have a gap |
| `audit-policy.yaml` | What the cluster records: user, verb, UID, preconditions and answer of each deletion |
| `gate/invariants.py` | The five invariants, checked on a trace. Knows nothing of how a component works |
| `gate/hostile.py`, `gate/contracts.py`, `contract/` | Documents and grants made in Python, valid and altered, against the merged Java classes |
| `gate/servers.py` | The fault proxy before the API server |
| `gate/cluster.py` | The lab's identities, and the oracle: what the cluster itself answers to its administrator |
| `gate/run.py`, `gate/negative.py` | The scenarios, and the fault that each must detect |
| `gate/product.py` | The real executor in place of the stand-in |
| `gate/authority.py`, `gate/people.py` | The real authority, its cases A, and the people who use it |
| `gate/authority_faults.py` | Deliberate faults in a copy of the real authority, which the cases A must detect |
| `gate/executor_faults.py` | Deliberate faults in a copy of the real executor, which the cases G, D, O, F, K and S must detect |
| `gate/keycloak.py` | The real Keycloak with the product's realm, and its cases I |
| `gate/recovery.py` | The real authority and executor with databases restored from older copies (H-1) |
| `gate/identity.py` | What the real executor brings besides its program: its identity and admission policy, and its database searched and without disk space |
| `verification.sh`, `gate/verification.py` | The cases V, C and E on the real core, access verifier and read plane, with everything else real too |
| `gate/verification_faults.py` | Deliberate faults in a copy of the core and of the verifier, which the cases V, C06, C11, C13 and L07 must detect |
| `gate/sessions.py` | Requests from nobody, and the sessions that they leave in a server's memory (A30, C06) |
| `gate/ledger.py` | The core's ledger rewritten or cut by whoever administers its database (L) |
| `gate/separation.py` | Roles that change, the reader of Keycloak's events, findings without a correction, the core's database role, comparisons under attack (B08, C09 to C11, C13, L06, L07) |
| `gate/discovery.py` | The stolen token of the discovery, what it asks and what is kept of the workloads (B06, B07, C08, S03) |
| `gate/flood.py` | Somebody who asks without end, in a process of its own (A32, C13) |
| `gate/midpoint.py` | The stolen password of midPoint's reader (B10) |
| `revision.sh` | Prints the commit that a run is about, as its first line |
| `gate/credentials.py` | Every database credential tried on every database (B04) |
| `gate/model.py` | Exhaustive model of crashes and lost answers. Checks the design, not the product |
| `gate/blast.py` | What a token can really do, against what is expected |
| `gate/doubles/` | Stand-ins for authority, executor and verifier, each with deliberate faults |

## Running a real component

**Executor of M4-B.** Build its jar, then:

```bash
export GATE_SOURCE=...                  # the repository with the built jar, if not this one
python3 -m gate.product up              # its database, with its own roles and migrations
./gate.sh run --executor "python3 -m gate.product" --cases G,D,O,F,K,S,E
python3 -m gate.product down
```

`gate/product.py` turns the `CONFIG` that `gate.run` writes for each run into the settings of the product, and repeats its command `execute`. Any other executor can be tried in the same way: `--executor COMMAND` starts `COMMAND CONFIG`.

**Authority of M4-A, and both together.** Build both jars in one repository (`-pl apps/approval-authority-app,apps/executor-app -am`), then, with the cluster up:

```bash
GATE_SOURCE=... ./gate.sh product       # needs a JDK 25 in JAVA_HOME, Maven and OpenSSL
python3 -m gate.authority A01,A27       # some cases of the authority only; no cluster is needed
```

**Real Keycloak.** `gate.sh product` runs the image that the product pins, with the product's realm, start script and PostgreSQL scripts. Port 8083 must be free: it is the one in the product's realm.

In the other cases people sign in at a double of Keycloak (`gate/people.py`). They always use the authority's own pages. With `--authority`, `gate.run` puts a recording proxy between executor and authority, so that losses and kills are the same as with the stand-in.

**Everything, with the core and the verifier of M4-C.** Build the five jars (`-pl apps/core-app,apps/read-plane-app,apps/approval-authority-app,apps/executor-app,apps/access-verifier-app -am`), then:

```bash
./verification.sh all                   # about 23 minutes, from nothing to nothing
```

It starts the product with the functions of `infra/admin-plane`, in a Compose project of its own, on the product's own Kind lab: that cluster, `identivyr`, must not exist before. `verification.sh help` lists the single steps. It uses the ports of the lab, so no other lab may be running.

**An identity.** `python3 -m gate.identity B01,B02,B03` applies the identities and the admission policy that `infra/kubernetes-lab` writes for the product to this cluster, and removes them. For any other token: `python3 -m gate.blast --token FILE --expect executor --covered ns1,ns2`

Nothing secret is kept: keys, certificates and tokens are made at each start in `.lab-data/remediation-gate`, which Git ignores and `down` deletes.
