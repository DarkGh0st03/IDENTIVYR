# M0 lab: administrative plane, platform database and synthetic data (M0.2, M0.3)

The lab has seven parts:

- the admin plane: an admin PostgreSQL and an admin Keycloak (M0.2);
- the platform database `platform-db`, which holds the evidence ledger (M0.3);
- the approval authority's database `approval-db` (M4-A), apart from the core's: see [the approval authority](#the-approval-authority);
- the executor's database `executor-db` (M4-B);
- the synthetic organization dataset (M0.3);
- the core API, which validates admin access tokens and records audit events;
- the Angular console, which signs administrators in and shows the read-only identity inventory.

The decisions are recorded in seven ADRs:

- ADR-033, amended in M0.3;
- ADR-034;
- ADR-035: persistence and the ledger;
- ADR-036: synthetic data and the lab lifecycle;
- ADR-052: the approval authority;
- ADR-053: the Kubernetes executor;
- ADR-054: the proposal and the verification of a removal.

## 1. Prerequisites

- Docker Engine with Compose v2 (verified: Docker Desktop, Engine 28.5.1, Compose 2.40.0).
- A Bash shell: Git Bash, WSL or Linux.
- The M0.1 toolchain: Temurin 25 and Node.js 24 (see [development setup](../development-setup.md)).
- Python 3.11 or later (standard library only) for the synthetic data generator.
- `openssl`, for the approval authority's signing key.
- About 3.5 GiB of free memory for the five containers (each database has a 512 MiB limit, `executor-db` 256 MiB).
- A container host that is **not in FIPS mode**: the Keycloak image is not assessed for it. `up` checks before it starts anything, and accepts only a kernel that reports `fips_enabled=0`, or one built without FIPS support. For the latter it reads the kernel's own configuration, or the one its package installs in `/boot` on the Docker host. It refuses a FIPS host, and also a host whose state cannot be determined. There is no option to skip the check, and nothing is changed on the host or in the JVM. Always start the lab with `admin-plane.sh`: a direct `docker compose up` skips the check, and the start script alone refuses a reported FIPS mode but not an undetermined state.
- Free loopback ports: 8180 (Keycloak), 15432 (`platform-db`), 15433 (`approval-db`), 15434 (`executor-db`), 8080 (core), 8083 (approval authority; `smoke` uses it too), 4200 (console). `smoke` and `discover` run the core on 18080; `discover` also uses 18443 (ingest listener).

The Compose project is named `identivyr-admin` by default. It creates only resources with that prefix:

- five containers;
- the networks `identivyr-admin_admin-db`, `identivyr-admin_admin-edge`, `identivyr-admin_platform-db`, `identivyr-admin_approval-db` and `identivyr-admin_executor-db`;
- the volumes `identivyr-admin_pg-data`, `identivyr-admin_platform-pg-data`, `identivyr-admin_approval-pg-data` and `identivyr-admin_executor-pg-data`.

The dataset is written to `.lab-data/identivyr-admin/synthetic-org/` (git-ignored). Set `IDV_LAB_PROJECT=identivyr-<name>` to run a separate lab under another project name and dataset directory. Only one lab at a time can publish the fixed ports. No command touches other Compose projects.

## 2. Operation

Build the jars once (`migrate`, `verify` and `smoke` use those of the core and of the authority; `discover` uses those of the core and of the read plane):

```bash
cd backend && ./mvnw -B -ntp -pl apps/core-app,apps/read-plane-app,apps/approval-authority-app,apps/executor-app,apps/access-verifier-app -am package -DskipTests && cd ..
```

```bash
infra/admin-plane/admin-plane.sh bootstrap   # once: generates secrets in infra/admin-plane/.secrets/ (git-ignored)
infra/admin-plane/admin-plane.sh up          # starts and waits until all five services are healthy
infra/admin-plane/admin-plane.sh migrate     # applies the migrations of the core's and the authority's databases (each with its migration role)
infra/admin-plane/admin-plane.sh seed        # generates and validates the synthetic organization (seed 20261207, small)
infra/admin-plane/admin-plane.sh verify      # health, exposure, issuer, roles and isolation, schema, dataset, secret hygiene
infra/admin-plane/admin-plane.sh smoke       # starts the core, then the authority, briefly: readiness, 401 without a token, sign-in at Keycloak
infra/admin-plane/admin-plane.sh service-pki # M1.1: lab service CA and the core's and read plane's certificates (once)
infra/admin-plane/admin-plane.sh hr-export   # M1.1: HR source export of the dataset (two read-only CSV files)
infra/admin-plane/admin-plane.sh discover    # M1.1: core with its mTLS ingest listener, HR discovery twice, checks, stop
infra/admin-plane/admin-plane.sh kubernetes-discover   # M1.2: on a running Kind lab: fixtures, identity, denials, four runs, comparison
infra/admin-plane/admin-plane.sh kubernetes-executor   # M4-B: on a prepared Kind lab: the executor's identity, denials and deletions
infra/admin-plane/admin-plane.sh executor-db # M4-B: migrates the executor's database and checks its isolation (needs the executor jar)
infra/admin-plane/admin-plane.sh kubernetes-lifecycle  # M1.2: the full lab lifecycle with the Kind cluster, as CI runs it
infra/admin-plane/admin-plane.sh status
infra/admin-plane/admin-plane.sh down        # stops; data is kept
infra/admin-plane/admin-plane.sh renew-keycloak   # deletes the accounts only and imports the realm again; the platform's data are kept
infra/admin-plane/admin-plane.sh reset       # deletes this lab's data, then up, migrate and seed again
infra/admin-plane/admin-plane.sh teardown    # stops and deletes this lab's data (secrets are kept)
infra/admin-plane/admin-plane.sh lifecycle   # the full lab lifecycle with discover, as CI runs it (about 6 minutes once images are pulled)
```

`reset` and `teardown` print their scope first: the project's containers, networks and named volumes, and the dataset directory. They never use `prune` or global filters.

**Upgrading a lab whose Keycloak answers over HTTP** (v1.0 and everything before the encrypted channels). `up` alone is not enough: follow [this procedure](../channels.md#5-upgrade).

**Upgrading a lab created by v1.0.** Follow [this procedure](../hardening.md#12-upgrade-from-v10): copy first, because without a copy there is no way back.

**Upgrading a lab created by M1.5 or later, before v1.0.** Follow [this procedure](../hardening.md#10-upgrade-from-m15), tried from M1.5: the platform's data are kept, and it says how to go back. `reset` is not needed.

**Upgrading a lab created by M0.2.** Its admin PostgreSQL volume still contains the retired `identivyr` database, so `verify` reports it. Run `bootstrap` (it creates the three new secrets and keeps the others), then `reset` once. `reset` deletes the lab's data: the Keycloak realm is re-imported, so the initial administrator's first login and TOTP enrolment must be repeated. `.secrets/identivyr_core_db_password` is no longer used and can be deleted.

- The first `up` pulls Keycloak and builds the PostgreSQL image from its pinned base ([built images](../security/container-image-findings.md#8-built-images)), which needs access to the Go module proxy and to the Alpine package mirror. Before the build existed, the two images took about 1.2 GB on disk as reported by Docker Desktop (Keycloak 750 MB, PostgreSQL 433 MB), and the first `up` took about 3.5 minutes on the reference host including the pull. Later starts take about 1–2 minutes, because Keycloak rebuilds its server configuration at each start.
- Secrets are never printed. The initial administrator is `idv-admin`. Its **temporary** password is the content of `infra/admin-plane/.secrets/initial_admin_password`. The second person, who approves, is `idv-approver`, with `initial_approver_password`. The third, who reads and verifies the audit record, is `idv-auditor`, with `initial_auditor_password`. What each may do: [administrative roles](../administrative-roles.md).
- To rotate all secrets, stop the plane, delete `infra/admin-plane/.secrets/`, run `bootstrap`, then `reset`.

### The approval authority

With the lab up and migrated:

```bash
S=infra/admin-plane/.secrets
IDENTIVYR_APPROVAL_SECRETS_DIR=$S/approval-runtime \
IDENTIVYR_APPROVAL_SIGNING_KEY_FILE=$S/approval-signing/approval_signing_key.pem \
  java -jar backend/apps/approval-authority-app/target/approval-authority-app-*-exec.jar
```

Open `http://approval.localhost:8083/approval`. The two people are `idv-admin` (requester) and `idv-approver`; each needs a second factor of their own. No component submits operations yet, so the page has none to decide. What the authority guarantees, and what it does not, is in the [architecture overview](../architecture.md#approval-authority).

### Startup, failure and recovery of the platform database

- **Order.** `up` starts `platform-db` with the other services and waits for its health check (`pg_isready`). On first start, the init script creates the roles, the database and the schema, and rewrites `pg_hba.conf`. The roles are `identivyr_owner`, `identivyr_migrator` and `identivyr_app`; the access rules are in ADR-035. `migrate` must then run once, and again after each new migration. The core never migrates. At startup it validates the schema and refuses to start if the schema is missing, behind, modified or of a later version (Flyway validation error in the log). The authority and the executor do the same with their databases. Commands such as `governance-evaluate` do not check, and a program already running is not stopped by a migration: stop it first. To go back to an earlier version of the programs, restore the [copy](../hardening.md#2-restore) made before the upgrade.
- **The database becomes unavailable while the core runs** (stopped, paused, network loss):
  - readiness (`/actuator/health/readiness`) turns 503 within about 5 s, and liveness stays 200;
  - admin API calls return 503 with no body, because an operation that cannot be audited is not performed;
  - authorization denials are still returned as 403 (their audit is best-effort).
- **Recovery.** Start the database again (`admin-plane.sh up`). The core reconnects by itself, with no restart, and readiness returns to 200.
- **Integrity problem.** Call the verification endpoint (§4). A `FAILED` report lists the first findings. The ledger is never repaired in place: keep the volume for investigation and record the report. To return to a clean lab, run `reset`, which deletes the ledger.
- **Credentials.** The runtime password is read from `IDENTIVYR_CORE_SECRETS_DIR` (the file `identivyr_app_db_password`), next to the certificate of the database (`database_certificate.pem`). It is never an environment variable or an argument. A wrong or missing password fails startup with an authentication error and no password in the log.

### Keycloak endpoints

Keycloak answers over HTTPS only, with a certificate of the lab's own authority. Add that authority to the browser once, instead of passing the warning: [how](../channels.md#4-the-browser).

| Purpose | URL |
| --- | --- |
| Issuer | `https://localhost:8180/realms/identivyr-admin` |
| Discovery | `https://localhost:8180/realms/identivyr-admin/.well-known/openid-configuration` |
| Account console (password and TOTP device management) | `https://localhost:8180/realms/identivyr-admin/account` |

There is no master-realm administrator. Realm changes are made in `infra/admin-plane/keycloak/import/identivyr-admin-realm.json` and applied with `reset`. To add or change the roles of a realm that is kept, use [`admin-plane.sh roles`](../administrative-roles.md#2-separate-roles-in-an-installation-that-exists). ADR-033 describes the break-glass procedure for the rest.

## 3. Core configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `IDENTIVYR_ADMIN_OIDC_ISSUER_URI` | `https://localhost:8180/realms/identivyr-admin` | Exact expected `iss`. HTTPS only. |
| `IDENTIVYR_ADMIN_OIDC_JWK_SET_URI` | issuer + `/protocol/openid-connect/certs` | Signing keys. Same transport rule. |
| `IDENTIVYR_IDENTITY_PROVIDER_CA_FILE` | `identity_provider_ca.pem` in the secrets directory | The only certificate authority accepted from Keycloak, one certificate ([guide](../channels.md#3-keycloak)) |
| `IDENTIVYR_CORE_SECRETS_DIR` | `/run/secrets/identivyr-core` | Directory with the files `identivyr_app_db_password` (Spring config tree) and `database_certificate.pem`, the only certificate accepted from the database, and `identity_provider_ca.pem`. Lab: `infra/admin-plane/.secrets/core-runtime`. |
| `IDENTIVYR_VIEWED_OBJECT_KEYS_FILE` | `/run/secrets/identivyr-viewed-objects/viewed_object_keys` | The keys with which the ledger names a viewed account ([guide](../who-looked-at-an-account.md)). The core does not start without them. Lab: `infra/admin-plane/.secrets/core-viewed-objects/viewed_object_keys`. |
| `IDENTIVYR_PLATFORM_DB_HOST`, `IDENTIVYR_PLATFORM_DB_PORT` | `127.0.0.1`, `15432` | Platform database. User `identivyr_app`, database `identivyr`. |
| `IDENTIVYR_CORE_PORT` | `8080` | HTTP port of the core |

The `migrate` command (`java -jar core-app-*-exec.jar migrate`) reads `IDENTIVYR_PLATFORM_DB_URL` (optional; default `jdbc:postgresql://127.0.0.1:15432/identivyr`) and `IDENTIVYR_MIGRATION_SECRETS_DIR` (the files `identivyr_migrator_db_password` and `database_certificate.pem`). `admin-plane.sh migrate` sets both.

`java -jar core-app-*-exec.jar verify-ledger` checks the whole chain of the core's ledger without starting the core, with the settings of the table. Exit status: 0 verified, 1 not verified, 2 not read. With the positions that the authority keeps it also compares them, and `idp-events-collect` copies into the ledger the changes made in Keycloak: [periodic checks](../administrative-roles.md#3-check-it-periodically).

Audience (`identivyr-core-api`), authorized client (`identivyr-admin-web`), required `acr` (`mfa`), clock skew (30 s) and JWKS timeout (5 s) are fixed in `application.yml`.

The core starts and stays ready while Keycloak is down. Admin API calls then behave as follows (ADR-034, "Key-set availability"):

- tokens signed with a key fetched less than 5 minutes earlier are still validated;
- otherwise the request fails closed with `503`, and validation recovers by itself when Keycloak is back.

Restart the core to drop its cached keys at once (for example, after removing a compromised realm key).

## 4. Demonstration (E-03a)

1. Start the lab: `bootstrap`, `up`, `migrate`, `seed` and `verify` (§2).
2. Start the core (in Git Bash on Windows, pass a Windows path, for example `$(cygpath -w infra/admin-plane/.secrets/core-runtime)`):
   ```bash
   IDENTIVYR_CORE_SECRETS_DIR=infra/admin-plane/.secrets/core-runtime \
   IDENTIVYR_VIEWED_OBJECT_KEYS_FILE=infra/admin-plane/.secrets/core-viewed-objects/viewed_object_keys \
     java -jar backend/apps/core-app/target/core-app-0.1.0-SNAPSHOT-exec.jar
   ```
3. Start the console: `cd frontend && npm ci && npm start`, then open `http://localhost:4200/`. The dev server proxies `/api` to the core on `127.0.0.1:8080`.
4. Choose **Sign in**. Keycloak shows its login page; the request carries `code_challenge_method=S256` and `acr_values=mfa`. Sign in as `idv-admin` with the temporary password.
5. Keycloak requires TOTP enrolment. Scan the QR code with an authenticator app (FreeOTP, Google Authenticator, Microsoft Authenticator), or choose "Unable to scan?" to show the key. Enter the code. Keycloak then requires a new password: at least 14 characters, and not the temporary one (the history policy refuses it). No authorization code is issued until both actions are complete.
6. The console opens on the overview, which has no identities until a source has been discovered. Its **Session** page shows the session **as returned by the core API**: user `idv-admin`, role `platform-operator`, authentication level `mfa`, and the token expiry.
7. **Sign out**, then **Sign in** again: Keycloak asks for the password and then the one-time code.

To check the API directly, without a token:

```bash
curl -i http://127.0.0.1:8080/api/v1/admin/session
# 401, no body, WWW-Authenticate: Bearer realm="identivyr-admin-api" (RFC 6750; with a rejected token
# the challenge adds error="invalid_token", without any description of the failed check)
```

To return the lab to its initial state: `infra/admin-plane/admin-plane.sh reset`.

### Evidence ledger (M0.3)

Every successful admin API call is recorded before the response: the console's session view writes `admin.session.read`. To read the ledger and verify it, call the two read endpoints with the access token of `idv-auditor`: `idv-admin` gets a 403. Take it from the `Authorization` header of the console's `/api/v1/admin/session` request in the browser's developer tools. The token is valid for 5 minutes; do not paste it anywhere else.

```bash
TOKEN=...   # the access token, without "Bearer "
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/api/v1/admin/audit-events?limit=10"
# {"events":[...],"nextAfter":N}: AUDIT records in sequence order, each with every hashed field, prevHash and hash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/admin/ledger/verification
# {"status":"VERIFIED","eventCount":N,"lastSequence":N,"lastHash":"...","headSequence":N,"headHash":"...",
#  "checkpoint":"NOT_PROVIDED","findings":[],"totalFindings":0,"limitations":[...], ...}
```

- **Checkpoint.** Record the returned `headSequence` and `headHash` somewhere outside the lab. Later, pass it as `?checkpointSequence=N&checkpointHash=...`. A rewrite or a truncation up to that point is then reported as `CHECKPOINT_MISMATCH` or `CHECKPOINT_NOT_FOUND`.
- **Correlation.** A request with `X-Correlation-Id: demo-1` is recorded under that id, and the response echoes it.
- **Denial.** `curl -X DELETE` with the same token returns 403. The attempt itself is recorded as `admin.access.denied`. There is no endpoint that changes or deletes events.
- **Tampering demonstration** (lab only; it breaks the chain until `reset`). As the database superuser, through the container socket:

  ```bash
  docker compose --project-name identivyr-admin -f infra/admin-plane/compose.yaml exec -u postgres platform-db \
    psql -d identivyr -c "SET session_replication_role = replica; UPDATE identivyr.ledger_event SET actor_id = 'someone-else' WHERE sequence = 1;"
  ```

  The verification endpoint then reports `FAILED` with a `HASH_MISMATCH` at sequence 1. Without `session_replication_role`, the same statement is rejected by the append-only trigger, even for the superuser. The report's `limitations` explain what a database superuser can still do undetected.

### Synthetic organization (M0.3)

`seed` writes `organization.json` (source-system fixtures), `ground-truth.json` (evaluation only) and `manifest.json` (hashes and `dataset_id`). To generate other datasets directly:

```bash
python3 tools/synthetic-org/generate.py generate --seed 42 --output /tmp/org-42
python3 tools/synthetic-org/generate.py generate --seed 42 --profile small --humans 250 --nhi 120 --output /tmp/org-42b
python3 tools/synthetic-org/generate.py validate /tmp/org-42
```

The same seed and configuration always give byte-identical files. Exit status: 0 success, 1 validation failure, 2 invalid configuration (nothing is written). The generator refuses to overwrite a directory that is not one of its own datasets.

### HR discovery over mutual TLS (M1.1)

`discover` demonstrates the M1.1 path end to end with the real runtimes: HR export → read plane (`hr-csv` connector) → mutual TLS → the core's ingest listener → versioned observations in `platform-db`. It:

1. creates the service PKI if needed (`service-pki`): a lab-only EC P-256 CA (90 days) in `.secrets/service-pki/`, the core's server certificate (`spiffe://identivyr.lab/core`) and the read plane's client certificate (`spiffe://identivyr.lab/read-plane/default`), 30 days each, and one trust store per runtime holding the CA only. Store passwords are random files in each runtime's own secrets directory (`.secrets/core-runtime/identivyr_ingest_*`, `.secrets/read-plane/service_*`). keytool reads them from files; they never appear on a command line. Nothing is renewed automatically: delete `.secrets/service-pki/` and run it again to reissue;
2. exports the HR source of the dataset to `.lab-data/<project>/hr/` (`hr-export`);
3. starts the core with the ingest listener on `127.0.0.1:18443` (`IDV_LAB_INGEST_PORT`), the allowed client in `.lab-data/<project>/read-plane/core-ingest.yml`;
4. checks that a TLS client without a certificate is refused and that the admin port does not serve the ingest API;
5. runs `java -jar read-plane-app-*-exec.jar discover` twice and checks, in the database, that each run is published (complete, bracketed, delivered by the read plane's identity), that every employee, org unit and membership was published with provenance, and that the second, unchanged run added no fact version;
6. stops the core and checks that no secret and no observed content appear in the logs.

Core settings (all off by default): `IDENTIVYR_INGEST_ENABLED`, `IDENTIVYR_INGEST_ADDRESS` (loopback only, unless `IDENTIVYR_INGEST_LAB_NETWORK_BIND=true` allows one literal RFC 1918 address for a disposable lab network: M1.3, ADR-038 amendment), `IDENTIVYR_INGEST_PORT`, `IDENTIVYR_INGEST_KEYSTORE`, `IDENTIVYR_INGEST_TRUSTSTORE`, the secret files `identivyr_ingest_keystore_password` and `identivyr_ingest_truststore_password` in the core's secrets directory, and the allowed clients as additional configuration (`identivyr.observation-ingest.clients[*].identity` and, per connector instance, its authorization policy since M1.2: `id`, `source`, `connector-type`, `modes`, `grants` (partitions with object and relationship types), `consistency`, `capabilities` and optional `source-identity`; ADR-039 §3). The Kubernetes lab and its commands are described in [the Kubernetes lab](kubernetes-lab.md). Read plane: `IDENTIVYR_READ_PLANE_CONFIG` (a properties file, no secrets) and `IDENTIVYR_READ_PLANE_SECRETS_DIR` (`service_keystore_password`, `service_truststore_password`). Exit status of `discover`: 0 complete, 3 partial, 4 failed, 5 delivery failed (nothing published; the run stays open unless the core closed it `REJECTED` for its source identity, M1.4a), 6 connector contract violation, 2 configuration error. Decisions: ADR-037, ADR-038.

### Current-state projection checks

These checks exercise the current-state projection (M1.4b; see the [architecture overview](../architecture.md#current-state-projection)).

At fixed steps, the four lifecycle scenarios run the core's `projection-report` command (`java -jar core-app-*-exec.jar projection-report`). The steps are:
- HR, after the second run;
- Kubernetes, after the recreation, the narrowed run and the refused run;
- PostgreSQL, after the second run, the partial run, the rejected run and the re-pinned refusal;
- Active Directory, after the deletion, the fuzzy run, the quiet run, the rejected run and the re-pinned refusal.

The command evaluates the projection once, read-only, with the running core's configuration and runtime database role, and starts no listener.

Each report is kept as `.lab-data/<project>/projection/<step>.json`. `infra/admin-plane/projection_check.py` checks it against the step's expectations and against invariants that no claim exceeds its evidence:
- an item's own age (`evidence.positiveFreshness`) is anchored on the run that last observed it, never on later coverage of its entry;
- a `CONTEMPORARY` item is observed, fresh by its own observation, in a complete, non-fuzzy observation of its entry, with no later coverage it was absent from, its identity confirmed, and no later failure;
- a `CONTEMPORARY` relationship has contemporary endpoints in one consistency scope;
- an absence names its run (`evidence.negativeObservationRun`) and its own age, and is not proof of deletion;
- no key names a credential, and source times appear only as claims.

The checker's tests run with the other admin-plane tests (`python3 -m unittest discover -s infra/admin-plane/tests -v`). Design record: ADR-042.

### Identity derivation over HR and Active Directory

These steps exercise the identity derivation (M1.4c; see the [architecture overview](../architecture.md#identity-derivation)). They run locally; CI does not run them.

`admin-plane.sh identity-lifecycle` runs the whole lab in its own Compose project: bootstrap, up, migrate, seed, the Samba AD target, `identity-discover`, `identity-adversarial`, then teardown of both. Run it with a project of its own (for example `IDV_LAB_PROJECT=identivyr-m14c`) so that the teardown never touches another lab's data. `identity-discover` alone needs a running lab and a bootstrapped AD target; `identity-adversarial` alone needs a lab on which `identity-discover` has run.

`identity-discover` (the baseline):
- adds the directory fixtures, identity cases included (two accounts claiming one person's employee number, legitimately or as an indistinguishable duplicate; an account whose two identifier attributes name two people; an employee number in no HR record; a service-principal account carrying an active person's number), and discovers HR and Active Directory into one core (two read-plane identities, one ingest policy);
- checks that both runs were published complete and that the directory matches its evaluation manifest;
- runs the core's `identity-report` command five times, each a whole evaluation over one projection snapshot:
  - `baseline` and `repeat`, with the lab's identity rules (`.lab-data/<project>/identity/core-identity.yml`: one trusted binding on `employee_id` and `employee_number`, laboratory only, with a non-secret approval reference);
  - `candidate-only` (`core-identity-candidate.yml`: the same attributes as a candidate rule, not trusted): no `CONFIRMED` and no definitive association, at least one `CANDIDATE`, the same identities;
  - `no-rule` (`core-identity-no-rule.yml`: the rule declared but not enabled): every directory user `UNSUPPORTED (no-rule-enabled)`, no association, the same identities;
  - `classification-only` (no identity configuration): principals are classified, and no identity is manufactured without an authoritative source;
- checks that the five evaluations changed no observation or inventory table, and that `baseline` and `repeat` agree semantically;
- writes the projection report of the same snapshot (`projection.json`) and compares the baseline with the ground truth (`infra/active-directory-lab/identity_evaluation.py`, below). It fails on any defect;
- exports the published HR and directory state (`inventory-dataset.json`: per source, its latest published run's connector, source identity and coverage entries, every observed object with its current facts, every observed relationship; synthetic data only) for the inventory contract measurement below.

**The ground-truth comparison** is independent of the evaluator's success. Its expected population is the evaluation manifest's objects (the dataset's accounts and every fixture), not the principals the evaluator reports. It reconciles four inputs: the expected population, the projection report, the manifest and the identity report. It also checks that the identity report and the projection report carry the same projection configuration and source epochs (compatible reports; it does not claim they read one snapshot). It requires both report contexts to hold a projection configuration digest and source epochs for HR and the directory before it compares them: two missing values never make reports compatible. It resolves a principal by its complete reference (source, object type, native id), never by its native id alone. It checks every association against the published contract, from the report's structure, without correlating anything itself:
- recognized outcome and currency;
- `definitiveCurrent` exactly for `CONFIRMED` × `CONTEMPORARY`;
- for `CONFIRMED` and `CANDIDATE`, a complete HR anchor whose identity identifier it recomputes and which equals the identity record's anchor, the identity record listing the association with the same outcome and currency;
- no identity on the other outcomes; complete, consistent candidate references.

It reports as defects: an expected principal not projected, projected under another type or not evaluated, a duplicate or unexpected principal, a reference it cannot resolve or whose type contradicts the projection or its native kind, an identity not anchored on its HR employee, an association to an unknown identity, with a missing, incomplete or foreign anchor, or inconsistent with its identity record, an inconsistent definitive flag, a definitive association it cannot verify, a false definitive association, a confirmed seeded ambiguity and a seeded case with another outcome. It counts definitive associations before it looks up the ground truth, so a failed lookup still counts. It keeps apart incorrect associations, missed correct ones, unverifiable ones and intentionally excluded fixtures (objects outside the covered subtree). It reports denominators, not thresholds: they describe this synthetic dataset and its seeded cases, not accuracy on real directories. Exit 0 no defect, 1 defects, 2 unreadable input. Its tests run with the other admin-plane tests (`python3 -m unittest discover -s infra/admin-plane/tests -v`).

`identity-adversarial` (separate from the baseline): adds one directory account (`adversarial.ldif`, generated at run time) that is the only claimant of an existing, active employee number. The independent ground truth says it does not belong to that employee. It discovers Active Directory again and evaluates with the baseline rules. Under the trusted binding the evaluator confirms the association (`CONFIRMED` × `CONTEMPORARY`): it has the same evidence as the person's own account. This is the unique-claimant residual risk the architecture overview describes. The comparison must report it as a false definitive association (exit 1), and `identity_adversarial.py` checks the exact experiment the manifest describes (exit 0):
- the seeded account is `CONFIRMED` × `CONTEMPORARY` with `definitiveCurrent` true;
- its anchor and identity identifier are those of the employee number the fixture asserts (`claimed_employee_number` in the manifest, never a constant in the harness);
- there is exactly one false definitive association, for that account and that anchor, and no other defect.

A false association to another person does not satisfy the experiment. An ownership declaration is not, by itself, independent evidence of account-to-person identity association: the lab does not use one, and nothing in the identity derivation derives or accepts one.

The reports are kept under `.lab-data/<project>/identity/` (`baseline.json`, `repeat.json`, `candidate-only.json`, `no-rule.json`, `classification-only.json`, `projection.json`, `ground-truth-comparison.json`, `inventory-dataset.json`, `adversarial.json`, `adversarial-projection.json`, `adversarial-comparison.json`). They are generated laboratory data and are not part of the repository.

**Datasets.** Keep these apart:
- the synthetic organization's Small profile (`tools/synthetic-org/`, the dataset `seed` writes): 100 employees and their accounts in several fictional systems, of which only the HR and directory sources have connectors in this lab;
- the laboratory dataset that `identity-discover` actually discovers: the Small profile's HR source and directory accounts plus the directory fixtures and identity cases (100 HR employees; 178 directory principals: users, groups and computers);
- the performance stress fixtures of `IdentityPerformanceIT` (opt-in, `-Didentivyr.identity.performance=small,medium,concentrated`), generated directly in a test database. Their "small" fixture has 1,000 employees, ten times the Small profile's people, and "medium" ten times that. They are named for their scale only; they measure the evaluation's cost and are not the laboratory dataset.

**Inventory contract measurement (opt-in).** After `identity-discover`, `IdentityInventoryContractIT` replays `inventory-dataset.json` through the real observation store into a dedicated test database and calls `GET /api/v1/admin/identity/inventory` on the real core, with the lab's identity configuration and every API bound at its default. The admin token comes from the local issuer of the API integration tests, because the lab's Keycloak requires an interactive TOTP login. It checks the status, the complete population and its qualifications, the entries against `max-listing-entries`, the audit, the semantic digest against a direct evaluation and the lab's batch `baseline.json`, and concurrency; it writes `backend/apps/core-app/target/identity-inventory-contract.md`:

```bash
cd backend && ./mvnw -B -ntp -o -pl apps/core-app -am verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
  -Dfailsafe.failIfNoSpecifiedTests=false -Dit.test=IdentityInventoryContractIT \
  -Didentivyr.identity.inventory-dataset=<lab>/identity/inventory-dataset.json \
  -Didentivyr.identity.inventory-batch=<lab>/identity/baseline.json
```

On the laboratory dataset the complete listing stays well inside the default bound (about 600 of 5,000 entries in the measurement made for this increment). The figures depend on the dataset and the measuring host; they are not a capacity statement. Design record: ADR-043.

## 5. Container image scan

```bash
infra/admin-plane/scan-images.sh /path/to/trivy /tmp/image-scan
```

The script scans every image in `compose.yaml` (pinned by digest, or built here and listed in `built-images.env`), and since M1.2 the lab images pinned in `infra/kubernetes-lab/versions.env` (the Kind node image), and writes a full report per image. For a lab image the gate is report-only (CI warning, by Project Owner decision; see the [Kind node image assessment](../security/kind-node-image.md)) only if `infra/admin-plane/lab-image-gate.json` approves its exact digest; any other lab image or digest is gated like a Compose image. Findings and operational failures are kept apart: Trivy's gate and the reconciliation exit 3 for findings, and any other failure (scanner, report generation, validation, reconciliation) fails the job for every image, report-only or not. Everything below applies unchanged to the Compose images. It fails on CRITICAL or HIGH findings that have a fix, unless an exception in `infra/admin-plane/image-exceptions.json` matches them exactly: the image digest, the vulnerability id, the package URL with its version, and the location. A group that names a platform applies only if the scan report shows that the image was scanned for exactly that platform; a report that does not identify the image or its platform fails the job. Each exception has a classification, a justification, evidence, and an expiry at most 90 days after creation. `image_exceptions.py` validates the file first, generates the Trivy ignore file for each image digest into the report directory, and reconciles the full report. The generated ignore file is not a security decision: Trivy checks neither the digest nor the platform it was generated for, so do not use it outside this script. Run its tests with `TRIVY_BIN=/path/to/trivy python3 -m unittest discover -s infra/admin-plane/tests -v`; without `TRIVY_BIN`, only the unit tests run. CI runs it in the "Container image scan" job, with Trivy 0.76.2 verified by checksum (ADR-033). Locally it needs a Trivy binary.

When an image digest changes, validation fails until that image's exceptions are removed or reassessed: a new digest inherits nothing. Rescan, assess each remaining finding as in [the image vulnerability assessment](../security/container-image-findings.md), and submit the new exceptions for approval. Reassess also when the network exposure, a trust boundary or the relevant functionality changes. Exceptions are never renewed automatically. A new or reassessed exception is added as `proposed`: it applies only in review mode (`IDV_EXCEPTIONS_MODE=review`, which CI sets for pull requests and feature branches), and validation fails on `main` until the exception is explicitly accepted with its approval recorded.

## 6. Tests

- `./mvnw verify` in `backend/` runs `KeycloakAdminAuthenticationIT` against a real Keycloak. It needs Docker, and **fails rather than skips** when Docker is unavailable.
- The Keycloak IT uses the image pinned in `compose.yaml` and the same realm file. It runs in a throwaway container with a test-only master administrator, which it uses to create test users with random passwords and TOTP secrets. It also performs the complete first login of the imported initial administrator.
- `AdminApiKeyAvailabilityIT` simulates Keycloak outages and key rotation. Its 5-minute cache-expiry case is opt-in: `./mvnw -pl apps/core-app verify -Dit.test=AdminApiKeyAvailabilityIT -Didentivyr.slowTests=true`.
- The core integration tests start a real platform database through Testcontainers (`PlatformTestDatabase`): the image of `platform-db` (built from `infra/postgresql-image` before the first test), the same init script, the same migration code, and random passwords. They also need Docker and fail rather than skip.
- Generator tests: `python3 -m unittest discover -s tools/synthetic-org/tests -v`.
- Observation ingestion (M1.1): `ObservationIngestIT` starts the core with its real mTLS listener, client certificates from a throwaway test CA (`TestServicePki`, keytool) and the real platform database. The read plane's tests (`HrCsvConnectorTest`, `CoreDeliveryTest`, `DiscoverCommandTest`) need Python 3 for real HR exports, and fail rather than skip without it.
