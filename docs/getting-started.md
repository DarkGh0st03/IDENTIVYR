# Install from zero

From a clean checkout to a running laboratory: three people who sign in, a console, and a Kubernetes cluster that IDENTIVYR reads. All data are synthetic. Everything runs on one machine and listens on its loopback address only.

This is a laboratory. Do not connect it to real identities, real credentials or production systems.

## 1. What you need

| Tool | Version | Check |
| --- | --- | --- |
| Linux x86-64 | Tested. WSL 2 and Docker Desktop were **not tested** | `uname -sm` |
| Docker Engine with Compose v2 | Engine 28.5.1 and Compose 2.40.0 are the versions tested | `docker compose version` |
| JDK | [Temurin](https://adoptium.net/temurin/releases/?version=25) 25.0.5.1+2 or a later 25.x update | `java -version` |
| [Node.js](https://nodejs.org/en/download) | 24.23.0, for the console only | `node --version` |
| Python | 3.11 or later | `python3 --version` |
| Others | `bash`, `git`, `curl`, `openssl` | – |

- Set `JAVA_HOME` to the JDK and put its `bin` first: `export PATH="$JAVA_HOME/bin:$PATH"`. `java -version` must then answer 25. Maven is not needed.
- Your user must be able to run `docker` without `sudo`.
- Keep about 6 GiB of memory free: the cluster may use 2 GiB, the rest is for five containers and two Java processes.
- These ports must be free on 127.0.0.1: 4200, 8080, 8083, 8180, 8444, 15432, 15433, 15434, 18080 and 18443.
- cgroup v2: `stat -fc %T /sys/fs/cgroup` answers `cgroup2fs`. With cgroup v1 the cluster needs one more setting: see [Troubleshooting](troubleshooting.md).
- The first run downloads programs, images and libraries. No account is needed. Behind a proxy that allows only some hosts, these are needed: `github.com` and the hosts of its downloads, `dl.k8s.io`, Docker Hub, `quay.io` and `cdn01.quay.io`, `repo.maven.apache.org`, `registry.npmjs.org`. The Active Directory lab also needs the package mirrors of Debian.
- The first `up` also builds the PostgreSQL image of the lab, with packages of Alpine and of Go. Docker must reach `cdn.alpinelinux.org`, `proxy.golang.org` and `sum.golang.org`. On an ordinary network this build ran as it is, in the public CI.
- Docker's host must not be in FIPS mode. `up` checks this and refuses otherwise.

**You already have a lab of an older version?** Do not start here: follow [Upgrade from v1.0](hardening.md#12-upgrade-from-v10) or [from M1.5](hardening.md#10-upgrade-from-m15), which keep its data.

The commands below run from the root of the repository, in one shell.

## 2. kind and kubectl

The lab accepts one exact version of each and checks its SHA-256.

```bash
source infra/kubernetes-lab/versions.env
mkdir -p ~/.identivyr-tools
curl -sSfL -o ~/.identivyr-tools/kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64"
curl -sSfL -o ~/.identivyr-tools/kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl"
chmod +x ~/.identivyr-tools/kind ~/.identivyr-tools/kubectl
export IDV_KIND=~/.identivyr-tools/kind IDV_KUBECTL=~/.identivyr-tools/kubectl
infra/kubernetes-lab/kubernetes-lab.sh tools
```

The last command must answer `ok   kind … and kubectl … match their pinned SHA-256`. In a new shell, repeat the `export` line.

## 3. Build

```bash
(cd backend && ./mvnw -B -ntp -pl apps/core-app,apps/read-plane-app,apps/approval-authority-app,apps/executor-app,apps/access-verifier-app -am package -DskipTests)
```

This builds without running the tests. To run them, see the [development setup](development-setup.md).

## 4. Start the administrative plane

```bash
infra/admin-plane/admin-plane.sh bootstrap      # secrets of this lab, once
infra/admin-plane/admin-plane.sh up             # databases and Keycloak
infra/admin-plane/admin-plane.sh migrate        # databases of the core and of the approval authority
infra/admin-plane/admin-plane.sh executor-db    # database of the executor
infra/admin-plane/admin-plane.sh seed           # a synthetic organization
infra/admin-plane/admin-plane.sh service-pki    # certificates for the services, valid for 30 days
infra/admin-plane/admin-plane.sh verify
```

`verify` prints one `ok` for each check and stops at the first problem. The secrets are in `infra/admin-plane/.secrets/`, which git ignores, and no command prints them.

## 5. Start the cluster

```bash
infra/kubernetes-lab/kubernetes-lab.sh bootstrap
```

It creates the Kind cluster `identivyr` with a kubeconfig of its own. Your kubeconfig and your other clusters are never read or changed.

## 6. First discovery

```bash
infra/admin-plane/admin-plane.sh discover               # HR
infra/admin-plane/admin-plane.sh kubernetes-discover    # Kubernetes
```

The second command creates an identity that may only list permissions, checks that the cluster refuses it everything else, reads the cluster several times, and compares what was stored with what is really there. It ends with `M1.2 discovery verified`. Run it once: a second time on the same data it ends with an error, although what it read is correct. See [Reading a source again](troubleshooting.md#reading-a-source-again).

## 7. The three people

| Account | May | Temporary password in |
| --- | --- | --- |
| `idv-admin` | use the console, except the audit record; request a remediation | `infra/admin-plane/.secrets/initial_admin_password` |
| `idv-approver` | approve or reject a remediation; no console | `infra/admin-plane/.secrets/initial_approver_password` |
| `idv-auditor` | read and verify the audit record of the core, in the console; nothing else | `infra/admin-plane/.secrets/initial_auditor_password` |

At the first sign-in each enrols an authenticator app and chooses a password of at least 14 characters. If the app cannot scan the code, "Unable to scan?" shows the key.

The sign-in page has a certificate of the lab's own authority, which your browser does not know. Do not pass the warning: [add the authority to the browser](channels.md#4-the-browser) once.

## 8. The next step

Go on with the [demonstration](demo.md). `demo.py start` also starts the core on port 8080, which the console needs. The guide of the demonstration says how to start the console.

At `http://localhost:4200/`, as `idv-admin`, the console shows the identities and accounts that were read, how complete each source is, the findings and the corrections. The audit events of the core are for `idv-auditor`, who sees nothing else. The console also answers questions about access: whether one account has a permission, and who has it. One request of the console changes something: the proposal of a correction. Stop it with Ctrl+C.

## 9. Other targets

PostgreSQL and Active Directory (a Samba domain controller) have a lab each. On Linux, set `IDV_LAB_INGEST_BIND=gateway` first: their read plane runs in a container, which cannot reach the loopback address of the host.

```bash
export IDV_LAB_INGEST_BIND=gateway
infra/postgresql-lab/postgresql-lab.sh bootstrap
infra/admin-plane/admin-plane.sh postgresql-discover
infra/active-directory-lab/ad-lab.sh bootstrap
infra/admin-plane/admin-plane.sh identity-discover             # HR and Active Directory together
infra/admin-plane/admin-plane.sh active-directory-discover     # last: at its end it replaces the domain
```

Keep this order. `active-directory-discover` ends by creating the domain again, to show that the core refuses a directory that is no longer the same one. After it, no other discovery of that lab is accepted until `admin-plane.sh reset`. `postgresql-discover` ends in a similar way, with one of its databases, and also succeeds only once. To repeat one of them, follow [Reading a source again](troubleshooting.md#reading-a-source-again).

These commands start a core of their own on ports 18080 and 18443. Run them while the demonstration is stopped.

## 10. Stop and remove

```bash
infra/demo/demo.py stop                                 # if the demonstration was started
infra/kubernetes-lab/kubernetes-lab.sh teardown
infra/postgresql-lab/postgresql-lab.sh teardown         # if it was started
infra/active-directory-lab/ad-lab.sh teardown           # if it was started
infra/admin-plane/admin-plane.sh teardown               # deletes the lab's data; the secrets stay
```

`admin-plane.sh down` instead of the last `teardown` stops the services and keeps the data.

The teardown deletes the containers, their data and the synthetic organization. These stay, and can be deleted by hand:

- `infra/admin-plane/.secrets/`: the secrets of the lab;
- `.lab-data/`: logs, configuration and declarations of the demonstration, which name objects of the lab;
- `~/.identivyr-tools/`: kind and kubectl;
- the Docker images: `docker image ls` shows them. Those whose names begin with `identivyr-` were built here.

If a command fails, see [Troubleshooting](troubleshooting.md).
