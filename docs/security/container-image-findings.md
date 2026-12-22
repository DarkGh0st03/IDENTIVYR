# Container image findings: evidence for the accepted exceptions

This document is the public evidence for the temporary vulnerability exceptions in [`infra/admin-plane/image-exceptions.json`](../../infra/admin-plane/image-exceptions.json). Each exception group links to one section below by its `evidence` field. The decisions that accepted the groups are recorded in [image-exception-decisions.md](image-exception-decisions.md). The Kind node image is handled separately and has no exception: see [kind-node-image.md](kind-node-image.md).

It summarises the technical evidence. It does not replace the scan reports, which CI produces on every run.

**Summary:** 35 findings in 5 groups, all accepted temporarily and all expiring on **2027-01-06**. 33 findings are in the PostgreSQL image (4 groups) and 2 in the Keycloak 26.8.4 image (1 group). No exception is renewed automatically.

## 1. Scope and method

| Image | Reference |
| --- | --- |
| PostgreSQL | `postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` (Alpine 3.25.1) |
| Keycloak | `quay.io/keycloak/keycloak:26.8.4@sha256:787cf57bff6f1b363a17e15bb87e08b9807159c67c22dc643cf794b740157504` (Red Hat UBI 9.9) |

- **Scanner:** Trivy 0.76.2, the version and checksum pinned in the CI workflow.
- **Gate:** CRITICAL and HIGH findings that have a fixed version fail the scan unless an accepted exception matches them exactly (§4).
- **Analysis tools:** disposable containers (Go toolchain and govulncheck v1.10.0 for the Go evidence; `readelf`, `busybox --list` and file-system inspection for the OS evidence). Nothing was installed on the host.
- **Dates:** the PostgreSQL groups were assessed on 2026-12-21, on linux/amd64; the Keycloak sqlite group on 2026-12-22.
- **Change of the Keycloak image (2026-12-22).** Keycloak 26.8.2 was replaced by 26.8.4. The Guava finding and the three glibc AT_SECURE findings of 26.8.2 are not in 26.8.4, so their groups were removed; no exception was carried over.
- **Change of the PostgreSQL image (2026-12-21).** The previous digest (Alpine 3.24.4) had 40 accepted findings, all bound to it. 14 of them, in BusyBox, OpenSSL and libxml2, are fixed in the current image. The other 26, in gosu, were reassessed. No exception was carried over.

### Reachability classifications

| Classification | Meaning |
| --- | --- |
| `demonstrated-non-reachable` | The vulnerable code is absent from the image or from the binary, as shown by direct inspection of the artifact. |
| `likely-non-reachable` | The vulnerable code is present, but no caller of it was found. The paths the method cannot exclude are stated. |
| `reachable-with-compensating-controls` | The vulnerable code can be reached. Access, network and isolation controls reduce the risk. |
| `unknown-reachability` | Reachability has not been established. |

## 2. Assessed configurations

Every acceptance is restricted to the exact image digest **and** to the configurations below. A change to any of them requires a reassessment before the exceptions may be relied on.

| Configuration | PostgreSQL image used as | Exposure |
| --- | --- | --- |
| Admin plane | Keycloak's database (`postgres` service) | Internal `admin-db` network, no published port; capabilities dropped except the five the entrypoint needs; `no-new-privileges` |
| Platform database | `platform-db`, the platform's own database | TCP 5432 published on `127.0.0.1:15432` only; login roles `identivyr_migrator` and `identivyr_app` with SCRAM-SHA-256 and locally generated credentials; the superuser can log in only through the Unix socket inside the container |
| PostgreSQL discovery target | the disposable target of the PostgreSQL lab (`infra/postgresql-lab/`) | No published port; one disposable lab network per target; TLS 1.3 with the lab CA; certificate-only, non-superuser discovery login (`idv_discovery`); synthetic data only; deleted after each lab lifecycle and CI job |

Keycloak runs in the admin plane only: it listens on `127.0.0.1` only, as uid 1000, with `no-new-privileges` and `cap_drop: ALL` (`infra/admin-plane/compose.yaml`).

## 3. Findings by group

### A. gosu Go standard library (30 findings)

`/usr/local/bin/gosu` in the PostgreSQL image is built with the Go standard library v1.24.6, which Trivy flags with 1 CRITICAL and 29 HIGH CVEs that have a fix. The official entrypoint runs gosu once, as root, to switch to the `postgres` user before it executes PostgreSQL. In the discovery target the health check also runs it every few seconds, with constant arguments. It never stays running and takes no input from a user or from the network.

The register holds two groups: 26 CVEs that were also in the previous image and were reassessed for this one, and 4 newer ones (CVE-2026-97044, CVE-2026-97048, CVE-2026-97049 and CVE-2026-97053, in `net/http`, `mime/multipart` and IDNA processing).

Evidence, from the binary extracted from the pinned image. It is byte-identical to the one assessed on 2026-12-07 (SHA-256 `b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac`):

1. **Build information** (`go version -m`): go1.24.6, module `github.com/tianon/gosu` v1.20.0, dependencies `github.com/moby/sys/user` v0.4.1 and `golang.org/x/sys` v0.1.0, `CGO_ENABLED=0`.
2. **Symbol table.** The binary is not stripped (2,621 symbols). It has no symbol from `crypto`, `net`, `mime`, `encoding/asn1`, `encoding/xml`, `html/template` or vendored packages, and no `os.Root` method.
3. **govulncheck v1.10.0, binary mode** (database of 2026-12-16): no vulnerability at symbol level. The 30 CVEs match at module level only, except CVE-2026-39822, whose package `os` is linked but whose vulnerable `Root` functions are not in the binary.
4. **Complete package graph** (2026-12-07, same binary). The source of gosu tag `1.20`, built with go1.24.6 for linux/amd64 with CGO disabled, has 66 packages (`go list -deps`). None is `crypto/*`, `net*`, `mime*`, `html/*` or `vendor/*`.

**Classification:** `demonstrated-non-reachable`. The conclusion relies on the symbol-level data of the Go vulnerability database and on Trivy's mapping of CVEs to `stdlib`. The binary was not rebuilt from source and compared byte for byte. Every official PostgreSQL 18.7 variant examined ships the same gosu binary, and gosu 1.20 was the latest upstream release, so another variant would not remove these findings.

### B. BusyBox wget (3 findings)

CVE-2026-124747 (HIGH) is a heap buffer overflow in the BusyBox `wget` applet when it resumes (`-c`) an FTP download and the server reports a size below the resume offset. Trivy reports it for three packages of the same source, 1.38.0-r9; the fix is in 1.38.0-r12.

| Package | What it installs | Classification |
| --- | --- | --- |
| `busybox` | `/bin/busybox`, with the `wget` applet and its FTP code: **the vulnerable code is present** | `likely-non-reachable` |
| `busybox-binsh` | only the `/bin/sh` symbolic link | `demonstrated-non-reachable` |
| `ssl_client` | only `/usr/bin/ssl_client`, a 14 KB TLS helper without FTP strings | `demonstrated-non-reachable` |

- Nothing runs `wget` in these containers: not the entrypoint, the discovery target's start command, the health checks, the init scripts or any script of this repository.
- Not demonstrated: a process that can already run commands in the container could start `wget -c` against a hostile server. PostgreSQL allows that to a superuser (`COPY ... PROGRAM`), who already has command execution as the `postgres` user. In the platform database and the discovery target the superuser can log in only through the Unix socket; in the admin PostgreSQL also over TCP with its password, from the internal network that only Keycloak shares.

**Residual risk:** the vulnerable code is in the image, and only the absence of a caller was established. The Project Owner accepted this risk explicitly.

### C. SQLite in Keycloak (2 findings)

CVE-2026-154739 and CVE-2026-154740 (HIGH) in `sqlite-libs` 3.34.1-12.el9_9, fixed in 3.34.1-13.el9_9: heap overflows in the FTS5 extension, reachable only by a process that uses libsqlite3 to run attacker-chosen SQL or to open an attacker-supplied database. When assessed, no Keycloak 26.8.4 image contained the fixed package.

- In the image (3,012 files, 149 ELF objects) only the NSS soft token (`libsoftokn3.so`) and four NSS developer tools reference libsqlite3; there is no `rpm`, `dnf` or `sqlite3` program and no set-user-ID or set-group-ID file.
- The only process is the Keycloak JVM (uid 1000, `no-new-privileges`, `cap_drop: ALL`). In every sample taken (45, over an upgrade, sign-ins and token refreshes) its memory maps contained neither libsqlite3 nor libsoftokn3. Keycloak stores its data in PostgreSQL.
- **Limit:** the Java runtime in the image can load the NSS soft token, and with it libsqlite3, when the host kernel runs in FIPS mode. That configuration was not tested and is not accepted. `admin-plane.sh up` refuses a host in FIPS mode or whose state cannot be determined, and `admin-plane.sh verify` checks that the running JVM has loaded neither library. A direct `docker compose up` skips the first check; the start script then still refuses a reported FIPS mode, but not an undetermined state.

**Classification:** `likely-non-reachable`, restricted to this digest, linux/amd64 and this configuration, on a host verified as not in FIPS mode. **Residual risk:** the vulnerable library is in the image. The exception ends as soon as a corrected upstream image exists: that image is then adopted.

## 4. How the exceptions are enforced

- **Exact binding.** Each finding is bound by vulnerability id, the exact package URL with its version (plus `arch` and `distro` qualifiers for OS packages) and the exact location (file path or the image's OS target). An exception bound to a vulnerability id alone is rejected.
- **Platform.** A group can name a platform; the four PostgreSQL groups name `linux/amd64`. An image digest can cover several platforms, and the gosu binary has the same package URL and path on all of them. So the group applies only if the full scan report confirms the image digest and shows exactly that platform, read from the image's own configuration and not from the host or from the scan options. On another platform none of these exceptions applies, and the image cannot pass the gate. A report without a clear image or platform is an operational failure.
- **One image, two scans.** The full scan and the gate scan must be of the same image content and platform, or the job fails.
- **Per-digest.** The Trivy ignore file is generated per image digest, so an exception never carries over to another image or digest, even one that ships the identical gosu binary. **The generated file is not a security decision by itself:** Trivy checks neither the digest nor the platform it was generated for. It is valid only inside `scan-images.sh`, for that scan; used elsewhere, it can hide findings that nobody accepted.
- **Validation** (`infra/admin-plane/image_exceptions.py validate`) runs before every scan. It rejects missing or placeholder justifications, missing evidence or decision records, expired groups, validity over 90 days, unknown classifications, unpinned images, images not used by the lab and duplicates. On `main` only accepted groups are valid.
- **Reconciliation** re-checks the full JSON report independently of Trivy's own matching: every fixable CRITICAL or HIGH finding must match an exception exactly, or the scan fails. A finding without a package URL is never covered.
- **Operational failures are never covered.** A scanner, report, image or platform identification, validation or reconciliation failure fails the job for every image.
- **Suppressed findings stay visible** in the gate output, the reconciliation listing and the full reports.

The regression tests are in `infra/admin-plane/tests/`.

## 5. Findings without a fix

Findings without a fixed version are not gated and need no exception; they are reported on every scan and kept as residual risk. At assessment the PostgreSQL image had none. The Keycloak 26.8.4 image has 1 HIGH (`java-21-openjdk-headless`, CVE-2026-91403, vendor status "will not fix"), 32 MEDIUM and 32 LOW, whose reachability was not assessed.

## 6. Conditions

- **Scope:** the isolated local lab only, the exact digests above, and the configurations of §2. Every acceptance is also limited to **linux/amd64**, which the gate enforces (§4). The Keycloak acceptance holds only on a host that is not in FIPS mode.
- **Expiry:** 2027-01-06 for every group. An expired group fails validation and the gate.
- **No automatic renewal:** an expired group is removed, or reassessed and approved again.
- **Mandatory reassessment, even before expiry,** when an image digest, the network exposure, a trust boundary or the relevant functionality changes (for example exposing a service beyond loopback).

## 7. Reproduction

```bash
# Scan and gate, as in CI (needs Trivy 0.76.2 and python3)
infra/admin-plane/scan-images.sh /path/to/trivy /tmp/image-scan
python3 infra/admin-plane/image_exceptions.py validate

# gosu evidence (in a disposable Go container, gosu extracted from the pinned image)
go version -m gosu
go tool nm gosu | grep -cE ' (crypto/|net[./]|mime|encoding/(asn1|xml)|html/template)'   # 0
govulncheck -mode=binary gosu

# OS evidence (in a disposable container of the pinned image)
busybox --list | grep -x wget                                  # PostgreSQL image: wget
apk info -W /bin/sh /bin/busybox /usr/bin/ssl_client           # PostgreSQL image: the owning package of each file
find / -xdev -perm /6000 -type f                               # Keycloak image: no output
```

## 8. Built images

Two lab images are built from this repository rather than pulled by digest. They are scanned with the **failing** gate, and **no exception is possible** for them: a locally built image has no registry digest to bind an exception to, and `image_exceptions.py` refuses one.

| Image | Definition | Notes |
| --- | --- | --- |
| `identivyr-read-plane-jre` | `infra/read-plane/Dockerfile`: the official Temurin 25 JRE (Alpine) base pinned by digest, then `apk upgrade` | The read-plane runtime: one container per discovery target, read-only root, `cap_drop: ALL`, `no-new-privileges`, non-root user, resource limits. The jar is mounted read-only at run time. The upgrade removes fixable BusyBox and OpenSSL findings of the pinned base without an exception. |
| `identivyr-ad-dc` | `infra/active-directory-lab/Dockerfile`: `debian:trixie-slim` pinned by digest, Samba packages pinned to an exact version, other packages upgraded at build time | The disposable Samba AD domain controller of the Active Directory lab: no published port, one disposable network, synthetic directory data only. |

**Reproducibility limitations.** Packages upgraded at build time make these images depend on when and where they are built, not only on the commit: two builds of the same commit can contain different package versions; a scan result is valid for the image built in that CI job, not for a later local build; and neither image has a registry digest that a deployment could pin. The base images are pinned by digest, the Samba packages by exact version, and the failing gate runs on every CI build, so a fixable finding published later fails CI until the image is rebuilt. Pinning the package set and publishing the scanned image by digest would be needed before either image is used outside the lab.
