# Container image findings: evidence for the accepted exceptions

This document is the public evidence for the temporary vulnerability exceptions in [`infra/admin-plane/image-exceptions.json`](../../infra/admin-plane/image-exceptions.json). Each exception group links to one section below by its `evidence` field. The decisions that accepted the groups are recorded in [image-exception-decisions.md](image-exception-decisions.md). The Kind node image is handled separately and has no exception: see [kind-node-image.md](kind-node-image.md).

It summarises the technical evidence. It does not replace the scan reports, which CI produces on every run.

**Summary:** 44 findings in 8 groups, all accepted temporarily and all expiring on **2027-01-06**. 40 findings are in the PostgreSQL image (6 groups) and 4 in the Keycloak image (2 groups). No exception is renewed automatically.

## 1. Scope and method

| Image | Reference |
| --- | --- |
| PostgreSQL | `postgres:18.7-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71` (Alpine 3.24.4) |
| Keycloak | `quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43` (Red Hat UBI 9.9) |

- **Scanner:** Trivy 0.76.2, the version and checksum pinned in the CI workflow.
- **Gate:** CRITICAL and HIGH findings that have a fixed version fail the scan unless an accepted exception matches them exactly (§4).
- **Analysis tools:** disposable containers (Go toolchain and govulncheck v1.10.0 for the Go evidence; `readelf`, `busybox --list` and file-system inspection for the OS evidence). Nothing was installed on the host.
- **Dates:** the PostgreSQL and Guava groups were assessed on 2026-12-07; the Keycloak glibc group on 2026-12-13.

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

### A. gosu Go standard library (26 findings)

`/usr/local/bin/gosu` in the PostgreSQL image is built with the Go standard library v1.24.6, which Trivy flags with 1 CRITICAL and 25 HIGH CVEs. The official entrypoint runs gosu once, as root, to switch to the `postgres` user before it executes PostgreSQL; the healthcheck uses it the same way. It never stays running.

Evidence, from the binary extracted from the pinned image (SHA-256 `b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac`):

1. **Build information** (`go version -m`): go1.24.6, module `github.com/tianon/gosu` v1.20.0, dependencies `github.com/moby/sys/user` v0.4.1 and `golang.org/x/sys` v0.1.0, `CGO_ENABLED=0`.
2. **Symbol table.** The binary is not stripped (2,621 symbols). It has no symbol from `crypto/` (including `crypto/tls` and `crypto/x509`), `net`, `net/http`, `net/url`, `net/mail`, `mime`, `encoding/asn1`, `encoding/xml`, `html/template` or `vendor/golang.org/x/net`, and no `os.Root` method.
3. **govulncheck v1.10.0, binary mode:** no reachable vulnerability. The only package-level results concern the `os` and `internal/syscall/unix` `Root` functions, which are not in the binary.
4. **Complete package graph.** The source of gosu tag `1.20`, built with go1.24.6 for linux/amd64 with CGO disabled, has 66 packages (`go list -deps`). None is `crypto/*`, `net*`, `mime*`, `html/*` or `vendor/*`; the only `encoding` package is `encoding/binary`. The source does not use `os.Root`.

CVE-2025-68121 (CRITICAL, `crypto/tls` session resumption) is therefore absent from the binary and unreachable transitively. CVE-2026-39822 (`os` Root symlink escape) is the only finding whose package is linked; its vulnerable functions are not in the binary.

**Classification:** `demonstrated-non-reachable`. The conclusion relies on the symbol-level data of the Go vulnerability database and on Trivy's mapping of CVEs to `stdlib`. The binary was not rebuilt from source and compared byte for byte; its build information matches the source analysed. The same gosu binary is in every official PostgreSQL 18.7 variant, so changing the image variant would not remove these findings.

### B. BusyBox httpd (3 findings)

CVE-2026-140044 is an information disclosure in BusyBox `httpd` as started by Alpine's `busybox-extras-openrc` service. Trivy reports it for `busybox`, `busybox-binsh` and `ssl_client` because they share the source package.

- The image installs neither `busybox-extras` nor OpenRC.
- Its BusyBox binary has no `httpd` applet (`busybox --list`), the string `httpd` does not occur in the binary, and there is no `/usr/sbin/httpd`.

**Classification:** `demonstrated-non-reachable`. The vulnerable code is not in the image.

### C. OpenSSL QUIC (4 findings)

CVE-2026-107494 (unbounded RETIRE_CONNECTION_ID queueing) and CVE-2026-124709 (QUIC server stream state retained after a reset), each in `libcrypto3` and `libssl3` 3.5.9-r0.

- The QUIC implementation is part of `libssl`, so the code is present.
- The dynamic symbol tables of all 250 ELF files in the image were inspected: none imports a QUIC entry point (no `OSSL_QUIC_*` method, `SSL_new_listener`, `SSL_new_stream` or `SSL_accept_stream`).
- PostgreSQL uses OpenSSL for SCRAM and for TLS over TCP, never QUIC. QUIC needs UDP, and no service of any assessed configuration publishes or opens a UDP port. The discovery target uses TLS over TCP, which is the TLS stack, not QUIC.

**Classification:** `likely-non-reachable`. Not excluded by this method: a call that reaches QUIC through dynamic symbol lookup, or through an extension library loaded at run time.

### D. libxml2 xmlcatalog (1 finding)

CVE-2026-11979 is a set of stack buffer overflows in the `xmlcatalog` command-line utility (`--shell` mode), not in the libxml2 library. `/usr/bin/xmlcatalog` is not in the image: the `libxml2-utils` package is not installed.

**Classification:** `demonstrated-non-reachable`.

### E. libxml2 XPointer and XInclude (2 findings)

CVE-2026-86142 (XPointer evaluation) and CVE-2026-86144 (XInclude parse-flag propagation).

- `postgres` imports 60 libxml2 symbols, none of them `xmlXPtr*` or `xmlXInclude*`. In the image only `libxslt` and `xsltproc` import them.
- `xsltproc` is never run. `libxslt` is loaded only by the contrib `xml2` extension (`pgxml.so`), which is installed in no database and is untrusted, so only a superuser can create it.
- No login role of any assessed configuration is a superuser or has `CREATEROLE` or `CREATEDB`; `identivyr_owner` (reachable by `SET ROLE` from the migrator) cannot create an untrusted extension; the superuser is socket-only (`pg_hba.conf` rejects it over TCP, checked by `admin-plane.sh verify`). The discovery identity of the PostgreSQL target cannot create extensions, and the lab fixtures install `xml2` nowhere.

**Classification:** `likely-non-reachable`. Not demonstrated: internal libxml2 call paths to these functions were not traced.

### F. libxml2 SQL/XML (4 findings)

CVE-2026-86138 (dictionary), CVE-2026-86139 (URI escaping), CVE-2026-86140 (validation message formatting) and CVE-2026-86143 (output write callbacks) are in libxml2 code that the PostgreSQL SQL/XML functions can reach with XML supplied in SQL. The SQL/XML functions and the `xml` type are built in and cannot be revoked per role.

Principals that can submit SQL, and the compensating controls:

| Configuration | Who can run SQL | Controls |
| --- | --- | --- |
| Admin plane | `keycloak`, and the superuser through the socket | No published port; internal network |
| Platform database | `identivyr_migrator`, `identivyr_app` (and `identivyr_owner` by `SET ROLE` from the migrator); the superuser through the socket only | SCRAM-SHA-256 with locally generated 32-character passwords kept in the git-ignored `.secrets/` directory and mounted as files; `pg_hba.conf` admits only these two roles, to the `identivyr` database only; port bound to `127.0.0.1`; the runtime role has a connection limit and no administrative attributes |
| PostgreSQL discovery target | `idv_discovery`, the read-plane container holding its key | No published port; one network per target; certificate-only login; synthetic data only; deleted after each run; no volume, network or credential shared with the platform database or the admin plane |

**Classification:** `reachable-with-compensating-controls`.

**Residual risk:** a local process holding one of these role credentials, or code running inside the core runtime, could send crafted XML to attempt memory corruption in a PostgreSQL backend process. On the platform database this would put the evidence ledger at risk; its hash-chain verification detects later tampering only within its documented limits (see [architecture](../architecture.md#evidence-ledger)). On the discovery target the impact is limited to the disposable target.

### G. Guava in Keycloak (1 finding)

CVE-2026-102554 is a memory exhaustion when Java deserialization of a Guava `CompactHashMap`, `CompactHashSet` or `MapMakerInternalMap` reads an attacker-chosen size. Guava 33.6.0-jre is bundled at `opt/keycloak/lib/lib/main/com.google.guava.guava-33.6.0-jre.jar`.

- Whether any Keycloak code path deserializes attacker-controlled Java objects of these types has **not** been established.
- Keycloak listens on `127.0.0.1` only, in the isolated local lab.
- No newer Keycloak image existed when it was assessed.

**Classification:** `unknown-reachability`. **Residual risk:** a local denial of service of the admin identity provider.

### H. Keycloak glibc AT_SECURE (3 findings)

CVE-2026-136270 (HIGH) in `glibc`, `glibc-common` and `glibc-langpack-en` 2.34-290.el9_9, fixed in 2.34-290.el9_9.2: a privilege escalation through `OUTPUT_CHARSET` in a program that glibc runs in secure mode (AT_SECURE), that is a set-user-ID or set-group-ID program, or one with file capabilities, started by a less privileged user. The image has no package manager, so it cannot be patched at build time; it can be fixed only by an upstream rebuild.

- A recursive scan of the image (5,905 files under `/usr`, `/opt`, `/etc`, `/var`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/root` and `/home`) finds no set-user-ID or set-group-ID file.
- `getcap -r /` finds no file capability.
- The service runs as uid 1000 with `no-new-privileges:true` and `cap_drop: ALL` (`infra/admin-plane/compose.yaml`), so the kernel grants no privilege on `exec` and never sets AT_SECURE for a gain of privilege.

**Classification:** `demonstrated-non-reachable`, restricted to this digest and this configuration. A change to the service's user, capabilities or `no-new-privileges` setting requires reassessment.

## 4. How the exceptions are enforced

- **Exact binding.** Each finding is bound by vulnerability id, the exact package URL with its version (plus `arch` and `distro` qualifiers for OS packages) and the exact location (file path or the image's OS target). An exception bound to a vulnerability id alone is rejected.
- **Per-digest.** The Trivy ignore file is generated per image digest, so an exception never carries over to another image or digest, even one that ships the identical gosu binary.
- **Validation** (`infra/admin-plane/image_exceptions.py validate`) runs before every scan. It rejects missing or placeholder justifications, missing evidence or decision records, expired groups, validity over 90 days, unknown classifications, unpinned images, images not used by the lab and duplicates. On `main` only accepted groups are valid.
- **Reconciliation** re-checks the full JSON report independently of Trivy's own matching: every fixable CRITICAL or HIGH finding must match an exception exactly, or the scan fails. A finding without a package URL is never covered.
- **Operational failures are never covered.** A scanner, report, validation or reconciliation failure fails the job for every image.
- **Suppressed findings stay visible** in the gate output, the reconciliation listing and the full reports.

The regression tests are in `infra/admin-plane/tests/`.

## 5. Findings without a fix

Findings without a fixed version are not gated and need no exception; they are reported on every scan and kept as residual risk. At assessment the PostgreSQL image had none. The Keycloak image had 1 HIGH (`java-21-openjdk-headless`, CVE-2026-91403, vendor status "will not fix"), 26 MEDIUM and 32 LOW, whose reachability was not assessed.

## 6. Conditions

- **Scope:** the isolated local lab only, the exact digests above, and the configurations of §2.
- **Expiry:** 2027-01-06 for every group. An expired group fails validation and the gate.
- **No automatic renewal:** an expired group is removed, or reassessed and approved again.
- **Mandatory reassessment, even before expiry,** when an image digest, the network exposure, a trust boundary or the relevant functionality changes (for example enabling the `xml2` extension, using XML in the platform schema, or exposing a service beyond loopback).

## 7. Reproduction

```bash
# Scan and gate, as in CI (needs Trivy 0.76.2 and python3)
infra/admin-plane/scan-images.sh /path/to/trivy /tmp/image-scan
python3 infra/admin-plane/image_exceptions.py validate

# gosu evidence (in a disposable Go container, gosu extracted from the pinned image)
go version -m gosu
go tool nm gosu | grep -cE ' (crypto/|net[./]|mime|encoding/(asn1|xml)|html/template)'   # 0
govulncheck -mode=binary gosu

# OS evidence (pinned image's file system exported into a disposable container)
busybox --list | grep -x httpd                                                 # no output
readelf --dyn-syms -W usr/local/bin/postgres | grep -E 'xml(XInclude|XPtr)'    # no output
find / -xdev -perm /6000 -type f                                               # Keycloak image: no output
```

## 8. Built images

Two lab images are built from this repository rather than pulled by digest. They are scanned with the **failing** gate, and **no exception is possible** for them: a locally built image has no registry digest to bind an exception to, and `image_exceptions.py` refuses one.

| Image | Definition | Notes |
| --- | --- | --- |
| `identivyr-read-plane-jre` | `infra/read-plane/Dockerfile`: the official Temurin 25 JRE (Alpine) base pinned by digest, then `apk upgrade` | The read-plane runtime: one container per discovery target, read-only root, `cap_drop: ALL`, `no-new-privileges`, non-root user, resource limits. The jar is mounted read-only at run time. The upgrade removes fixable BusyBox and OpenSSL findings of the pinned base without an exception. |
| `identivyr-ad-dc` | `infra/active-directory-lab/Dockerfile`: `debian:trixie-slim` pinned by digest, Samba packages pinned to an exact version, other packages upgraded at build time | The disposable Samba AD domain controller of the Active Directory lab: no published port, one disposable network, synthetic directory data only. |

**Reproducibility limitations.** Packages upgraded at build time make these images depend on when and where they are built, not only on the commit: two builds of the same commit can contain different package versions; a scan result is valid for the image built in that CI job, not for a later local build; and neither image has a registry digest that a deployment could pin. The base images are pinned by digest, the Samba packages by exact version, and the failing gate runs on every CI build, so a fixable finding published later fails CI until the image is rebuilt. Pinning the package set and publishing the scanned image by digest would be needed before either image is used outside the lab.
