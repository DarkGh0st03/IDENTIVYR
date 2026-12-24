# Container image findings and exceptions

This document describes how the container images of the laboratory are scanned, and the state of the exception register, [`infra/admin-plane/image-exceptions.json`](../../infra/admin-plane/image-exceptions.json). The decisions taken so far are in [image-exception-decisions.md](image-exception-decisions.md). The Kind node image is handled separately and has no exception: see [kind-node-image.md](kind-node-image.md).

It summarises the technical evidence. It does not replace the scan reports, which CI produces on every run.

**Summary: the register is empty.** No exception is in force. The 35 findings accepted until 2027-01-06 were removed by correcting the two images that had them, before the expiry. No exception was renewed.

## 1. Scope and method

| Image | Reference | CRITICAL or HIGH findings with a fix, 2026-12-24 |
| --- | --- | --- |
| PostgreSQL | `identivyr-postgresql:18.7-r1`, built from `postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` (§8) | 0 |
| Keycloak | `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` (Red Hat UBI 9.9) | 0 |

- **Scanner:** Trivy 0.76.2, the version and checksum pinned in the CI workflow.
- **Gate:** CRITICAL and HIGH findings that have a fixed version fail the scan unless an accepted exception matches them exactly (§4).
- New vulnerability data can add findings to an unchanged image. The table is the state on its date; every scan reports the current one.

### Reachability classifications

An exception, if one is ever needed again, names one of these:

| Classification | Meaning |
| --- | --- |
| `demonstrated-non-reachable` | The vulnerable code is absent from the image or from the binary, as shown by direct inspection of the artifact. |
| `likely-non-reachable` | The vulnerable code is present, but no caller of it was found. The paths the method cannot exclude are stated. |
| `reachable-with-compensating-controls` | The vulnerable code can be reached. Access, network and isolation controls reduce the risk. |
| `unknown-reachability` | Reachability has not been established. |

## 2. Configurations

| Configuration | Image used as | Exposure |
| --- | --- | --- |
| Admin plane | Keycloak's database (`postgres` service) | Internal `admin-db` network, no published port; capabilities dropped except the five the entrypoint needs; `no-new-privileges` |
| Platform database | `platform-db`, the platform's own database | TCP 5432 published on `127.0.0.1:15432` only; login roles `identivyr_migrator` and `identivyr_app` with SCRAM-SHA-256 and locally generated credentials; the superuser can log in only through the Unix socket inside the container |
| PostgreSQL discovery target | the disposable target of the PostgreSQL lab (`infra/postgresql-lab/`) | No published port; one disposable lab network per target; TLS 1.3 with the lab CA; certificate-only, non-superuser discovery login (`idv_discovery`); synthetic data only; deleted after each lab lifecycle and CI job |
| Keycloak | the admin plane's identity provider | `127.0.0.1` only, uid 1000, `no-new-privileges`, `cap_drop: ALL`; refused on a host in FIPS mode |

## 3. Findings removed

| Findings | Image that had them | How they were removed |
| --- | --- | --- |
| 30 in the Go standard library 1.24.6 of `gosu` | the official PostgreSQL image | `gosu` 1.20, the same release, compiled with Go 1.27.5 |
| 3 in BusyBox 1.38.0-r9 (CVE-2026-124747) | the official PostgreSQL image | Alpine packages upgraded at build time |
| 2 in `sqlite-libs` 3.34.1-12.el9_9 (CVE-2026-154739, CVE-2026-154740) | the first build of Keycloak 26.8.4, `sha256:787cf57b…` | upstream rebuilt the tag with the corrected package; the new digest was pinned |
| 6 in NSS and NSPR (CVE-2026-149235), fixed upstream in December 2026 | the second build of Keycloak 26.8.4, `sha256:2fb894a2…` | upstream rebuilt the tag again; the third build is pinned. They never had an exception |

The evidence on which those findings had been accepted is in earlier revisions of this document.

## 4. How the exceptions are enforced

- **Exact binding.** Each finding is bound by vulnerability id, the exact package URL with its version (plus `arch` and `distro` qualifiers for OS packages) and the exact location (file path or the image's OS target). An exception bound to a vulnerability id alone is rejected.
- **Platform.** A group can name a platform. An image digest can cover several platforms, and a language package can have the same package URL and path on all of them. So such a group applies only if the full scan report confirms the image digest and shows exactly that platform, read from the image's own configuration and not from the host or from the scan options. On another platform it covers nothing. A report without a clear image or platform is an operational failure.
- **Current database.** Trivy reuses its vulnerability database for a day, which is enough to miss a fix published since. The gate downloads it again at every run, prints its date and uses that copy for all images. If the download fails, or its next update is already due, nothing is scanned and the job fails.
- **One image, two scans.** The full scan and the gate scan must be of the same image content and platform, or the job fails.
- **Per-digest.** The Trivy ignore file is generated per image digest, so an exception never carries over to another image or digest, even one that ships the same binary. **The generated file is not a security decision by itself:** Trivy checks neither the digest nor the platform it was generated for. It is valid only inside `scan-images.sh`, for that scan; used elsewhere, it can hide findings that nobody accepted.
- **Pinned or built here.** Every image of the Compose file is pinned by digest or listed by its exact name in `infra/admin-plane/built-images.env`. Any other image fails the scan before it starts.
- **Validation** (`infra/admin-plane/image_exceptions.py validate`) runs before every scan. It rejects missing or placeholder justifications, missing evidence or decision records, expired groups, validity over 90 days, unknown classifications, unpinned images, images not used by the lab and duplicates. On `main` only accepted groups are valid.
- **Reconciliation** re-checks the full JSON report independently of Trivy's own matching: every fixable CRITICAL or HIGH finding must match an exception exactly, or the scan fails. A finding without a package URL is never covered.
- **Operational failures are never covered.** A scanner, report, image or platform identification, validation or reconciliation failure fails the job for every image.
- **Suppressed findings stay visible** in the gate output, the reconciliation listing and the full reports.

The regression tests are in `infra/admin-plane/tests/`.

## 5. Findings without a fix

Findings without a fixed version are not gated and need no exception; they are reported on every scan and kept as residual risk. Their reachability is not assessed. The PostgreSQL image had none that is CRITICAL or HIGH on 2026-12-23. The Keycloak image has some: the scan report lists them.

## 6. Conditions for a new exception

- **Scope:** the isolated local lab only, an exact image digest and an assessed configuration.
- **Expiry:** at most 90 days. An expired group fails validation and the gate. It is never renewed automatically: it is removed, or reassessed and approved again.
- **Mandatory reassessment, even before expiry,** when an image digest, the network exposure, a trust boundary or the relevant functionality changes (for example exposing a service beyond loopback).

## 7. Reproduction

```bash
# Scan and gate, as in CI (needs Docker, Trivy 0.76.2 and python3)
infra/admin-plane/scan-images.sh /path/to/trivy /tmp/image-scan
python3 infra/admin-plane/image_exceptions.py validate

# What was corrected in the PostgreSQL image (after a build)
docker run --rm --entrypoint gosu identivyr-postgresql:18.7-r1 --version    # 1.20, built with go1.27.5
docker run --rm --entrypoint apk identivyr-postgresql:18.7-r1 list -I busybox
```

## 8. Built images

Three lab images are built from this repository rather than pulled by digest. They are scanned with the **failing** gate, and **no exception is possible** for them: a locally built image has no registry digest to bind an exception to, and `image_exceptions.py` refuses one.

| Image | Definition | Notes |
| --- | --- | --- |
| `identivyr-read-plane-jre` | `infra/read-plane/Dockerfile`: the official Temurin 25 JRE (Alpine) base pinned by digest, then `apk upgrade` | The read-plane runtime: one container per discovery target, read-only root, `cap_drop: ALL`, `no-new-privileges`, non-root user, resource limits. The jar is mounted read-only at run time. The upgrade removes fixable BusyBox and OpenSSL findings of the pinned base without an exception. |
| `identivyr-postgresql` | `infra/postgresql-image/Dockerfile`: the official PostgreSQL 18.7 image (Alpine) pinned by digest; `gosu` 1.20 compiled from its commit with a Go image pinned by digest; then `apk upgrade` | Every PostgreSQL of the labs and of the integration tests. PostgreSQL itself is the official build. The official image returns when one passes the gate. |
| `identivyr-ad-dc` | `infra/active-directory-lab/Dockerfile`: `debian:trixie-slim` pinned by digest, Samba packages pinned to an exact version, other packages upgraded at build time | The disposable Samba AD domain controller of the Active Directory lab: no published port, one disposable network, synthetic directory data only. |

**Reproducibility limitations.** Packages upgraded at build time make these images depend on when and where they are built, not only on the commit: two builds of the same commit can contain different package versions; a scan result is valid for the image built in that CI job, not for a later local build; and none of the images has a registry digest that a deployment could pin. The base images are pinned by digest, the Samba packages by exact version, and the failing gate runs on every CI build, so a fixable finding published later fails CI until the image is rebuilt. Pinning the package set and publishing the scanned image by digest would be needed before any of them is used outside the lab.
