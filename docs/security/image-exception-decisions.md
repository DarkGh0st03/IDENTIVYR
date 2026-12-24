# Container image exceptions: decision record

This is the public record of the decisions on the exceptions in [`infra/admin-plane/image-exceptions.json`](../../infra/admin-plane/image-exceptions.json). **No exception is in force since 2026-12-23** (§6): sections 1 to 5 are history. The current state of the images is in [container-image-findings.md](container-image-findings.md).

Every decision was taken by the Project Owner, who alone accepts a risk. The Technical Coordinator reviews the work and its evidence independently; that technical review is not a risk acceptance. Every acceptance was **temporary**, restricted to the isolated local lab, the exact image digests and the assessed configurations, with expiry on 2027-01-06 and no automatic renewal.

## 1. 2026-12-07: initial acceptance

Decided after the independent technical review.

Accepted temporarily for the admin-plane lab, with the PostgreSQL and Keycloak digests listed in the evidence document:

| Group | Findings | Classification |
| --- | --- | --- |
| gosu Go standard library | 26 | demonstrated-non-reachable |
| BusyBox httpd | 3 | demonstrated-non-reachable |
| libxml2 xmlcatalog | 1 | demonstrated-non-reachable |
| OpenSSL QUIC | 4 | likely-non-reachable |
| libxml2 XPointer and XInclude | 2 | likely-non-reachable |
| libxml2 SQL/XML | 4 | reachable-with-compensating-controls |
| Guava in Keycloak | 1 | unknown-reachability |

Also decided:

- the pinned Alpine PostgreSQL image is retained. The official Debian variants ship the same gosu binary, so they would not remove its findings, and they add CRITICAL and HIGH findings for which no fix exists;
- the Keycloak findings without a fix (1 HIGH, 26 MEDIUM, 32 LOW) are acknowledged as residual risk of the local lab.

## 2. 2026-12-07: reassessment for the platform database

Decided after the independent technical review.

The platform database (`platform-db`) started to run on the same PostgreSQL digest and to publish TCP 5432 on `127.0.0.1:15432`, with new SQL-capable login roles. That changes network exposure and a trust boundary, so the groups bound to the digest were reassessed.

- The groups whose justification depends on exposure or on which roles can run SQL (OpenSSL QUIC, libxml2 XPointer and XInclude, libxml2 SQL/XML; 10 findings) were rewritten for the new configuration and **accepted again**, temporarily. Their classifications, bindings, evidence and expiry did not change.
- The other groups do not depend on exposure or roles and were not affected.
- The alternative of keeping the platform database unpublished, by running the core in a container on the same network, was recorded as the path to follow once the core is containerized.

## 3. 2026-12-14: Keycloak glibc acceptance and PostgreSQL target extension

Decided after the independent technical review.

- **Keycloak glibc AT_SECURE** (CVE-2026-136270, 3 findings, `demonstrated-non-reachable`): accepted temporarily, restricted to the assessed digest and configuration (uid 1000, `no-new-privileges`, `cap_drop: ALL`, no set-user-ID, set-group-ID or file-capability program in the image, loopback only). A change to the service's user, capabilities or `no-new-privileges` setting requires reassessment.
- **PostgreSQL discovery target:** the 40 accepted PostgreSQL findings (6 groups) were extended to the disposable PostgreSQL discovery target configuration (no published port, one disposable lab network per target, TLS 1.3 with the lab CA, certificate-only non-superuser discovery login, synthetic data only, deleted after each lifecycle and CI job). No finding was duplicated; the findings, classifications, digest binding, evidence and expiry are unchanged.

After this decision the register holds **44 accepted findings in 8 groups** (PostgreSQL 40, Keycloak 4) and none proposed.

## 4. 2026-12-21: PostgreSQL image change and new acceptance

Vulnerability data published after the last assessment added 12 HIGH findings with a fix to the unchanged PostgreSQL image. The image was replaced by the current official build of the same PostgreSQL release, on Alpine 3.25.1.

- **Removed:** all 40 PostgreSQL findings accepted in sections 1 to 3. They were bound to the previous digest, and none was carried over. This ends the accepted residual risk of the libxml2 SQL/XML group.
- **Accepted temporarily,** for the new digest:

| Group | Findings | Classification |
| --- | --- | --- |
| gosu Go standard library, reassessed | 26 | demonstrated-non-reachable |
| gosu Go standard library, new CVEs | 4 | demonstrated-non-reachable |
| BusyBox wget, `busybox` package | 1 | likely-non-reachable |
| BusyBox wget, `busybox-binsh` and `ssl_client` packages | 2 | demonstrated-non-reachable |

- **Restricted to** the exact digest, the linux/amd64 platform, and the three assessed configurations: the admin-plane PostgreSQL, the platform database on `127.0.0.1:15432`, and the disposable discovery target.
- **The residual risk of the `busybox` package is explicitly accepted:** the vulnerable code is in the image, and only the absence of a caller was established.
- The expiry stays 2027-01-06. The Keycloak groups are unchanged.

**Technical review (2026-12-21), separate from the acceptance above.** The Technical Coordinator independently verified the image change and the evidence: the raw scan reports and their checksums, the exact reconciliation of the exceptions, the gate tests, the reachability evidence and the content prepared for publication. The review found one defect: the platform limit was enforced only for the BusyBox findings, because the gosu findings look the same on every platform. It was corrected before publication. The four groups now name `linux/amd64`, and the gate applies them to no other platform ([how](container-image-findings.md#4-how-the-exceptions-are-enforced)). The correction enforces the limit already accepted; the findings, the acceptance, its date and its expiry did not change.

After this decision the register holds **37 accepted findings in 6 groups** (PostgreSQL 33, Keycloak 4) and none proposed.

## 5. 2026-12-22: Keycloak 26.8.4 and its sqlite findings

Keycloak 26.8.2 was replaced by 26.8.4. The Guava group and the Keycloak glibc AT_SECURE group no longer match any finding of the new image and were removed; nothing was carried over.

The Project Owner accepted temporarily CVE-2026-154739 and CVE-2026-154740 in `sqlite-libs` classified `likely-non-reachable`. The acceptance is restricted to the exact 26.8.4 digest, linux/amd64, the verified laboratory configuration and hosts verified as not in FIPS mode. It covers no other finding. A corrected upstream image, once available, replaces the exception.

After this decision the register holds **35 accepted findings in 5 groups** (PostgreSQL 33, Keycloak 2) and none proposed.

## 6. 2026-12-23: every exception removed

No risk was accepted and nothing was renewed. The findings were removed instead:

- **Keycloak.** The upstream tag 26.8.4 was rebuilt with the corrected `sqlite-libs`. Its new digest was pinned, and the group of the previous digest was removed. On 2026-12-24 a further upstream rebuild was pinned, for CVE-2026-149235 in NSS and NSPR. It needed no exception.
- **PostgreSQL.** No official image had the corrections, so the image is built here from the official one ([how](container-image-findings.md#8-built-images)). The four groups of the official digest were removed. An image built here can carry no exception.

After this change the register holds **no group**.

## 7. Conditions common to every group

- **Scope:** the isolated local lab only, and only the exact image digests and configurations assessed.
- **Expiry:** at most 90 days after creation. An expired group fails validation and the scan gate.
- **Renewal:** never automatic. An expired group is removed, or reassessed and approved again.
- **Platform:** a group that names a platform is valid only for a scan of that platform.
- **Reassessment:** mandatory, even before expiry, when an image digest, the network exposure, a trust boundary or the relevant functionality changes.
- **Proposed groups** never apply on `main`; they are applied only to review a change on another branch, and they fail validation on `main` until accepted.
