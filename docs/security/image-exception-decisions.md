# Container image exceptions: decision record

This is the public record of the decisions behind the accepted groups in [`infra/admin-plane/image-exceptions.json`](../../infra/admin-plane/image-exceptions.json). Each accepted group's `approval.record` field links to one section below. The technical evidence is in [container-image-findings.md](container-image-findings.md).

Every decision was taken by the Project Owner after an independent review by the Technical Coordinator. Every acceptance is **temporary**, restricted to the isolated local lab, the exact image digests and the assessed configurations. Every group expires on **2027-01-06** and is never renewed automatically.

## 1. 2026-12-07: initial acceptance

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

The platform database (`platform-db`) started to run on the same PostgreSQL digest and to publish TCP 5432 on `127.0.0.1:15432`, with new SQL-capable login roles. That changes network exposure and a trust boundary, so the groups bound to the digest were reassessed.

- The groups whose justification depends on exposure or on which roles can run SQL (OpenSSL QUIC, libxml2 XPointer and XInclude, libxml2 SQL/XML; 10 findings) were rewritten for the new configuration and **accepted again**, temporarily. Their classifications, bindings, evidence and expiry did not change.
- The other groups do not depend on exposure or roles and were not affected.
- The alternative of keeping the platform database unpublished, by running the core in a container on the same network, was recorded as the path to follow once the core is containerized.

## 3. 2026-12-14: Keycloak glibc acceptance and PostgreSQL target extension

- **Keycloak glibc AT_SECURE** (CVE-2026-136270, 3 findings, `demonstrated-non-reachable`): accepted temporarily, restricted to the assessed digest and configuration (uid 1000, `no-new-privileges`, `cap_drop: ALL`, no set-user-ID, set-group-ID or file-capability program in the image, loopback only). A change to the service's user, capabilities or `no-new-privileges` setting requires reassessment.
- **PostgreSQL discovery target:** the 40 accepted PostgreSQL findings (6 groups) were extended to the disposable PostgreSQL discovery target configuration (no published port, one disposable lab network per target, TLS 1.3 with the lab CA, certificate-only non-superuser discovery login, synthetic data only, deleted after each lifecycle and CI job). No finding was duplicated; the findings, classifications, digest binding, evidence and expiry are unchanged.

After this decision the register holds **44 accepted findings in 8 groups** (PostgreSQL 40, Keycloak 4) and none proposed.

## 4. Conditions common to every group

- **Scope:** the isolated local lab only, and only the exact image digests and configurations assessed.
- **Expiry:** 2027-01-06. An expired group fails validation and the scan gate.
- **Renewal:** never automatic. An expired group is removed, or reassessed and approved again.
- **Reassessment:** mandatory, even before expiry, when an image digest, the network exposure, a trust boundary or the relevant functionality changes.
- **Proposed groups** never apply on `main`; they are applied only to review a change on another branch, and they fail validation on `main` until accepted.
