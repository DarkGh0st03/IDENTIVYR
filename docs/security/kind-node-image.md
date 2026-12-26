# Kind node image: report-only scan gate

This is the public assessment and decision record for the report-only treatment of the Kind node image. It is the `record` of the approval in [`infra/admin-plane/lab-image-gate.json`](../../infra/admin-plane/lab-image-gate.json).

- **Image:** `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5`, the node image the kind v0.33.0 release lists for Kubernetes 1.37 (Debian 13.6 base).
- **Used by:** the disposable clusters of the laboratories only ([list](#exposure-in-the-lab)). It is not a platform image and is not part of the admin plane's `compose.yaml`.
- **Decision (Project Owner, 2026-12-25, after a new assessment; first decided on 2026-12-08):** keep the image in the scanned inventory with full reports, summary, gate and reconciliation, but make **its gate report-only**: its findings are printed and annotated as CI warnings and do not fail the job. The Compose images keep the failing gate. **No exception was created** for this image.
- **Bound to this exact digest**, with a review date of **2027-03-25**, 90 days after the decision, the most that the rules allow. The gate refuses the approval on that day already: the last valid day is 2027-03-24 (UTC). It is never renewed automatically.
- **Ends earlier** at the next stable kind release, which has to be assessed: the gate does not detect that by itself. It ends at once if the lab holds real data, hosts applications or is exposed beyond loopback.

## Findings at assessment

Scan of 2026-12-24 with Trivy 0.76.2, vulnerability database of 2026-12-24 19:11 UTC, `linux/amd64`. The first assessment, of 2026-12-08, is beside it. The image is the same: what grew is what is known about it.

| Measure | 2026-12-08 | 2026-12-24 |
| --- | --- | --- |
| All findings by severity | CRITICAL 5, HIGH 301, MEDIUM 490, LOW 251, UNKNOWN 27 | CRITICAL 7, HIGH 387, MEDIUM 562, LOW 274, UNKNOWN 27 |
| Gate findings (CRITICAL or HIGH with a fixed version) | 245 (75 distinct vulnerability ids) | **314** (83 distinct vulnerability ids) |
| In Debian packages / in Go binaries | 101 / 144 | 105 / 209 |
| CRITICAL with a fix | 5: `perl-base` (3), `libbrotli1` (1), `google.golang.org/grpc` in `containerd-fuse-overlayfs-grpc` (1) | 7: the same 5, and `grpc-gateway/v2` in `containerd` and `crictl` (2) |

kind v0.33.0 is the latest stable release, and v1.37.0 is its only 1.37 image. The v1.36.4 image had more findings on 2026-12-23 (346, 9 CRITICAL).

The Go findings are in `kubelet`, `kubeadm`, `kubectl`, `containerd` and its shims, `ctr`, `crictl`, `runc` and the CNI plugins; they can be removed only by a new upstream node image. The Debian findings can be removed only by a rebuilt base. IDENTIVYR does not build its own node image. New vulnerability data can raise the count for the same digest; every scan reports the current figure.

## Exposure in the lab

The image starts:

- the Kubernetes lab (`infra/kubernetes-lab/kubernetes-lab.sh`) and its CI job, with tokens that last 10 minutes for the discovery, the executor and the verifier;
- the cluster of the security tests of the remediation (`infra/remediation-gate/gate.sh`), with tokens that last two hours;
- a cluster created by hand for `k8s_potential_steps.py`, which compares the evaluator with a real cluster, with tokens that last two hours.

| Property | Value |
| --- | --- |
| Lifetime | Disposable: created for a lab, a test or a CI job, and never kept between sessions |
| Privileges | Kind runs the node as a **privileged** container. A container escape through a node component would reach the Docker host (the developer's Docker VM or the ephemeral CI runner) |
| Network | Dedicated bridge network; **only** the API server is published, on `127.0.0.1`; outbound traffic is possible through Docker's NAT |
| Workloads | The scripts of the lab deploy no workload. One test, `k8s_potential_steps.py`, runs short-lived pods of its own on a disposable cluster, with an image that is already on the node, a file of the node mounted read-only and synthetic data. The conditions allow it: it is not an application. |
| Data | Synthetic only. Credentials: Kind's own admin kubeconfig (lab directory) and the tokens above |

## Conditions

- Accepted as **residual risk of the disposable lab**, not as an exception: nothing is suppressed, and every finding stays in the CI report and in the job's warnings.
- Report-only applies **only** to a lab image of `infra/kubernetes-lab/versions.env` whose exact digest is approved in `lab-image-gate.json` (`image_exceptions.py lab-gate`). Another digest of `kindest/node`, or any new lab image, is gated like a Compose image and fails with "Lab image not approved for report-only" until it is reassessed and approved. A Compose image can never be approved. After the review date the gate file is invalid and the scan fails.
- **Findings are not operational failures.** Any other failure (full scan, report validation, table report, ignore-file generation, gate scan, reconciliation, lab gate check, exception validation) is operational: it fails the job for every image, report-only or not, and is never downgraded to a warning.
- Reassess at every kind release, before the review date, and before the Kind lab is used for anything but synthetic data, kept running, exposed beyond loopback, or used to host applications.
- Never run the Kind lab next to real credentials or data on the same Docker host.
- Regression tests: `infra/admin-plane/tests/test_scan_gate.py`.
