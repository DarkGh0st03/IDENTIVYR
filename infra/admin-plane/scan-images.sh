#!/usr/bin/env bash
# Vulnerability scan of the lab container images (ADR-033, review item R05; M1.2 adds the Kind node image;
# M1.3 adds the read plane's runtime image and the locally built Samba AD DC image).
#
# Scans every image in compose.yaml (pinned by digest, or built here), the runtime images in infra/read-plane/images.env and
# the images built from this repository (built-images.env), both gated like the Compose images, and the
# lab images pinned in infra/kubernetes-lab/versions.env, with Trivy, OS packages and language
# packages (for example the Java libraries inside Keycloak):
#
#   0. Validates image-exceptions.json (image_exceptions.py validate): mandatory justification,
#      evidence, classification and dates, expiry not reached, at most 90 days of validity,
#      exact bindings, no CVE-only entries. Any violation fails the scan before Trivy runs.
#   1. Full report, every severity, fixed and unfixed: JSON and table in the report directory,
#      and a severity summary in the log.
#   2. Gate: fails on any CRITICAL or HIGH vulnerability for which a fixed version exists,
#      unless an exception for THIS image digest matches it by id, package URL (with version)
#      and location, and, for an exception bound to a platform, unless the full report says that
#      this platform was scanned. The Trivy ignore file is generated per image digest, from the
#      full report, into the report directory, so another image, a new digest or another platform
#      inherits nothing. The gate scan's own report must be of the same image content and platform
#      as the full report (same-scan). Suppressed findings are still printed (--show-suppressed);
#      nothing is dropped silently. The ignore file means nothing outside this script: Trivy checks
#      neither the digest nor the platform it was generated for.
#   3. Reconciliation: the same rule checked again on the full JSON report, independently of
#      Trivy's ignore matching (exact id, package URL and location; a finding without a package
#      URL is never covered).
#
# Only ACCEPTED exceptions apply. IDV_EXCEPTIONS_MODE=review (set by CI for pull requests and
# feature branches, never for main) also applies PROPOSED exceptions, with a warning, so that they
# can be reviewed; on main, and by default, a proposed exception fails validation.
#
# Unfixed vulnerabilities do not fail the gate (no image update can remove them), but they stay
# in the report and the summary, and are reviewed as residual risk.
#
# Lab target images (versions.env: the Kind node image) are scanned the same way, with full reports,
# summary, gate and reconciliation. The gate of a lab image is REPORT-ONLY only if lab-image-gate.json
# approves its exact digest (Project Owner decision, 2026-12-08, M1.2; assessment in
# docs/security/kind-node-image.md): its findings are then printed and annotated
# as warnings and do not fail the job. A different digest or a new lab image is gated like a Compose
# image until reassessed. A lab image must not also be a Compose image, so the Compose gate never
# inherits this mode.
#
# Findings and operational failures are kept apart (M1.2 review, R04). The gate scan uses Trivy's
# exit code 3 for findings and reconcile exits 3 for uncovered findings; any other failure of the
# full scan, the summary (report validation), the table conversions, the ignore-file generation, the
# gate scan, the check that both scans are of the same image and platform, the reconciliation or the lab gate check is OPERATIONAL: an ::error:: annotation and a
# failing job, for every image, report-only or not. It is never downgraded to a warning.
#
# Every run downloads the vulnerability database again and prints its date. If that fails, nothing is scanned.
#
# Usage: scan-images.sh <trivy-binary> <report-directory>
set -euo pipefail
export TRIVY_DISABLE_VEX_NOTICE=true

trivy="$1"
reports="$2"
here="$(cd "$(dirname "$0")" && pwd)"
mode="${IDV_EXCEPTIONS_MODE:-accepted-only}"
case "$mode" in
  accepted-only) allow=() ;;
  review) allow=(--allow-proposed) ;;
  *) echo "IDV_EXCEPTIONS_MODE must be accepted-only or review, got '$mode'." >&2; exit 1 ;;
esac
exceptions=(python3 "$here/image_exceptions.py")
mkdir -p "$reports"

mapfile -t images < <(grep -E '^\s*image:\s*\S+@sha256:[0-9a-f]{64}\s*$' "$here/compose.yaml" | awk '{print $2}' | sort -u)
# Several services may share one image (the admin PostgreSQL and platform-db do): scan each once.
pinned_lines="$(grep -cE '^\s*image:\s*\S+@sha256:[0-9a-f]{64}\s*$' "$here/compose.yaml")"
total_images="$(grep -cE '^\s*image:' "$here/compose.yaml")"
# A Compose image may also be one built here: then built-images.env names it exactly, and it is built, scanned
# and gated below, with no exception possible.
built_lines=0
if [ -f "$here/built-images.env" ]; then
  while read -r image; do
    if grep -qxE '[A-Z_]+_IMAGE='"${image//./\\.}" "$here/built-images.env"; then built_lines=$((built_lines + 1)); fi
  done < <(sed -nE 's/^\s*image:\s*(identivyr-[a-z0-9-]+:[a-z0-9.-]+)\s*$/\1/p' "$here/compose.yaml")
fi
if [ "${#images[@]}" -eq 0 ] || [ "$((pinned_lines + built_lines))" -ne "$total_images" ]; then
  echo "Every image in compose.yaml must be pinned by digest or listed in built-images.env (found $pinned_lines pinned and $built_lines built of $total_images)." >&2
  exit 1
fi
echo "Images: ${#images[@]} distinct pinned by digest, for $pinned_lines of $total_images service(s); $built_lines service(s) use an image built here"
# Runtime images beside the targets, pinned by digest (read-plane/images.env; none at present: the read
# plane's JRE image is built, see built-images.env). They are gated exactly like the Compose images:
# failing gate, never report-only.
runtime_env="$here/../read-plane/images.env"
if [ -f "$runtime_env" ]; then
  mapfile -t runtime_images < <(grep -E '^[A-Z_]+_IMAGE=' "$runtime_env" | cut -d= -f2-)
  for image in "${runtime_images[@]}"; do
    if ! [[ "$image" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
      echo "Every runtime image in read-plane/images.env must be pinned by digest (got '$image')." >&2
      exit 1
    fi
    case " ${images[*]} " in *" $image "*) ;; *) images+=("$image") ;; esac
  done
  echo "Runtime images: ${#runtime_images[@]} (read plane beside the targets; failing gate)"
fi
# Images the labs build locally (M1.3: the Samba AD DC, infra/active-directory-lab), listed in
# built-images.env with their build context. Built here from the repository's Dockerfile (base pinned by
# digest, packages by exact version) and gated like the Compose images; having no registry digest, they
# can carry no exception. A build failure is operational (the image could not be scanned).
built_env="$here/built-images.env"
built_images=()
if [ -f "$built_env" ]; then
  while IFS='=' read -r key value; do
    case "$key" in
      *_IMAGE)
        context="$(sed -n "s/^${key%_IMAGE}_CONTEXT=//p" "$built_env")"
        if ! [[ "$value" =~ ^identivyr-[a-z0-9-]+:[a-z0-9.-]+$ ]] || [ -z "$context" ] || [ ! -f "$here/../../$context/Dockerfile" ]; then
          echo "built-images.env: $key must name identivyr-<name>:<tag> with a ${key%_IMAGE}_CONTEXT holding a Dockerfile." >&2
          exit 1
        fi
        rc=0
        if [ "${IDV_LAB_PREBUILT_IMAGES:-}" = 1 ]; then
          # tools/validation/cloud.sh built the same Dockerfile beforehand: the labs run that image, so it is the one gated.
          docker image inspect "$value" >/dev/null || rc=$?
        else
          docker build -q -t "$value" "$here/../../$context" >/dev/null || rc=$?
        fi
        if [ "$rc" -ne 0 ]; then
          echo "::error title=Image scan operational failure::$value: docker build of $context failed, or its prebuilt image is missing (exit $rc). The image could not be scanned, so the job fails."
          exit 1
        fi
        built_images+=("$value")
        images+=("$value")
        ;;
    esac
  done < <(grep -E '^[A-Z_]+_IMAGE=' "$built_env")
  echo "Built images: ${#built_images[@]} (built from this repository; failing gate, no exception possible)"
fi
# Lab images run outside Compose (M1.2: the Kind node image of the Kubernetes lab), pinned by digest.
lab_env="$here/../kubernetes-lab/versions.env"
lab_images=()
if [ -f "$lab_env" ]; then
  mapfile -t lab_images < <(grep -E '^[A-Z_]+_IMAGE=' "$lab_env" | cut -d= -f2-)
  for image in "${lab_images[@]}"; do
    if ! [[ "$image" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
      echo "Every lab image in versions.env must be pinned by digest (got '$image')." >&2
      exit 1
    fi
    for compose_image in "${images[@]}"; do
      if [ "$compose_image" = "$image" ]; then
        echo "Lab image $image is also a Compose image: its gate cannot be report-only." >&2
        exit 1
      fi
    done
  done
  echo "Lab images: ${#lab_images[@]} (Kubernetes lab; gate report-only only for an approved digest)"
fi

echo "Exceptions: validating image-exceptions.json (mode: $mode)"
rc=0; "${exceptions[@]}" validate "${allow[@]}" || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "::error title=Image scan operational failure::image-exceptions.json validation failed (exit $rc). No image was scanned."
  exit 1
fi

# Trivy keeps a downloaded database for a day, and a day is enough to miss a fix published since. So the copy is
# removed and downloaded again: without network nothing is scanned, and no older copy can take its place.
database="$reports/vulnerability-database.json"
rm -f "$database"
rc=0
{ "$trivy" clean --vuln-db && "$trivy" image --no-progress --download-db-only \
    && "$trivy" --version --format json > "$database" && "${exceptions[@]}" database --report "$database"; } || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "::error title=Image scan operational failure::the vulnerability database could not be downloaded, or it is not current (exit $rc). No image was scanned."
  exit 1
fi

status=0
operational_failures=0
gated_findings=0
lab_findings=0

# An operational failure (scanner, report generation, validation, reconciliation or gate-file error)
# is never a finding: it fails the scan whatever the image's gate mode (M1.2 review, R04).
operational() {
  status=1
  operational_failures=$((operational_failures + 1))
  echo "::error title=Image scan operational failure::$1: $2 failed (exit $3). This is not a vulnerability finding: the scan of this image is incomplete, so the job fails."
}

for image in "${images[@]}" "${lab_images[@]}"; do
  is_lab=false
  for lab_image in "${lab_images[@]}"; do
    if [ "$lab_image" = "$image" ]; then is_lab=true; fi
  done
  name="$(basename "${image%%[:@]*}")"

  # Report-only applies only to the exact lab digest the Project Owner approved (lab-image-gate.json).
  # Exit 4: a new digest or new lab image, gated like a Compose image until reassessed.
  report_only=false
  if "$is_lab"; then
    rc=0; "${exceptions[@]}" lab-gate --image "$image" || rc=$?
    case "$rc" in
      0) report_only=true ;;
      4) ;;
      *) operational "$image" "lab gate approval check (lab-image-gate.json)" "$rc"; continue ;;
    esac
  fi

  echo "::group::Full report: $image"
  rc=0; "$trivy" image --quiet --skip-db-update --scanners vuln --format json --output "$reports/$name.json" "$image" || rc=$?
  if [ "$rc" -ne 0 ]; then echo "::endgroup::"; operational "$image" "Trivy full scan" "$rc"; continue; fi
  rc=0; "${exceptions[@]}" summary --report "$reports/$name.json" || rc=$?
  if [ "$rc" -ne 0 ]; then echo "::endgroup::"; operational "$image" "report summary (validation of the JSON report)" "$rc"; continue; fi
  rc=0; "$trivy" convert --format table --table-mode detailed --output "$reports/$name.txt" "$reports/$name.json" || rc=$?
  if [ "$rc" -ne 0 ]; then echo "::endgroup::"; operational "$image" "table report generation" "$rc"; continue; fi
  echo "::endgroup::"

  rc=0; "${exceptions[@]}" generate "${allow[@]}" --image "$image" --report "$reports/$name.json" --output "$reports/$name.trivyignore.yaml" || rc=$?
  if [ "$rc" -ne 0 ]; then operational "$image" "ignore-file generation" "$rc"; continue; fi
  if "$report_only"; then
    echo "Gate (REPORT-ONLY, approved lab target image digest): CRITICAL and HIGH with a fix available, $image"
  else
    echo "Gate: CRITICAL and HIGH with a fix available, $image"
  fi
  # Exit 3 means findings; any other non-zero exit is a scanner failure.
  findings=false
  rc=0; "$trivy" image --quiet --skip-db-update --skip-java-db-update --scanners vuln \
      --severity CRITICAL,HIGH --ignore-unfixed \
      --ignorefile "$reports/$name.trivyignore.yaml" --show-suppressed \
      --format json --output "$reports/$name.gate.json" --exit-code 3 "$image" || rc=$?
  case "$rc" in
    0) ;;
    3) findings=true ;;
    *) operational "$image" "Trivy gate scan" "$rc"; continue ;;
  esac
  rc=0; "${exceptions[@]}" same-scan --image "$image" --report "$reports/$name.json" --gate-report "$reports/$name.gate.json" || rc=$?
  if [ "$rc" -ne 0 ]; then operational "$image" "check that both scans are of the same image and platform" "$rc"; continue; fi
  rc=0; "$trivy" convert --show-suppressed --format table --table-mode detailed "$reports/$name.gate.json" || rc=$?
  if [ "$rc" -ne 0 ]; then operational "$image" "gate table generation" "$rc"; continue; fi
  # Exit 3 means findings not covered by an exception; any other non-zero exit is operational.
  rc=0; reconciliation="$("${exceptions[@]}" reconcile "${allow[@]}" --image "$image" --report "$reports/$name.json")" || rc=$?
  echo "$reconciliation"
  case "$rc" in
    0) ;;
    3) findings=true ;;
    *) operational "$image" "reconciliation" "$rc"; continue ;;
  esac
  if "$findings"; then
    count="$(sed -nE 's/^Reconciliation for .*: [0-9]+ suppressed by an exact exception, ([0-9]+) not covered.*$/\1/p' <<<"$reconciliation")"
    if "$report_only"; then
      lab_findings=$((lab_findings + 1))
      echo "::warning title=Lab image findings (report-only for the approved digest)::$image: ${count:-?} CRITICAL or HIGH finding(s) with a fix available. Residual risk of the disposable lab, not a platform image; full report in image-scan-reports ($name.json) and docs/security/kind-node-image.md."
    else
      status=1
      gated_findings=$((gated_findings + 1))
      if "$is_lab"; then
        echo "::error title=Lab image not approved for report-only::$image: ${count:-?} CRITICAL or HIGH finding(s) with a fix available, and this digest has no report-only approval in lab-image-gate.json. Reassessment and a Project Owner decision are required."
      else
        echo "::error title=Image findings::$image: ${count:-?} CRITICAL or HIGH finding(s) with a fix available not covered by an accepted exception."
      fi
    fi
  fi
done
echo "Scan result: $operational_failures operational failure(s); $gated_findings image(s) failing the gate on findings; $lab_findings approved lab image(s) with report-only findings."
if [ "$lab_findings" -ne 0 ]; then
  echo "Lab target images: findings reported; their gate is report-only for the approved digest only (Project Owner decision 2026-12-08)."
fi
exit "$status"
