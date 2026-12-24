#!/usr/bin/env python3
"""Container-image vulnerability exceptions: validation, Trivy ignore files and reconciliation.

The exceptions live in image-exceptions.json (ADR-033, "Container image vulnerability scanning").
Each group binds a set of findings to one digest-pinned image, with one classification, one
justification and one validity window. Each finding is bound by vulnerability id, by exact package
URL (with version and, for OS packages, distribution qualifiers) and by exact location (the file
path of a binary or library, or the image's OS target). There are no CVE-only exceptions.

A group may also be bound to one platform ("platform": "linux/amd64"). An index digest names one image
per platform, and a Go binary has the same package URL and path on all of them, so the digest and the
finding alone do not limit an exception to the assessed platform. The scanned platform is read from the
Trivy report, never from the host or from what was requested: Trivy can return a local image of another
platform than --platform asks for. If the report does not identify the image and its platform, nothing is
generated or reconciled for a platform-bound group (exit 1). If the platform is another one, none of the
group's exceptions apply, and the image cannot pass: its findings are uncovered (exit 3), or, without any
finding, the unusable exceptions are an operational failure (exit 1).

The generated Trivy ignore file is an intermediate file of scan-images.sh, not a security decision: Trivy
matches it by id, package URL and path only, and knows neither the image digest nor the platform it was
generated for. Used on its own, on another image, it can hide findings nobody accepted.

Only ACCEPTED exceptions apply by default. A group with status "proposed" is a request for a
decision: it is applied only with --allow-proposed, which CI passes for pull requests and feature
branches (review), never for main. An accepted group must record its approval (who, when, the
decision and where it is recorded). So a proposed exception cannot become operational on main
without an explicit acceptance: there, validation fails instead.

Commands (standard library only). Exit status: 0 success; 3 FINDINGS (reconcile: a gated finding is
not covered); 4 NOT APPROVED (lab-gate: the image has no report-only approval, so its gate fails like
a Compose image's); 1 for every OPERATIONAL failure (invalid exceptions or gate file, missing or
malformed report, report of another image, unidentified platform, gate scan of another image). scan-images.sh never treats 1 as a finding: an
operational failure fails the scan for every image, report-only or not (M1.2 review, R04).

  validate   Check the exceptions file: required fields, justification, expiry not reached,
             validity at most 90 days, known classification, exact bindings, image pinned in
             compose.yaml or in the Kubernetes lab's versions.env, no duplicates, no unknown fields.
  generate   Write the Trivy ignore file for ONE image digest, from the full Trivy JSON report of
             that image: only that image's entries, and platform-bound ones only for the platform in
             the report. An image without exceptions gets an empty file, so a new or changed image
             (a new digest) inherits nothing.
  same-scan  Check that the full report and the gate scan's report are of the requested image and of the
             same image content and platform.
  reconcile  Compare a full Trivy JSON report with the exceptions, independently of Trivy's own
             ignore matching: every CRITICAL or HIGH finding with a fixed version must match an
             exception exactly (id, package URL, location), or the command fails. Unused
             exceptions are listed. Guards against looser matching in Trivy (for example, a
             finding without a package URL matches any purl constraint in Trivy 0.76.2).
  summary    Print the findings of a full report by severity (fixed version available / total).
  lab-gate   Whether ONE lab image's gate is report-only: validates lab-image-gate.json and exits 0
             only if it approves that exact digest (a lab image of versions.env, not a Compose image,
             approval recorded, review date not reached, at most 90 days). Any other digest or new
             lab image exits 4: reassessment required, the gate fails on its findings.

Usage:
  image_exceptions.py validate  [--allow-proposed] [--file F] [--compose C] [--today YYYY-MM-DD]
  image_exceptions.py generate  --image REF --report REPORT.json --output OUT [--allow-proposed] [--file F] [--compose C] [--today D]
  image_exceptions.py reconcile --image REF --report REPORT.json [--allow-proposed] [--file F] [--compose C] [--today D]
  image_exceptions.py same-scan --image REF --report REPORT.json --gate-report GATE.json
  image_exceptions.py summary   --report REPORT.json
  image_exceptions.py lab-gate  --image REF [--gate-file F] [--compose C] [--today D]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
DEFAULT_FILE = HERE / "image-exceptions.json"
DEFAULT_COMPOSE = HERE / "compose.yaml"
DEFAULT_LAB_GATE = HERE / "lab-image-gate.json"

EXIT_FINDINGS = 3
EXIT_NOT_APPROVED = 4

MAX_DAYS = 90
GATED_SEVERITIES = ("CRITICAL", "HIGH")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
CLASSIFICATIONS = (
    "demonstrated-non-reachable",
    "likely-non-reachable",
    "reachable-with-compensating-controls",
    "unknown-reachability",
)
STATUSES = ("proposed", "accepted")
OS_PURL_TYPES = ("apk", "deb", "rpm")
GROUP_FIELDS = {"image", "classification", "status", "justification", "evidence", "created",
                "expires", "findings"}
OPTIONAL_GROUP_FIELDS = {"approval", "platform"}
# The platforms an exception can be bound to, with the architecture names that OS package URLs use for
# them. Only assessed platforms are listed: another one needs an assessment and a change here.
PLATFORMS = {"linux/amd64": ("x86_64", "amd64", "noarch", "all")}
APPROVAL_FIELDS = {"approved_by", "approved_on", "decision", "record"}
FINDING_FIELDS = {"id", "purl", "location"}
TOP_FIELDS = {"schema", "policy", "groups"}
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|GO-\d{4}-\d{4,})$")
PURL_RE = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^@?#\s]+@[^?#\s]+(\?[^#\s]+)?$")
GLOB_CHARS = set("*?[]{}\\")
PLACEHOLDERS = re.compile(r"^\s*(todo|tbd|n/?a|none|-|\.+|fixme|xxx)\s*$", re.IGNORECASE)
MIN_JUSTIFICATION = 40


class Violation(Exception):
    """An operational failure (exit 1), never a vulnerability finding."""


# --- loading --------------------------------------------------------------------------------

def load_exceptions(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise Violation(f"{path}: file not found")
    except json.JSONDecodeError as error:
        raise Violation(f"{path}: not valid JSON ({error})")


LAB_IMAGES = HERE.parent / "kubernetes-lab" / "versions.env"
RUNTIME_IMAGES = HERE.parent / "read-plane" / "images.env"
BUILT_IMAGES = HERE / "built-images.env"
BUILT_IMAGE_RE = re.compile(r"^identivyr-[a-z0-9-]+:[a-z0-9.-]+$")


def lab_images(path: Path = LAB_IMAGES) -> list[str]:
    """Images the labs run outside Compose (M1.2: the Kind node image), from KEY_IMAGE=ref lines."""
    if not path.is_file():
        return []
    images = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^[A-Z_]+_IMAGE=(\S+)\s*$", line)
        if match:
            images.append(match.group(1))
    return images


def runtime_images(path: Path = RUNTIME_IMAGES) -> list[str]:
    """Runtime images beside the targets, pinned by digest; failing gate (none at present: the read plane's JRE image is built)."""
    return lab_images(path)


def built_images(path: Path = BUILT_IMAGES) -> list[str]:
    """Images the labs build locally (M1.3: the Samba AD DC), from KEY_IMAGE=identivyr-name:tag lines.

    They have no registry digest, so no exception can bind to them (an exception needs name:tag@sha256):
    every CRITICAL or HIGH finding with a fix fails their gate."""
    images = lab_images(path)
    for image in images:
        if not BUILT_IMAGE_RE.match(image):
            raise ValueError(f"{path.name}: a built image must be named identivyr-<name>:<tag>, got {image!r}")
    return images


def compose_images(compose: Path) -> list[str]:
    """The images of compose.yaml."""
    images = []
    for line in compose.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*image:\s*(\S+)\s*$", line)
        if match:
            images.append(match.group(1))
    return images


def pinned_images(compose: Path) -> list[str]:
    """The scanned inventory: the images of compose.yaml, the lab images and the runtime images (each pinned
    by digest), and the images the labs build locally (named only; no exception can bind to them)."""
    return compose_images(compose) + lab_images() + runtime_images() + built_images()


def parse_date(value, where: str, errors: list[str]) -> dt.date | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        errors.append(f"{where}: must be a date YYYY-MM-DD, got {value!r}")
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        errors.append(f"{where}: not a valid date: {value!r}")
        return None


def purl_type(purl: str) -> str:
    return purl[4:].split("/", 1)[0]


def normalize_purl(purl: str) -> tuple[str, tuple]:
    """Base (type/namespace/name@version) and sorted qualifiers, for exact comparison."""
    base, _, qualifiers = purl.partition("?")
    pairs = tuple(sorted(tuple(unquote(p).split("=", 1)) for p in qualifiers.split("&") if p))
    return unquote(base), pairs


# --- validate -------------------------------------------------------------------------------

def validate(data: dict, compose_images: list[str], today: dt.date, allow_proposed: bool = False) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["top level: must be an object"]
    for key in sorted(set(data) - TOP_FIELDS):
        errors.append(f"top level: unknown field {key!r}")
    if data.get("schema") != 1:
        errors.append("top level: 'schema' must be 1")
    groups = data.get("groups")
    if not isinstance(groups, list):
        return errors + ["top level: 'groups' must be a list"]

    seen: set[tuple] = set()
    for index, group in enumerate(groups):
        where = f"groups[{index}]"
        if not isinstance(group, dict):
            errors.append(f"{where}: must be an object")
            continue
        for key in sorted(GROUP_FIELDS - set(group)):
            errors.append(f"{where}: missing field {key!r}")
        for key in sorted(set(group) - GROUP_FIELDS - OPTIONAL_GROUP_FIELDS):
            errors.append(f"{where}: unknown field {key!r}")

        image = group.get("image")
        if not isinstance(image, str) or not IMAGE_RE.match(image):
            errors.append(f"{where}.image: must be a full reference pinned by digest (name:tag@sha256:...), got {image!r}")
        elif image not in compose_images:
            errors.append(f"{where}.image: {image} is not an image of compose.yaml")

        platform = group.get("platform")
        if "platform" in group and (not isinstance(platform, str) or platform not in PLATFORMS):
            errors.append(f"{where}.platform: must be one of {', '.join(PLATFORMS)}, got {platform!r}")
            platform = None

        if group.get("classification") not in CLASSIFICATIONS:
            errors.append(f"{where}.classification: must be one of {', '.join(CLASSIFICATIONS)}, got {group.get('classification')!r}")
        if group.get("status") not in STATUSES:
            errors.append(f"{where}.status: must be one of {', '.join(STATUSES)}, got {group.get('status')!r}")
        elif group.get("status") == "proposed" and not allow_proposed:
            errors.append(f"{where}.status: 'proposed' exceptions are not applied here; only accepted exceptions are "
                          "(use --allow-proposed for review on a pull request or feature branch, never on main)")

        justification = group.get("justification")
        if not isinstance(justification, str) or PLACEHOLDERS.match(justification) or len(justification.strip()) < MIN_JUSTIFICATION:
            errors.append(f"{where}.justification: a written justification of at least {MIN_JUSTIFICATION} characters is mandatory")

        evidence = group.get("evidence")
        if not isinstance(evidence, str) or not evidence.strip():
            errors.append(f"{where}.evidence: a reference to the evidence is mandatory")
        else:
            document = evidence.split("#", 1)[0]
            if not (REPO_ROOT / document).is_file():
                errors.append(f"{where}.evidence: {document} does not exist in the repository")

        created = parse_date(group.get("created"), f"{where}.created", errors)
        expires = parse_date(group.get("expires"), f"{where}.expires", errors)
        if created and created > today:
            errors.append(f"{where}.created: {created} is in the future")
        if expires and expires <= today:
            errors.append(f"{where}.expires: expired on {expires} (today {today}); exceptions are never renewed automatically")
        if created and expires:
            if expires <= created:
                errors.append(f"{where}.expires: must be after created")
            elif (expires - created).days > MAX_DAYS:
                errors.append(f"{where}.expires: validity of {(expires - created).days} days exceeds the maximum of {MAX_DAYS}")

        errors.extend(validate_approval(group, where, created, today))

        findings = group.get("findings")
        if not isinstance(findings, list) or not findings:
            errors.append(f"{where}.findings: must be a non-empty list")
            continue
        for f_index, finding in enumerate(findings):
            f_where = f"{where}.findings[{f_index}]"
            if not isinstance(finding, dict):
                errors.append(f"{f_where}: must be an object")
                continue
            for key in sorted(FINDING_FIELDS - set(finding)):
                errors.append(f"{f_where}: missing field {key!r} (no exception may be bound to a vulnerability id alone)")
            for key in sorted(set(finding) - FINDING_FIELDS):
                errors.append(f"{f_where}: unknown field {key!r}")
            vuln_id, purl, location = finding.get("id"), finding.get("purl"), finding.get("location")
            if not isinstance(vuln_id, str) or not ID_RE.match(vuln_id):
                errors.append(f"{f_where}.id: not a CVE, GHSA or GO identifier: {vuln_id!r}")
            if not isinstance(purl, str) or not PURL_RE.match(purl):
                errors.append(f"{f_where}.purl: must be a package URL with a version (pkg:type/name@version), got {purl!r}")
            elif purl_type(purl) in OS_PURL_TYPES and "distro=" not in purl:
                errors.append(f"{f_where}.purl: an OS package URL must carry the distro qualifier: {purl}")
            elif platform:
                arch = dict(p for p in normalize_purl(purl)[1] if len(p) == 2).get("arch")
                if arch is not None and arch not in PLATFORMS[platform]:
                    errors.append(f"{f_where}.purl: architecture {arch!r} is not of the group's platform {platform}")
            if not isinstance(location, str) or not location.strip():
                errors.append(f"{f_where}.location: mandatory (file path, or the image's OS target)")
            else:
                if GLOB_CHARS & set(location):
                    errors.append(f"{f_where}.location: must be exact, without glob characters: {location!r}")
                if isinstance(purl, str) and purl.startswith("pkg:") and purl_type(purl) in OS_PURL_TYPES \
                        and isinstance(image, str) and not location.startswith(image + " ("):
                    errors.append(f"{f_where}.location: an OS package finding must be bound to the image's OS target '{image} (<os>)'")
            key = (image, vuln_id, purl, location)
            if key in seen:
                errors.append(f"{f_where}: duplicate of an earlier finding ({vuln_id}, {purl})")
            seen.add(key)
    return errors


def validate_approval(group: dict, where: str, created: dt.date | None, today: dt.date) -> list[str]:
    """An accepted group records its approval; a proposed group has none."""
    errors: list[str] = []
    approval = group.get("approval")
    if group.get("status") != "accepted":
        if approval is not None:
            errors.append(f"{where}.approval: only an accepted group records an approval")
        return errors
    if not isinstance(approval, dict):
        return [f"{where}.approval: an accepted group must record its approval ({', '.join(sorted(APPROVAL_FIELDS))})"]
    for key in sorted(APPROVAL_FIELDS - set(approval)):
        errors.append(f"{where}.approval: missing field {key!r}")
    for key in sorted(set(approval) - APPROVAL_FIELDS):
        errors.append(f"{where}.approval: unknown field {key!r}")
    approved_by = approval.get("approved_by")
    if not isinstance(approved_by, str) or PLACEHOLDERS.match(approved_by) or len(approved_by.strip()) < 3:
        errors.append(f"{where}.approval.approved_by: the approving role is mandatory")
    decision = approval.get("decision")
    if not isinstance(decision, str) or PLACEHOLDERS.match(decision) or len(decision.strip()) < MIN_JUSTIFICATION:
        errors.append(f"{where}.approval.decision: the decision text (at least {MIN_JUSTIFICATION} characters) is mandatory")
    record = approval.get("record")
    if not isinstance(record, str) or not record.strip():
        errors.append(f"{where}.approval.record: a reference to the recorded decision is mandatory")
    elif not (REPO_ROOT / record.split("#", 1)[0]).is_file():
        errors.append(f"{where}.approval.record: {record.split('#', 1)[0]} does not exist in the repository")
    approved_on = parse_date(approval.get("approved_on"), f"{where}.approval.approved_on", errors)
    if approved_on:
        if created and approved_on < created:
            errors.append(f"{where}.approval.approved_on: before the exception was created")
        if approved_on > today:
            errors.append(f"{where}.approval.approved_on: {approved_on} is in the future")
    return errors


# --- the scanned image and its platform -------------------------------------------------------

PLATFORM_PART_RE = re.compile(r"[a-z0-9]+")
SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")


def check_artifact(report: dict, image: str) -> None:
    artifact = report.get("ArtifactName") if isinstance(report, dict) else None
    if artifact != image:
        raise Violation(f"the report is for {artifact!r}, not for {image}")


def metadata_of(report: dict) -> dict:
    metadata = report.get("Metadata")
    if not isinstance(metadata, dict):
        raise Violation("the report has no image metadata: the scanned image cannot be identified")
    return metadata


def scanned_platform(report: dict) -> str:
    """os/architecture[/variant] of the scanned image, from its own configuration in the report."""
    config = metadata_of(report).get("ImageConfig")
    if not isinstance(config, dict):
        raise Violation("the report has no image configuration: the scanned platform is unknown")
    parts = [config.get("os"), config.get("architecture")]
    if config.get("variant") not in (None, ""):
        parts.append(config["variant"])
    if not all(isinstance(part, str) and PLATFORM_PART_RE.fullmatch(part) for part in parts):
        raise Violation(f"the report's platform is missing or malformed (os, architecture, variant: {parts})")
    return "/".join(parts)


def scan_identity(report: dict) -> dict:
    """What a report says it scanned. The image id alone is not enough: for an image in a local Docker
    engine it can be the index digest, the same for every platform. The layers are always the image's own."""
    metadata = metadata_of(report)
    image_id, layers = metadata.get("ImageID"), metadata.get("DiffIDs")
    if not isinstance(image_id, str) or not SHA256_RE.fullmatch(image_id):
        raise Violation(f"the report's image id is missing or malformed: {image_id!r}")
    if not isinstance(layers, list) or not layers or not all(isinstance(d, str) and SHA256_RE.fullmatch(d) for d in layers):
        raise Violation("the report's layer list is missing or malformed")
    return {"platform": scanned_platform(report), "image id": image_id, "layers": layers}


def same_scan(image: str, report: dict, gate_report: dict) -> str:
    """Both scans are of the requested image, with the same content and platform. Returns the platform."""
    check_artifact(report, image)
    check_artifact(gate_report, image)
    full, gate = scan_identity(report), scan_identity(gate_report)
    different = [key for key in full if full[key] != gate[key]]
    if different:
        raise Violation(f"the full scan and the gate scan of {image} are not of the same image: different {', '.join(different)} "
                        f"(platforms {full['platform']} and {gate['platform']})")
    return full["platform"]


def applicable_groups(data: dict, image: str, report: dict) -> tuple[list[dict], list[dict]]:
    """The image's groups that apply to the scanned image, and those bound to another platform. The only
    place that selects exceptions for generate and reconcile."""
    check_artifact(report, image)
    groups = [g for g in data["groups"] if g["image"] == image]
    if not any("platform" in g for g in groups):
        return groups, []
    # ArtifactName repeats what was requested; RepoDigests is what was found.
    digests = metadata_of(report).get("RepoDigests")
    if not isinstance(digests, list) or not any(isinstance(d, str) and d.endswith("@" + image.split("@", 1)[1]) for d in digests):
        raise Violation(f"the report does not confirm the digest of {image} (repository digests: {digests!r})")
    platform = scanned_platform(report)
    return ([g for g in groups if "platform" not in g or g["platform"] == platform],
            [g for g in groups if "platform" in g and g["platform"] != platform])


def not_applied(groups: list[dict], report: dict) -> list[str]:
    return [f"{len(g['findings'])} exception(s) bound to {g['platform']} do not apply: the scanned platform is "
            f"{scanned_platform(report)}" for g in groups]


# --- generate -------------------------------------------------------------------------------

def trivy_ignore(data: dict, image: str, report: dict) -> dict:
    """Trivy ignore file content for one scanned image: exact id, purl and path for each entry."""
    entries = []
    for group in applicable_groups(data, image, report)[0]:
        scope = group["classification"] + ", " + group["status"] + (f", {group['platform']} only" if "platform" in group else "")
        for finding in group["findings"]:
            entries.append({
                "id": finding["id"],
                "purls": [finding["purl"]],
                "paths": [finding["location"]],
                "expired_at": group["expires"],
                "statement": f"[{scope}] {group['justification']}",
            })
    return {"vulnerabilities": entries}


def to_yaml(content: dict) -> str:
    """Trivy ignore file (YAML). Strings are double-quoted (JSON escaping is valid YAML); the expiry
    is a plain YAML date, which Trivy reads as a timestamp."""
    if not content["vulnerabilities"]:
        return "# No exceptions for this image.\nvulnerabilities: []\n"
    lines = ["# Generated by image_exceptions.py from image-exceptions.json. Do not edit.",
             "# Not a security decision: valid only inside scan-images.sh, for the scan it was generated from. Trivy",
             "# checks neither the image digest nor the platform of these entries.", "vulnerabilities:"]
    for entry in content["vulnerabilities"]:
        lines.append(f"  - id: {json.dumps(entry['id'])}")
        lines.append("    purls:")
        lines.extend(f"      - {json.dumps(p)}" for p in entry["purls"])
        lines.append("    paths:")
        lines.extend(f"      - {json.dumps(p)}" for p in entry["paths"])
        lines.append(f"    expired_at: {dt.date.fromisoformat(entry['expired_at']).isoformat()}")
        lines.append(f"    statement: {json.dumps(entry['statement'], ensure_ascii=False)}")
    return "\n".join(lines) + "\n"


# --- reconcile ------------------------------------------------------------------------------

def report_findings(report: dict):
    for result in report.get("Results") or []:
        if not isinstance(result, dict) or not isinstance(result.get("Vulnerabilities") or [], list):
            raise Violation("the report is not a Trivy JSON report (malformed result)")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                raise Violation("the report is not a Trivy JSON report (malformed vulnerability)")
            yield result.get("Target", ""), vuln


def load_report(path: Path) -> dict:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Violation(f"{path}: report not found")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Violation(f"{path}: report not readable as JSON ({error})")
    if not isinstance(report, dict) or "ArtifactName" not in report:
        raise Violation(f"{path}: not a Trivy JSON report")
    return report


def reconcile(data: dict, image: str, report: dict) -> tuple[list[str], list[str], list[str]]:
    """Returns (suppressed lines, unsuppressed gating findings, unused exceptions)."""
    if not isinstance(report, dict) or not isinstance(report.get("Results") or [], list):
        raise Violation("the report is not a Trivy JSON report")
    index = {}
    for group in applicable_groups(data, image, report)[0]:
        for finding in group["findings"]:
            index[(finding["id"], normalize_purl(finding["purl"]), finding["location"])] = group
    used, suppressed, unsuppressed = set(), [], []
    for target, vuln in report_findings(report):
        if vuln.get("Severity") not in GATED_SEVERITIES or not vuln.get("FixedVersion"):
            continue
        purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
        location = vuln.get("PkgPath") or target
        label = f"{vuln.get('VulnerabilityID')} {vuln.get('Severity')} {vuln.get('PkgName')} {vuln.get('InstalledVersion')} at {location}"
        key = (vuln.get("VulnerabilityID"), normalize_purl(purl) if purl else None, location)
        group = index.get(key) if purl else None
        if group is None:
            unsuppressed.append(label + ("" if purl else " (no package URL in the report)"))
        else:
            used.add(key)
            suppressed.append(f"{label} -> {group['classification']}, {group['status']}, expires {group['expires']}")
    unused = [f"{k[0]} {k[1][0]} at {k[2]}" for k in index if k not in used]
    return suppressed, unsuppressed, unused


# --- summary --------------------------------------------------------------------------------

def summary(report: dict) -> list[str]:
    lines = ["Findings by severity (fixed version available / total):"]
    findings = [v for _, v in report_findings(report)]
    for severity in SEVERITIES:
        of = [v for v in findings if v.get("Severity") == severity]
        lines.append(f"  {severity}: {sum(1 for v in of if v.get('FixedVersion'))} / {len(of)}")
    return lines


def database_date(version: dict, now: dt.datetime) -> str:
    """The date of Trivy's vulnerability database, from `trivy --version --format json`. A database whose next
    update is already due is refused: it was just downloaded, so the source itself is behind."""
    try:
        database = version["VulnerabilityDB"]
        updated, due = (dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", database[key]))
                        for key in ("UpdatedAt", "NextUpdate"))
        behind = due <= now
    except (KeyError, TypeError, ValueError) as error:
        raise Violation(f"Trivy does not report the date of its vulnerability database: {error!r}") from error
    if behind:
        raise Violation(f"the vulnerability database is of {updated:%Y-%m-%d %H:%M} UTC, and its update was due "
                        f"on {due:%Y-%m-%d %H:%M} UTC")
    return f"{updated:%Y-%m-%d %H:%M} UTC"


# --- lab gate -------------------------------------------------------------------------------

LAB_GATE_TOP_FIELDS = {"schema", "policy", "images"}
LAB_GATE_FIELDS = {"image", "gate", "approved_by", "approved_on", "decision", "record", "review_by"}


def validate_lab_gate(data: dict, compose: list[str], labs: list[str], today: dt.date) -> list[str]:
    """lab-image-gate.json: report-only approvals of exact lab image digests (M1.2 review, R04)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["top level: must be an object"]
    for key in sorted(set(data) - LAB_GATE_TOP_FIELDS):
        errors.append(f"top level: unknown field {key!r}")
    if data.get("schema") != 1:
        errors.append("top level: 'schema' must be 1")
    entries = data.get("images")
    if not isinstance(entries, list):
        return errors + ["top level: 'images' must be a list"]
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"images[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be an object")
            continue
        for key in sorted(LAB_GATE_FIELDS - set(entry)):
            errors.append(f"{where}: missing field {key!r}")
        for key in sorted(set(entry) - LAB_GATE_FIELDS):
            errors.append(f"{where}: unknown field {key!r}")
        image = entry.get("image")
        if not isinstance(image, str) or not IMAGE_RE.match(image):
            errors.append(f"{where}.image: must be a full reference pinned by digest (name:tag@sha256:...), got {image!r}")
        else:
            # An approval for a digest no longer in versions.env is not an error: it applies to nothing,
            # and the new digest is gated until it is approved (lab_gate_command lists it as unused).
            if image in compose:
                errors.append(f"{where}.image: {image} is a Compose image; the Compose gate is never report-only")
            if image in seen:
                errors.append(f"{where}.image: duplicate approval for {image}")
            seen.add(image)
        if entry.get("gate") != "report-only":
            errors.append(f"{where}.gate: must be 'report-only', got {entry.get('gate')!r}")
        approved_by = entry.get("approved_by")
        if not isinstance(approved_by, str) or PLACEHOLDERS.match(approved_by) or len(approved_by.strip()) < 3:
            errors.append(f"{where}.approved_by: the approving role is mandatory")
        decision = entry.get("decision")
        if not isinstance(decision, str) or PLACEHOLDERS.match(decision) or len(decision.strip()) < MIN_JUSTIFICATION:
            errors.append(f"{where}.decision: the decision text (at least {MIN_JUSTIFICATION} characters) is mandatory")
        record = entry.get("record")
        if not isinstance(record, str) or not record.strip():
            errors.append(f"{where}.record: a reference to the recorded assessment is mandatory")
        elif not (REPO_ROOT / record.split("#", 1)[0]).is_file():
            errors.append(f"{where}.record: {record.split('#', 1)[0]} does not exist in the repository")
        approved_on = parse_date(entry.get("approved_on"), f"{where}.approved_on", errors)
        review_by = parse_date(entry.get("review_by"), f"{where}.review_by", errors)
        if approved_on and approved_on > today:
            errors.append(f"{where}.approved_on: {approved_on} is in the future")
        if review_by and review_by <= today:
            errors.append(f"{where}.review_by: reassessment was due on {review_by} (today {today}); "
                          "approvals are never renewed automatically")
        if approved_on and review_by:
            if review_by <= approved_on:
                errors.append(f"{where}.review_by: must be after approved_on")
            elif (review_by - approved_on).days > MAX_DAYS:
                errors.append(f"{where}.review_by: {(review_by - approved_on).days} days exceeds the maximum of {MAX_DAYS}")
    return errors


def lab_gate(data: dict, image: str) -> dict | None:
    """The approval for exactly this image reference (digest included), if any."""
    for entry in data["images"]:
        if entry["image"] == image:
            return entry
    return None


# --- command line ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "generate", "reconcile"):
        p = sub.add_parser(name)
        p.add_argument("--file", type=Path, default=DEFAULT_FILE)
        p.add_argument("--compose", type=Path, default=DEFAULT_COMPOSE)
        p.add_argument("--today", type=dt.date.fromisoformat, default=dt.datetime.now(dt.timezone.utc).date())
        p.add_argument("--allow-proposed", action="store_true",
                       help="also apply proposed exceptions (review of a pull request or feature branch; never main)")
        if name != "validate":
            p.add_argument("--image", required=True)
        if name == "generate":
            p.add_argument("--output", type=Path, required=True)
        if name != "validate":
            p.add_argument("--report", type=Path, required=True)
    p = sub.add_parser("same-scan")
    p.add_argument("--image", required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--gate-report", type=Path, required=True)
    p = sub.add_parser("summary")
    p.add_argument("--report", type=Path, required=True)
    p = sub.add_parser("database")
    p.add_argument("--report", type=Path, required=True)
    p = sub.add_parser("lab-gate")
    p.add_argument("--image", required=True)
    p.add_argument("--gate-file", type=Path, default=DEFAULT_LAB_GATE)
    p.add_argument("--compose", type=Path, default=DEFAULT_COMPOSE)
    p.add_argument("--today", type=dt.date.fromisoformat, default=dt.datetime.now(dt.timezone.utc).date())
    args = parser.parse_args(argv)

    try:
        if args.command == "summary":
            print("\n".join(summary(load_report(args.report))))
            return 0

        if args.command == "database":
            try:
                version = json.loads(args.report.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                raise Violation(f"{args.report} cannot be read: {error}") from error
            print(f"Vulnerability database: {database_date(version, dt.datetime.now(dt.timezone.utc))}")
            return 0

        if args.command == "lab-gate":
            return lab_gate_command(args)

        if args.command == "same-scan":
            platform = same_scan(args.image, load_report(args.report), load_report(args.gate_report))
            print(f"Full scan and gate scan are of the same image and platform ({platform}): {args.image}")
            return 0

        if args.command == "generate":
            args.output.unlink(missing_ok=True)  # a failure must not leave an earlier run's file behind

        data = load_exceptions(args.file)
        errors = validate(data, pinned_images(args.compose), args.today, args.allow_proposed)
        if errors:
            print(f"{args.file.name}: {len(errors)} violation(s):", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
            return 1

        if args.command == "validate":
            count = sum(len(g["findings"]) for g in data["groups"])
            proposed = sum(len(g["findings"]) for g in data["groups"] if g["status"] == "proposed")
            print(f"{args.file.name}: valid ({len(data['groups'])} groups, {count} findings, today {args.today}; "
                  f"{count - proposed} accepted, {proposed} proposed)")
            if proposed:
                print(f"::warning::{proposed} PROPOSED exception(s) applied for review only; they fail validation on main "
                      "until explicitly accepted.")
            return 0

        if args.image not in pinned_images(args.compose):
            raise Violation(f"{args.image} is not an image of compose.yaml")

        report = load_report(args.report)
        refused = not_applied(applicable_groups(data, args.image, report)[1], report)

        if args.command == "generate":
            content = trivy_ignore(data, args.image, report)
            args.output.write_text(to_yaml(content), encoding="utf-8")
            print(f"{args.output.name}: {len(content['vulnerabilities'])} exception(s) for {args.image}")
            for line in refused:
                print(f"  {line}")
            return 0

        suppressed, unsuppressed, unused = reconcile(data, args.image, report)
        print(f"Reconciliation for {args.image}: {len(suppressed)} suppressed by an exact exception, "
              f"{len(unsuppressed)} not covered, {len(unused)} unused exception(s)")
        for line in suppressed:
            print(f"  suppressed: {line}")
        for line in unused:
            print(f"  unused exception (finding no longer reported): {line}")
        for line in refused:
            print(f"  not applied: {line}")
        for line in unsuppressed:
            print(f"  NOT COVERED: {line}", file=sys.stderr)
        if unsuppressed:
            return EXIT_FINDINGS
        if refused:
            raise Violation(f"{args.image} has no uncovered finding, but its exceptions are for another platform: "
                            "this platform was never assessed")
        return 0
    except Violation as violation:
        print(f"error: {violation}", file=sys.stderr)
        return 1


def lab_gate_command(args) -> int:
    data = load_exceptions(args.gate_file)
    errors = validate_lab_gate(data, compose_images(args.compose), lab_images(), args.today)
    if errors:
        print(f"{args.gate_file.name}: {len(errors)} violation(s):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    if args.image not in lab_images():
        raise Violation(f"{args.image} is not a lab image of infra/kubernetes-lab/versions.env")
    for unused in sorted(e["image"] for e in data["images"] if e["image"] not in lab_images()):
        print(f"Unused report-only approval (no longer a lab image of versions.env; remove it): {unused}")
    entry = lab_gate(data, args.image)
    if entry is None:
        print(f"Lab image {args.image}: NOT approved for a report-only gate (a new digest or a new lab image). "
              f"Its gate fails on its findings until the Project Owner approves it in {args.gate_file.name} "
              "after a reassessment.")
        return EXIT_NOT_APPROVED
    print(f"Lab image {args.image}: report-only gate approved by {entry['approved_by']} on {entry['approved_on']} "
          f"for this digest only, until {entry['review_by']} ({entry['record']}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
