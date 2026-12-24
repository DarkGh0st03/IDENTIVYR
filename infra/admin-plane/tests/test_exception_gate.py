"""Tests of the image-scan gate's exception policy, on controlled fixtures and with the real scanner.

Three layers, so that a change of the vulnerability database cannot be confused with a change of the
gate's behaviour (M1.4c PostgreSQL image remediation):

1. Policy cases on a frozen synthetic report. Their expected results are written out literally. Each case
   runs twice, through the two independent halves of the gate: image_exceptions.py reconcile
   (ReconcilePolicyTest, no Trivy needed) and Trivy's own matching of the generated ignore file
   (TrivyPolicyTest, `trivy convert`: real Trivy, no database and no network).
2. The repository's register (RepositoryRegisterTest, no Trivy needed): what it applies in accepted-only
   mode, and that a changed digest invalidates it.
   Platform-bound registers run through the same cases (Bound...Test), plus the cases of another platform
   and of a report that does not identify its image or platform (UnidentifiedScanTest).
3. The real scan (LiveScanTest, and LivePlatformTest for two platforms of one index digest): real Trivy, its current database and real images. The expected results are
   computed by this file from a raw scan without any ignore file, never from the gate's output, and never
   from a remembered count, CVE or package version.

Whether the pinned images have uncovered findings today is not asserted here: that is the scan's own
verdict (scan-images.sh, the step before these tests in CI), which fails the job.

Layers with Trivy run only when TRIVY_BIN names a Trivy binary; layer 3 also needs its database already
downloaded (in CI: after scan-images.sh). They are skipped otherwise.

Run: TRIVY_BIN=/path/to/trivy python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADMIN_PLANE = HERE.parent
TOOL = ADMIN_PLANE / "image_exceptions.py"
REGISTER = ADMIN_PLANE / "image-exceptions.json"
COMPOSE = ADMIN_PLANE / "compose.yaml"
TRIVY = os.environ.get("TRIVY_BIN")
TRIVY_ENV = {**os.environ, "TRIVY_DISABLE_VEX_NOTICE": "true"}
FINDINGS = 3  # exit code of scan-images.sh's gate scan and of reconcile for uncovered findings

# The deployed PostgreSQL image, built from infra/postgresql-image (the live cases need it built: in CI
# scan-images.sh has just done it), and an official image of the same release that is never deployed here. The second one is a fixed digest that Trivy reports OS and Go findings for, so the live cases always
# have both kinds of finding to work on, also when the deployed image has none.
POSTGRES = re.search(r"^POSTGRESQL_IMAGE=(\S+)$", (ADMIN_PLANE / "built-images.env").read_text(encoding="utf-8"), re.MULTILINE).group(1)
OTHER_IMAGE = os.environ.get(
    "IDV_NEW_IMAGE",
    "postgres:18.7-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328")

TODAY = dt.datetime.now(dt.timezone.utc).date()
EVIDENCE = "README.md"  # any existing document: the test registers are never decisions
IMAGES = re.findall(r"image:\s*(\S+)", COMPOSE.read_text(encoding="utf-8"))
OS_PURLS = ("pkg:apk/", "pkg:deb/", "pkg:rpm/")


# --- helpers that share no code with image_exceptions.py -----------------------------------------

def gated(report):
    """The findings the policy gates, read from a raw Trivy report: {(id, package URL, location)}."""
    return {(v["VulnerabilityID"], v["PkgIdentifier"]["PURL"], v.get("PkgPath") or r["Target"])
            for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []
            if v["Severity"] in ("CRITICAL", "HIGH") and v.get("FixedVersion")}


def is_os(finding):
    return finding[1].startswith(OS_PURLS)


def platform_of(report):
    config = report["Metadata"]["ImageConfig"]
    return "/".join(filter(None, (config["os"], config["architecture"], config.get("variant"))))


def register(image, findings, status="accepted", created=None, expires=None, platform=None):
    group = {"image": image, "classification": "demonstrated-non-reachable", "status": status,
             "justification": "Test register, never used by a scan: exact entries for the test's findings.",
             "evidence": EVIDENCE, "created": (created or TODAY - dt.timedelta(days=1)).isoformat(),
             "expires": (expires or TODAY + dt.timedelta(days=30)).isoformat(),
             "findings": [{"id": i, "purl": p, "location": loc} for i, p, loc in sorted(findings)]}
    if platform:
        group["platform"] = platform
    if status == "accepted":
        group["approval"] = {"approved_by": "Test fixture", "approved_on": TODAY.isoformat(),
                             "decision": "Test register, not a risk decision; used only in this test run.",
                             "record": EVIDENCE}
    return {"schema": 1, "policy": {}, "groups": [group]}


def tool(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


class Workspace(unittest.TestCase):
    """A temporary directory with a register and a Compose file for the tool."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-gate-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def files(self, document, images):
        exceptions, compose = self.dir / "exceptions.json", self.dir / "compose.yaml"
        exceptions.write_text(json.dumps(document), encoding="utf-8")
        compose.write_text("services:\n" + "".join(f"  s{i}:\n    image: {image}\n" for i, image in enumerate(images)),
                           encoding="utf-8")
        return ["--file", exceptions, "--compose", compose]

    def write_report(self, report, name="full.json"):
        path = self.dir / name
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def generate(self, document, image, *options, images=None, report=None):
        """Runs `generate`; returns (its result, the ignore file's text or None if there is none). A file of
        an earlier run is already there, as in a reused report directory: a refusal must remove it."""
        output = self.dir / "trivyignore.yaml"
        output.write_text("left by an earlier run", encoding="utf-8")
        result = tool("generate", *self.files(document, images or [image]), "--image", image, "--report",
                      self.write_report(report or frozen_report(image)), "--output", output, *options)
        return result, output.read_text(encoding="utf-8") if output.exists() else None

    def reconcile(self, document, image, report, *options, images=None):
        """Runs `reconcile`; returns (its result, the uncovered findings)."""
        result = tool("reconcile", *self.files(document, images or [image]), "--image", image, "--report",
                      self.write_report(report), *options)
        lines = re.findall(r"^  NOT COVERED: (\S+) \S+ (\S+) (\S+) at (.+)$", result.stderr, re.MULTILINE)
        found = {(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"], v.get("PkgPath") or r["Target"]):
                 v["PkgIdentifier"]["PURL"] for r in report["Results"] for v in r.get("Vulnerabilities") or []}
        return result, {(line[0], found[line], line[3]) for line in lines}


# --- 1. policy cases on a frozen report ----------------------------------------------------------

IMAGE = "registry.example/db:1.0@sha256:" + "a" * 64
REBUILT = "registry.example/db:1.0@sha256:" + "b" * 64  # same name and tag, same content, another digest
LIBA, LIBB = "pkg:apk/alpine/liba@1.0-r0?arch=x86_64&distro=3.25.1", "pkg:apk/alpine/libb@1.0-r0?arch=x86_64&distro=3.25.1"
GO = "pkg:golang/stdlib@v1.24.6"


def target(image):
    return f"{image} (alpine 3.25.1)"


A1 = ("CVE-2026-1001", LIBA, target(IMAGE))
B1 = ("CVE-2026-1001", LIBB, target(IMAGE))          # the same id in another package
A2 = ("CVE-2026-1002", LIBA, target(IMAGE))          # CRITICAL
TOOL1 = ("CVE-2026-2001", GO, "usr/local/bin/tool")
OTHER1 = ("CVE-2026-2001", GO, "usr/local/bin/other")  # the same id and package at another path
ALL = {A1, B1, A2, TOOL1, OTHER1}


def vulnerability(vuln_id, purl, severity="HIGH"):
    name, version = purl.split("?")[0].rsplit("/", 1)[1].split("@")
    return {"VulnerabilityID": vuln_id, "PkgID": f"{name}@{version}", "PkgName": name, "PkgIdentifier": {"PURL": purl},
            "InstalledVersion": version, "FixedVersion": "9.9", "Status": "fixed", "Severity": severity}


def metadata(image, os_name="linux", architecture="amd64", variant=None):
    """As Trivy writes it. The image id is the index digest, as for an image in a local Docker engine: the
    same for every platform."""
    config = {"os": os_name, "architecture": architecture, **({"variant": variant} if variant else {})}
    digest = image.partition("@")[2]  # empty for an image built here, which no registry has
    return {"ImageID": digest or "sha256:" + "5" * 64, "DiffIDs": ["sha256:" + ("1" if architecture == "amd64" else "2") * 64],
            "RepoDigests": [image.split(":")[0] + "@" + digest] if digest else [], "ImageConfig": config}


def arm64(findings):
    """The same findings in the linux/arm64 image: only the OS package URLs name the architecture."""
    return {(i, p.replace("x86_64", "aarch64"), loc) for i, p, loc in findings}


def arm64_report():
    report = json.loads(json.dumps(frozen_report()).replace("arch=x86_64", "arch=aarch64"))
    return {**report, "Metadata": metadata(IMAGE, architecture="arm64", variant="v8")}


def without_os_findings(report):
    return {**report, "Results": [r for r in report["Results"] if r["Class"] != "os-pkgs"]}


def frozen_report(image=IMAGE, extra=()):
    """Five gated findings, and a MEDIUM one that is not gated. `extra`: more OS vulnerabilities."""
    return {"SchemaVersion": 2, "ArtifactName": image, "ArtifactType": "container_image", "Metadata": metadata(image), "Results": [
        {"Target": target(image), "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": [
            vulnerability("CVE-2026-1001", LIBA), vulnerability("CVE-2026-1001", LIBB),
            vulnerability("CVE-2026-1002", LIBA, "CRITICAL"), vulnerability("CVE-2026-1003", LIBA, "MEDIUM"), *extra]},
        {"Target": "usr/local/bin/tool", "Class": "lang-pkgs", "Type": "gobinary",
         "Vulnerabilities": [vulnerability("CVE-2026-2001", GO)]},
        {"Target": "usr/local/bin/other", "Class": "lang-pkgs", "Type": "gobinary",
         "Vulnerabilities": [vulnerability("CVE-2026-2001", GO)]}]}


class PolicyCases:
    """The cases. Subclasses give verdict(register, report, image): (exit code, uncovered findings), and the
    platform the registers are bound to (None: not bound)."""

    PLATFORM = None

    def register(self, image, findings):
        return register(image, findings, platform=self.PLATFORM)

    def assertUncovered(self, expected, document, report=None, image=IMAGE):
        code, left = self.verdict(document, report or frozen_report(), image)
        self.assertEqual(set(expected), left)
        self.assertEqual(FINDINGS if expected else 0, code)

    def test_without_exceptions_every_gated_finding_fails(self):
        self.assertUncovered(ALL, {"schema": 1, "policy": {}, "groups": []})

    def test_an_accepted_exception_covers_only_its_own_finding(self):
        for finding in sorted(ALL):
            with self.subTest(finding=finding):
                self.assertUncovered(ALL - {finding}, self.register(IMAGE, {finding}))

    def test_the_gate_passes_only_when_every_gated_finding_is_covered(self):
        self.assertUncovered((), self.register(IMAGE, ALL))

    def test_a_new_high_or_critical_finding_fails_although_the_others_are_covered(self):
        for severity in ("HIGH", "CRITICAL"):
            with self.subTest(severity=severity):
                report = frozen_report(extra=[vulnerability("CVE-2026-9999", LIBA, severity)])
                self.assertUncovered({("CVE-2026-9999", LIBA, target(IMAGE))}, self.register(IMAGE, ALL), report)

    def test_another_package_version_is_not_covered(self):
        moved = {(i, p.replace("@1.0-r0", "@1.0-r1").replace("@v1.24.6", "@v1.24.7"), loc) for i, p, loc in ALL}
        self.assertUncovered(ALL, self.register(IMAGE, moved))

    def test_another_package_with_the_same_id_is_not_covered(self):
        self.assertUncovered({B1, A2, TOOL1, OTHER1}, self.register(IMAGE, {A1}))
        self.assertUncovered(ALL, self.register(IMAGE, {("CVE-2026-1001", LIBA.replace("liba", "libc"), target(IMAGE))}))

    def test_the_same_package_at_another_location_is_not_covered(self):
        self.assertUncovered(ALL, self.register(IMAGE, {("CVE-2026-2001", GO, "usr/bin/tool")}))

    def test_another_digest_of_the_same_image_inherits_nothing(self):
        expected = {(i, p, target(REBUILT) if loc == target(IMAGE) else loc) for i, p, loc in ALL}
        self.assertUncovered(expected, self.register(IMAGE, ALL), frozen_report(REBUILT), REBUILT)


class ReconcilePolicyTest(PolicyCases, Workspace):
    """The cases through image_exceptions.py reconcile."""

    def verdict(self, document, report, image):
        result, uncovered = self.reconcile(document, image, report, images=[IMAGE, REBUILT])
        self.assertIn(result.returncode, (0, FINDINGS), result.stderr)
        return result.returncode, uncovered


@unittest.skipUnless(TRIVY, "TRIVY_BIN not set: the cases with Trivy's own matching need the Trivy binary")
class TrivyPolicyTest(PolicyCases, Workspace):
    """The cases through the generated ignore file and Trivy's own matching, without a database."""

    def convert(self, report, ignore_text):
        source, ignore, output = self.dir / "report.json", self.dir / "case.yaml", self.dir / "left.json"
        source.write_text(json.dumps(report), encoding="utf-8")
        ignore.write_text(ignore_text, encoding="utf-8")
        result = subprocess.run([TRIVY, "convert", "--quiet", "--severity", "CRITICAL,HIGH", "--ignorefile", str(ignore),
                                 "--format", "json", "--output", str(output), "--exit-code", str(FINDINGS), str(source)],
                                capture_output=True, text=True, env=TRIVY_ENV)
        self.assertIn(result.returncode, (0, FINDINGS), result.stderr)
        return result.returncode, gated(json.loads(output.read_text(encoding="utf-8")))

    def verdict(self, document, report, image):
        result, ignore_text = self.generate(document, image, images=[IMAGE, REBUILT], report=report)
        self.assertEqual(0, result.returncode, result.stderr)
        return self.convert(report, ignore_text)

    def test_an_expired_entry_suppresses_nothing(self):
        # The tool refuses to write an expired register; this is Trivy's half: an ignore file kept past
        # its expiry has no effect.
        _, text = self.generate(self.register(IMAGE, ALL), IMAGE)
        self.assertEqual((0, set()), self.convert(frozen_report(), text))
        expired = re.sub(r"expired_at: \S+", f"expired_at: {TODAY - dt.timedelta(days=1)}", text)
        self.assertEqual((FINDINGS, ALL), self.convert(frozen_report(), expired))

    def test_characterisation_trivy_alone_matches_identical_binaries_across_images(self):
        # Why the ignore file is generated per digest: fed directly to another image, Trivy's own matching
        # (id + purl + path) also suppresses the findings of an identical binary at the same path. The OS
        # entries, bound to the image's OS target, do not carry over.
        _, text = self.generate(self.register(IMAGE, ALL), IMAGE)
        code, left = self.convert(frozen_report(REBUILT), text)
        self.assertEqual(FINDINGS, code)
        self.assertEqual({(i, p, target(REBUILT)) for i, p, _ in (A1, B1, A2)}, left)


class PlatformCases:
    """More cases, for registers bound to linux/amd64: the same index digest on another platform."""

    PLATFORM = "linux/amd64"

    def test_another_platform_of_the_same_digest_inherits_nothing(self):
        self.assertUncovered(arm64(ALL), self.register(IMAGE, ALL), arm64_report())

    def test_the_platform_is_checked_without_any_os_finding(self):
        # Only Go findings, identical on both platforms in id, package URL and path: nothing but the
        # report's metadata tells the platforms apart.
        amd, arm = without_os_findings(frozen_report()), without_os_findings(arm64_report())
        self.assertEqual({TOOL1, OTHER1}, gated(amd))
        self.assertEqual(gated(amd), gated(arm))
        self.assertUncovered((), self.register(IMAGE, ALL), amd)
        self.assertUncovered({TOOL1, OTHER1}, self.register(IMAGE, ALL), arm)

    def test_every_part_of_the_platform_counts(self):
        for parts in ({"os_name": "windows"}, {"architecture": "386"}, {"variant": "v2"}):
            with self.subTest(parts=parts):
                report = {**frozen_report(), "Metadata": metadata(IMAGE, **parts)}
                self.assertUncovered(ALL, self.register(IMAGE, ALL), report)

    def test_a_group_without_a_platform_still_applies_beside_a_refused_one(self):
        document = self.register(IMAGE, ALL - {TOOL1})
        document["groups"] += register(IMAGE, {TOOL1})["groups"]
        self.assertUncovered((), document)
        self.assertUncovered(arm64(ALL - {TOOL1}), document, arm64_report())


class BoundReconcilePolicyTest(PlatformCases, ReconcilePolicyTest):
    """Every case of ReconcilePolicyTest, and the platform cases, with a platform-bound register."""

    def test_another_platform_without_findings_does_not_pass(self):
        report = {**arm64_report(), "Results": []}
        result, uncovered = self.reconcile(self.register(IMAGE, ALL), IMAGE, report)
        self.assertEqual((1, set()), (result.returncode, uncovered))
        self.assertIn("5 exception(s) bound to linux/amd64 do not apply: the scanned platform is linux/arm64/v8", result.stdout)
        self.assertIn("this platform was never assessed", result.stderr)


@unittest.skipUnless(TRIVY, "TRIVY_BIN not set: the cases with Trivy's own matching need the Trivy binary")
class BoundTrivyPolicyTest(PlatformCases, TrivyPolicyTest):
    """Every case of TrivyPolicyTest, and the platform cases, with a platform-bound register."""

    def test_characterisation_trivy_alone_ignores_the_platform(self):
        # Why the ignore file is no security decision outside scan-images.sh: one generated for linux/amd64
        # and fed directly to the linux/arm64 report hides the Go findings. For that report, generate
        # writes no entry.
        _, text = self.generate(self.register(IMAGE, ALL), IMAGE)
        self.assertEqual((FINDINGS, arm64({A1, B1, A2})), self.convert(arm64_report(), text))
        result, text = self.generate(self.register(IMAGE, ALL), IMAGE, report=arm64_report())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("vulnerabilities: []", text)
        self.assertIn("5 exception(s) bound to linux/amd64 do not apply", result.stdout)


class UnidentifiedScanTest(Workspace):
    """Reports that do not say which image and platform were scanned: an operational failure (exit 1),
    never a finding, and no ignore file."""

    def refused(self, report, reason, document=None):
        document = document or register(IMAGE, ALL, platform="linux/amd64")
        generated, text = self.generate(document, IMAGE, report=report)
        reconciled, uncovered = self.reconcile(document, IMAGE, report)
        for result in (generated, reconciled):
            self.assertEqual(1, result.returncode, result.stdout)
            self.assertIn(reason, result.stderr)
            self.assertEqual("", result.stdout)
        self.assertIsNone(text)
        self.assertEqual(set(), uncovered)

    def changed(self, **fields):
        return {**frozen_report(), "Metadata": {**metadata(IMAGE), **fields}}

    def test_missing_metadata(self):
        report = frozen_report()
        del report["Metadata"]
        self.refused(report, "no image metadata")
        for value in (None, [], "linux/amd64"):
            with self.subTest(value=value):
                self.refused({**frozen_report(), "Metadata": value}, "no image metadata")
                self.refused(self.changed(ImageConfig=value), "no image configuration")

    def test_missing_or_malformed_platform(self):
        for config in ({}, {"os": "linux"}, {"architecture": "amd64"}, {"os": "", "architecture": ""},
                       {"os": None, "architecture": "amd64"}, {"os": "linux", "architecture": ["amd64"]},
                       {"os": "linux", "architecture": "AMD64"}, {"os": "linux", "architecture": "amd64\n"},
                       {"os": "linux", "architecture": "amd64/v2"}, {"os": "linux/amd64", "architecture": ""},
                       {"os": "linux", "architecture": "*"}, {"os": "linux", "architecture": "amd64", "variant": 0}):
            with self.subTest(config=config):
                self.refused(self.changed(ImageConfig=config), "platform is missing or malformed")

    def test_a_report_of_another_image(self):
        for platform in ("linux/amd64", None):
            with self.subTest(platform=platform):
                self.refused(frozen_report(REBUILT), f"the report is for '{REBUILT}', not for {IMAGE}",
                             register(IMAGE, ALL, platform=platform))

    def test_a_report_that_does_not_confirm_the_digest(self):
        for value in (None, [], IMAGE, [REBUILT.split(":")[0] + "@" + REBUILT.split("@")[1]]):
            with self.subTest(value=value):
                self.refused(self.changed(RepoDigests=value), "does not confirm the digest")

    def test_generation_needs_a_report(self):
        output = self.dir / "ignore.yaml"
        result = tool("generate", *self.files(register(IMAGE, ALL), [IMAGE]), "--image", IMAGE, "--output", output)
        self.assertEqual((2, False), (result.returncode, output.exists()))
        self.assertIn("--report", result.stderr)

    def test_both_scans_must_be_of_the_same_image_and_platform(self):
        def same(gate, full=None):
            return tool("same-scan", "--image", IMAGE, "--report", self.write_report(full or frozen_report()),
                        "--gate-report", self.write_report(gate, "gate.json"))
        self.assertEqual(0, same(frozen_report()).returncode)
        no_metadata = {k: v for k, v in frozen_report().items() if k != "Metadata"}
        for gate, reason in (
                # The image ids are equal here (index digest): platform and layers tell the images apart.
                (arm64_report(), "different platform, layers (platforms linux/amd64 and linux/arm64/v8)"),
                (self.changed(DiffIDs=["sha256:" + "3" * 64]), "different layers"),
                (self.changed(ImageID="sha256:" + "3" * 64), "different image id"),
                (frozen_report(REBUILT), "the report is for"), (no_metadata, "no image metadata"),
                (self.changed(DiffIDs=[]), "layer list"), (self.changed(ImageID=None), "image id")):
            with self.subTest(reason=reason):
                result = same(gate)
                self.assertEqual(1, result.returncode)
                self.assertIn(reason, result.stderr)
        self.assertEqual(1, same(no_metadata, no_metadata).returncode)


class RefusalTest(Workspace):
    """Registers that must produce no ignore file at all."""

    def refused(self, document, reason, *options):
        result, text = self.generate(document, IMAGE, *options)
        self.assertEqual(1, result.returncode)
        self.assertIn(reason, result.stderr)
        self.assertIsNone(text)

    def test_an_expired_register_is_refused(self):
        self.refused(register(IMAGE, ALL, expires=TODAY, created=TODAY - dt.timedelta(days=30)), f"expired on {TODAY}")

    def test_a_proposed_register_is_refused_unless_review_is_requested(self):
        proposed = register(IMAGE, ALL, status="proposed")
        self.refused(proposed, "'proposed' exceptions are not applied here")
        result, text = self.generate(proposed, IMAGE, "--allow-proposed")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(len(ALL), text.count("- id:"))

    def test_one_proposed_group_blocks_the_accepted_ones_too(self):
        document = register(IMAGE, {A1})
        document["groups"] += register(IMAGE, {A2}, status="proposed")["groups"]
        self.refused(document, "groups[1].status: 'proposed' exceptions are not applied here")


# --- 2. the repository's register ----------------------------------------------------------------

def repository_register():
    return json.loads(REGISTER.read_text(encoding="utf-8"))


def entries(document, image):
    return {(f["id"], f["purl"], f["location"]) for g in document["groups"] if g["image"] == image for f in g["findings"]}


class RepositoryRegisterTest(Workspace):

    def test_accepted_only_mode_applies_accepted_groups_and_refuses_pending_ones(self):
        document = repository_register()
        proposed = [i for i, g in enumerate(document["groups"]) if g["status"] == "proposed"]
        expired = [i for i, g in enumerate(document["groups"]) if dt.date.fromisoformat(g["expires"]) <= TODAY]
        output = self.dir / "ignore.yaml"
        result = tool("generate", "--image", POSTGRES, "--report", self.write_report(frozen_report(POSTGRES)), "--output", output)
        for index in proposed:
            self.assertIn(f"groups[{index}].status: 'proposed' exceptions are not applied here", result.stderr)
        for index in expired:
            self.assertIn(f"groups[{index}].expires: expired on", result.stderr)
        self.assertEqual(1 if proposed or expired else 0, result.returncode, result.stderr)
        self.assertEqual(not (proposed or expired), output.exists())

    def current(self):
        document = repository_register()
        if any(dt.date.fromisoformat(g["expires"]) <= TODAY for g in document["groups"]):
            self.skipTest("the register has expired: nothing can be generated from it")
        return document

    def test_the_built_postgresql_image_can_have_no_exception(self):
        self.assertIn(POSTGRES, IMAGES)
        result = tool("validate", *self.files(register(POSTGRES, {TOOL1}), IMAGES))
        self.assertEqual(1, result.returncode)
        self.assertIn("must be a full reference pinned by digest", result.stderr)

    def test_every_postgresql_exception_is_bound_to_the_approved_platform(self):
        groups = [g for g in repository_register()["groups"] if g["image"].startswith("postgres:")]
        self.assertEqual(["linux/amd64"] * len(groups), [g.get("platform") for g in groups])

    def report_of(self, document, image, **parts):
        """A report with exactly the findings the register names for the image."""
        results = [{"Target": loc, "Class": "test", "Vulnerabilities": [vulnerability(i, p)]} for i, p, loc in entries(document, image)]
        return {**frozen_report(image), "Metadata": metadata(image, **parts), "Results": results}

    def test_the_repository_exceptions_apply_on_their_platform_only(self):
        document = self.current()
        for image in sorted({g["image"] for g in document["groups"] if "platform" in g}):
            for parts, covered in (({}, True), ({"architecture": "arm64", "variant": "v8"}, False)):
                with self.subTest(image=image, parts=parts):
                    report, every = self.report_of(document, image, **parts), entries(document, image)
                    result, uncovered = self.reconcile(document, image, report, "--allow-proposed", images=IMAGES)
                    self.assertEqual((0, set()) if covered else (FINDINGS, every), (result.returncode, uncovered), result.stderr)
                    result, text = self.generate(document, image, "--allow-proposed", images=IMAGES, report=report)
                    self.assertEqual((0, len(every) if covered else 0), (result.returncode, text.count("- id:")))

    def test_exceptions_without_a_platform_keep_their_behaviour(self):
        # The Keycloak decisions: bound to digest, package and location, on any platform and also without
        # image metadata, as before platforms existed.
        document = self.current()
        for image in sorted({g["image"] for g in document["groups"]} - {g["image"] for g in document["groups"] if "platform" in g}):
            every, plain = entries(document, image), self.report_of(document, image)
            for report in (plain, self.report_of(document, image, architecture="arm64"), {k: v for k, v in plain.items() if k != "Metadata"}):
                with self.subTest(image=image, metadata=report.get("Metadata")):
                    result, uncovered = self.reconcile(document, image, report, "--allow-proposed", images=IMAGES)
                    self.assertEqual((0, set()), (result.returncode, uncovered), result.stderr)
                    result, text = self.generate(document, image, "--allow-proposed", images=IMAGES, report=report)
                    self.assertEqual((0, len(every)), (result.returncode, text.count("- id:")))
                    self.assertNotIn("only]", text)

    def test_a_digest_change_without_reassessment_fails_validation(self):
        # On every image compose.yaml pins, with a test register: the repository's own may be empty.
        compose_text = COMPOSE.read_text(encoding="utf-8")
        pinned = {image for image in IMAGES if "@sha256:" in image}
        self.assertTrue(pinned)
        self.assertLessEqual({g["image"] for g in repository_register()["groups"]}, pinned)
        for image in sorted(pinned):
            with self.subTest(image=image):
                exceptions = self.dir / "exceptions.json"
                exceptions.write_text(json.dumps(register(image, {TOOL1})), encoding="utf-8")
                result = tool("validate", "--file", exceptions)
                self.assertEqual(0, result.returncode, result.stderr)
                compose = self.dir / "compose-new-digest.yaml"
                compose.write_text(compose_text.replace(image, image[:-64] + "c" * 64), encoding="utf-8")
                result = tool("validate", "--file", exceptions, "--compose", compose)
                self.assertEqual(1, result.returncode)
                self.assertIn(f"{image} is not an image of compose.yaml", result.stderr)


# --- 3. the real scan ----------------------------------------------------------------------------

@unittest.skipUnless(TRIVY, "TRIVY_BIN not set: the live gate tests need Trivy and its database")
class LiveScanTest(Workspace):

    @classmethod
    def setUpClass(cls):
        cls.reports = {image: cls.scan(image)[1] for image in (POSTGRES, OTHER_IMAGE)}
        cls.raw = {image: gated(report) for image, report in cls.reports.items()}
        cls.other = cls.raw[OTHER_IMAGE]
        cls.other_os = {f for f in cls.other if is_os(f)}
        if not cls.other_os or cls.other_os == cls.other:
            raise AssertionError(f"{OTHER_IMAGE} must have gated OS and language findings for these tests")

    @staticmethod
    def scan(image, *options):
        """One Trivy scan with the database already present; returns (exit code, JSON report)."""
        with tempfile.TemporaryDirectory(prefix="idv-scan-") as directory:
            output = Path(directory) / "report.json"
            result = subprocess.run([TRIVY, "image", "--quiet", "--skip-db-update", "--skip-java-db-update",
                                     "--scanners", "vuln", *options, "--format", "json", "--output", str(output), image],
                                    capture_output=True, text=True, env=TRIVY_ENV)
            if result.returncode not in (0, FINDINGS):
                raise AssertionError(f"Trivy failed ({result.returncode}): {result.stderr}")
            return result.returncode, json.loads(output.read_text(encoding="utf-8"))

    def gate(self, image, ignore_text):
        """The gate scan of scan-images.sh: (exit code, uncovered findings)."""
        ignore = self.dir / "gate.yaml"
        ignore.write_text(ignore_text, encoding="utf-8")
        code, report = self.scan(image, "--severity", "CRITICAL,HIGH", "--ignore-unfixed", "--ignorefile", str(ignore),
                                 "--exit-code", str(FINDINGS))
        return code, gated(report)

    def assertUncovered(self, expected, image, ignore_text):
        code, left = self.gate(image, ignore_text)
        self.assertEqual(expected, left)
        self.assertEqual(FINDINGS if expected else 0, code)

    def ignore_text(self, findings):
        # Bound to the platform when the host scans the assessed one.
        platform = platform_of(self.reports[OTHER_IMAGE])
        result, text = self.generate(register(OTHER_IMAGE, findings, platform=platform if platform == "linux/amd64" else None),
                                     OTHER_IMAGE, report=self.reports[OTHER_IMAGE])
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(len(findings), text.count("- id:"))
        return text

    def test_the_repository_exceptions_cover_exactly_their_findings(self):
        # With the proposed groups applied, as in review: every exception for the deployed image covers
        # the finding it names, and every other gated finding of the raw scan is still reported.
        document = repository_register()
        if any(dt.date.fromisoformat(g["expires"]) <= TODAY for g in document["groups"]):
            self.assertEqual(1, tool("validate", "--allow-proposed").returncode)
            return
        output = self.dir / "repository.yaml"
        report = self.reports[POSTGRES]
        result = tool("generate", "--image", POSTGRES, "--report", self.write_report(report), "--output", output, "--allow-proposed")
        self.assertEqual(0, result.returncode, result.stderr)
        document["groups"] = [g for g in document["groups"] if g.get("platform") in (None, platform_of(report))]
        self.assertUncovered(self.raw[POSTGRES] - entries(document, POSTGRES), POSTGRES, output.read_text(encoding="utf-8"))

    def test_complete_exact_exceptions_pass(self):
        self.assertUncovered(set(), OTHER_IMAGE, self.ignore_text(self.other))

    def test_a_finding_without_an_exception_fails_the_gate(self):
        missing = {min(self.other_os), min(self.other - self.other_os)}
        self.assertUncovered(missing, OTHER_IMAGE, self.ignore_text(self.other - missing))

    def test_expired_exceptions_cover_nothing(self):
        expired = re.sub(r"expired_at: \S+", f"expired_at: {TODAY - dt.timedelta(days=1)}", self.ignore_text(self.other))
        self.assertUncovered(self.other, OTHER_IMAGE, expired)

    def test_exceptions_for_other_package_versions_cover_nothing(self):
        moved = {(i, re.sub(r"@[^?]+", lambda m: m.group() + ".1", p), loc) for i, p, loc in self.other}
        self.assertUncovered(self.other, OTHER_IMAGE, self.ignore_text(moved))

    def test_exceptions_for_other_packages_cover_nothing(self):
        moved = {(i, p.replace("@", "-other@", 1), loc) for i, p, loc in self.other}
        self.assertUncovered(self.other, OTHER_IMAGE, self.ignore_text(moved))

    def test_exceptions_for_another_location_cover_nothing(self):
        text = self.ignore_text(self.other)
        for location in {loc for _, _, loc in self.other}:
            text = text.replace(json.dumps(location), json.dumps("elsewhere/" + location))
        self.assertUncovered(self.other, OTHER_IMAGE, text)

    def test_os_exceptions_bound_to_another_image_cover_nothing(self):
        text = self.ignore_text(self.other).replace(OTHER_IMAGE + " (", POSTGRES + " (")
        self.assertUncovered(self.other_os, OTHER_IMAGE, text)

    def test_a_new_image_inherits_no_exception(self):
        result, text = self.generate(register(OTHER_IMAGE, self.other), POSTGRES, images=[OTHER_IMAGE, POSTGRES],
                                     report=self.reports[POSTGRES])
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("vulnerabilities: []", text)
        self.assertUncovered(self.raw[POSTGRES], POSTGRES, text)


@unittest.skipUnless(TRIVY, "TRIVY_BIN not set: the live gate tests need Trivy and its database")
class LivePlatformTest(Workspace):
    """Two real platforms of one index digest, read from the registry so that the host does not matter."""

    PLATFORMS = ("linux/amd64", "linux/arm64")

    @classmethod
    def setUpClass(cls):
        cls.amd, cls.arm = (cls.scan(platform)[1] for platform in cls.PLATFORMS)
        # Identical on both: the language findings, and those of architecture-independent OS packages.
        cls.shared = gated(cls.amd) & gated(cls.arm)
        cls.language = {f for f in cls.shared if not is_os(f)}
        if not cls.language or cls.shared == gated(cls.arm):
            raise AssertionError(f"{OTHER_IMAGE} must have language findings shared by both platforms, and others that are not")
        cls.document = register(OTHER_IMAGE, gated(cls.amd), platform="linux/amd64")

    @staticmethod
    def scan(platform, *options):
        return LiveScanTest.scan(OTHER_IMAGE, "--image-src", "remote", "--platform", platform, *options)

    def gate(self, platform, ignore_text):
        ignore = self.dir / "gate.yaml"
        ignore.write_text(ignore_text, encoding="utf-8")
        return self.scan(platform, "--severity", "CRITICAL,HIGH", "--ignore-unfixed", "--ignorefile", str(ignore),
                         "--exit-code", str(FINDINGS))

    def test_the_reports_name_one_digest_and_two_platforms(self):
        self.assertEqual(self.amd["ArtifactName"], self.arm["ArtifactName"])
        self.assertEqual(self.amd["Metadata"]["RepoDigests"], self.arm["Metadata"]["RepoDigests"])
        self.assertEqual(("linux/amd64", "linux/arm64/v8"), (platform_of(self.amd), platform_of(self.arm)))

    def test_bound_exceptions_cover_the_assessed_platform_only(self):
        for platform, report, expected in (("linux/amd64", self.amd, set()), ("linux/arm64", self.arm, gated(self.arm))):
            with self.subTest(platform=platform):
                code = FINDINGS if expected else 0
                result, text = self.generate(self.document, OTHER_IMAGE, report=report)
                self.assertEqual(0, result.returncode, result.stderr)
                gate_code, gate = self.gate(platform, text)
                self.assertEqual((code, expected), (gate_code, gated(gate)))
                result, uncovered = self.reconcile(self.document, OTHER_IMAGE, report)
                self.assertEqual((code, expected), (result.returncode, uncovered))
                full, gate = self.write_report(report), self.write_report(gate, "gate.json")
                self.assertEqual(0, tool("same-scan", "--image", OTHER_IMAGE, "--report", full, "--gate-report", gate).returncode)

    def test_the_language_findings_alone_are_refused_too(self):
        arm = without_os_findings(self.arm)
        self.assertEqual(self.language, gated(arm))
        result, uncovered = self.reconcile(self.document, OTHER_IMAGE, arm)
        self.assertEqual((FINDINGS, self.language), (result.returncode, uncovered))

    def test_a_gate_scan_of_the_other_platform_is_detected(self):
        _, text = self.generate(self.document, OTHER_IMAGE, report=self.amd)
        code, gate = self.gate("linux/arm64", text)
        # Trivy alone hides the shared findings with the file generated for linux/amd64.
        self.assertEqual((FINDINGS, gated(self.arm) - self.shared), (code, gated(gate)))
        result = tool("same-scan", "--image", OTHER_IMAGE, "--report", self.write_report(self.amd), "--gate-report",
                      self.write_report(gate, "gate.json"))
        self.assertEqual(1, result.returncode)
        self.assertIn("(platforms linux/amd64 and linux/arm64/v8)", result.stderr)

    def test_the_whole_scan_script_on_both_platforms(self):
        plane = self.dir / "infra" / "admin-plane"
        plane.mkdir(parents=True)
        for name in ("scan-images.sh", "image_exceptions.py"):
            shutil.copy2(ADMIN_PLANE / name, plane / name)
        (self.dir / EVIDENCE).write_text("# Test\n", encoding="utf-8")
        (plane / "image-exceptions.json").write_text(json.dumps(self.document), encoding="utf-8")
        (plane / "compose.yaml").write_text(f"services:\n  db:\n    image: {OTHER_IMAGE}\n", encoding="utf-8")
        # The exceptions above were made from the database that is there now: a newer one could have other findings. The
        # script's own download is tested in test_scan_gate.py.
        trivy = self.dir / "trivy"
        trivy.write_text(f"""#!/usr/bin/env bash
if [[ "$1" == clean || " $* " == *" --download-db-only "* ]]; then exit 0; fi
exec {shlex.quote(TRIVY)} "$@"
""", encoding="utf-8", newline="\n")
        trivy.chmod(0o755)
        for platform, failing in zip(self.PLATFORMS, (0, 1)):
            with self.subTest(platform=platform):
                env = {**TRIVY_ENV, "TRIVY_PLATFORM": platform, "TRIVY_IMAGE_SRC": "remote",
                       "TRIVY_SKIP_JAVA_DB_UPDATE": "true", "IDV_EXCEPTIONS_MODE": "accepted-only"}
                result = subprocess.run(["bash", str(plane / "scan-images.sh"), str(trivy), str(self.dir / "reports")],
                                        capture_output=True, text=True, env=env)
                self.assertEqual(failing, result.returncode, result.stdout + result.stderr)
                self.assertIn(f"Scan result: 0 operational failure(s); {failing} image(s) failing the gate on findings", result.stdout)
                self.assertIn(f"Full scan and gate scan are of the same image and platform ({platform}", result.stdout)
                self.assertEqual(failing, result.stdout.count("::error title=Image findings::"))


if __name__ == "__main__":
    unittest.main()
