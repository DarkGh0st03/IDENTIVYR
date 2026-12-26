"""Unit tests of image_exceptions.py: validation, per-image generation and reconciliation.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import copy
import datetime as dt
import os
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import image_exceptions as ie  # noqa: E402

IMAGE_A = "registry.example/db:1.0@sha256:" + "a" * 64
IMAGE_B = "registry.example/idp:2.0@sha256:" + "b" * 64
TARGET_A = IMAGE_A + " (alpine 3.24.4)"
TARGET_B = IMAGE_B + " (alpine 3.24.4)"
TODAY = dt.date(2026, 12, 7)
EVIDENCE = "docs/security/container-image-findings.md#evidence"
APK = "pkg:apk/alpine/libxml2@2.13.9-r2?arch=x86_64&distro=3.24.4"
GO = "pkg:golang/stdlib@v1.24.6"
RECORD = "docs/security/image-exception-decisions.md#decision"
APPROVAL = {
    "approved_by": "Project Owner",
    "approved_on": "2026-12-07",
    "decision": "Temporary acceptance for the isolated local laboratory only, no automatic renewal.",
    "record": RECORD,
}


def valid_document():
    return {
        "schema": 1,
        "policy": {"note": "test"},
        "groups": [
            {
                "image": IMAGE_A,
                "classification": "reachable-with-compensating-controls",
                "status": "accepted",
                "approval": dict(APPROVAL),
                "justification": "Reachable only by authenticated database roles on an internal network.",
                "evidence": EVIDENCE,
                "created": "2026-12-07",
                "expires": "2027-01-06",
                "findings": [
                    {"id": "CVE-2026-86138", "purl": APK, "location": TARGET_A},
                    {"id": "CVE-2025-68121", "purl": GO, "location": "usr/local/bin/gosu"},
                ],
            }
        ],
    }


def finding(vuln_id, purl, severity="HIGH", fixed="2.13.9-r4", pkg_path=None):
    vuln = {"VulnerabilityID": vuln_id, "Severity": severity, "PkgName": "pkg", "InstalledVersion": "1",
            "FixedVersion": fixed}
    if purl is not None:
        vuln["PkgIdentifier"] = {"PURL": purl}
    if pkg_path:
        vuln["PkgPath"] = pkg_path
    return vuln


def report(artifact, results):
    return {"ArtifactName": artifact,
            "Results": [{"Target": target, "Vulnerabilities": vulns} for target, vulns in results]}


class ValidateTest(unittest.TestCase):

    def errors(self, document, compose=(IMAGE_A, IMAGE_B), today=TODAY, allow_proposed=False):
        return ie.validate(document, list(compose), today, allow_proposed)

    def assertRejected(self, document, fragment, **kwargs):
        errors = self.errors(document, **kwargs)
        self.assertTrue(any(fragment in e for e in errors), f"expected '{fragment}' in {errors}")

    def group(self, document):
        return document["groups"][0]

    def test_valid_document_passes(self):
        self.assertEqual([], self.errors(valid_document()))

    def test_the_repository_exceptions_file_is_valid_in_this_branch_mode(self):
        # Same mode as the scan (IDV_EXCEPTIONS_MODE, set by CI): on main, and by default, only accepted
        # exceptions apply, so a proposed group fails here; on a pull request or feature branch (review)
        # proposed groups are validated too, as the scan applies them for review.
        mode = os.environ.get("IDV_EXCEPTIONS_MODE", "accepted-only")
        self.assertIn(mode, ("accepted-only", "review"))
        data = ie.load_exceptions(ie.DEFAULT_FILE)
        # Deterministic reference date: the latest date the file records, an approval or the creation of
        # a group (a proposed group has no approval and may be newer than every approval).
        # An empty register records no date, and is valid on any.
        recorded = max([TODAY] if not data["groups"] else [dt.date.fromisoformat(g["approval"]["approved_on"]) for g in data["groups"] if "approval" in g]
                       + [dt.date.fromisoformat(g["created"]) for g in data["groups"]])
        self.assertEqual([], ie.validate(data, ie.pinned_images(ie.DEFAULT_COMPOSE), recorded,
                                         allow_proposed=(mode == "review")))

    # proposed versus accepted (an exception becomes operational on main only once accepted)
    def proposed(self):
        d = valid_document(); self.group(d)["status"] = "proposed"; del self.group(d)["approval"]
        return d

    def test_proposed_exception_is_rejected_by_default(self):
        self.assertRejected(self.proposed(), "'proposed' exceptions are not applied here")

    def test_proposed_exception_is_applied_only_when_review_allows_it(self):
        self.assertEqual([], self.errors(self.proposed(), allow_proposed=True))

    def test_accepted_exception_without_a_recorded_approval_is_rejected(self):
        d = valid_document(); del self.group(d)["approval"]
        self.assertRejected(d, "an accepted group must record its approval")
        for field in ("approved_by", "approved_on", "decision", "record"):
            d = valid_document(); del self.group(d)["approval"][field]
            self.assertRejected(d, f"missing field '{field}'")

    def test_approval_must_be_real_and_dated(self):
        d = valid_document(); self.group(d)["approval"]["decision"] = "TBD"
        self.assertRejected(d, "decision text")
        d = valid_document(); self.group(d)["approval"]["approved_by"] = ""
        self.assertRejected(d, "approving role is mandatory")
        d = valid_document(); self.group(d)["approval"]["record"] = "docs/no-such-decision.md"
        self.assertRejected(d, "does not exist in the repository")
        d = valid_document(); self.group(d)["approval"]["approved_on"] = "2026-12-06"
        self.assertRejected(d, "before the exception was created")
        d = valid_document(); self.group(d)["approval"]["approved_on"] = "2026-12-08"
        self.assertRejected(d, "is in the future")

    def test_a_proposed_exception_cannot_carry_an_approval(self):
        d = valid_document(); self.group(d)["status"] = "proposed"
        self.assertRejected(d, "only an accepted group records an approval", allow_proposed=True)

    def test_ci_allows_proposed_exceptions_only_outside_main(self):
        workflow = (ie.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("IDV_EXCEPTIONS_MODE: ${{ github.ref == 'refs/heads/main' && 'accepted-only' || 'review' }}", workflow)
        script = (ie.HERE / "scan-images.sh").read_text(encoding="utf-8")
        self.assertIn('mode="${IDV_EXCEPTIONS_MODE:-accepted-only}"', script)

    def test_lab_images_are_pinned_scanned_and_only_they_are_report_only(self):
        # M1.2, Project Owner decision, now of 2026-12-25, bound to the assessed digest by the review (R04): the
        # Kind node image is scanned with full reports; its gate is report-only only for the digest
        # approved in lab-image-gate.json; the Compose images keep the failing gate.
        lab = ie.lab_images()
        self.assertTrue(lab, "versions.env lists the Kind node image")
        compose = ie.compose_images(ie.HERE / "compose.yaml")
        for image in lab:
            self.assertRegex(image, r"^\S+@sha256:[0-9a-f]{64}$")
            self.assertNotIn(image, compose)
        gate = ie.load_exceptions(ie.DEFAULT_LAB_GATE)
        self.assertEqual([], ie.validate_lab_gate(gate, compose, lab, dt.date(2026, 12, 25)))
        self.assertEqual(["kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"],
                         [entry["image"] for entry in gate["images"]])
        self.assertEqual("2027-03-25", gate["images"][0]["review_by"])
        script = (ie.HERE / "scan-images.sh").read_text(encoding="utf-8")
        self.assertIn('for image in "${images[@]}" "${lab_images[@]}"; do', script)
        self.assertIn("its gate cannot be report-only", script)
        self.assertIn('lab-gate --image "$image"', script)
        self.assertIn("--exit-code 3", script)
        self.assertNotIn("--exit-code 1", script)
        self.assertTrue(script.rstrip().endswith('exit "$status"'))
        # Behaviour (findings vs operational failures, approved vs other digests): test_scan_gate.py.

    # justification and evidence
    def test_missing_justification_is_rejected(self):
        d = valid_document(); del self.group(d)["justification"]
        self.assertRejected(d, "missing field 'justification'")

    def test_placeholder_justification_is_rejected(self):
        for text in ("TODO", "n/a", "   ", "-", "accepted"):
            d = valid_document(); self.group(d)["justification"] = text
            self.assertRejected(d, "justification of at least")

    def test_missing_or_unknown_evidence_is_rejected(self):
        d = valid_document(); self.group(d)["evidence"] = ""
        self.assertRejected(d, "reference to the evidence is mandatory")
        d = valid_document(); self.group(d)["evidence"] = "docs/does-not-exist.md#x"
        self.assertRejected(d, "does not exist in the repository")

    # dates
    def test_expired_exception_is_rejected_on_and_after_the_expiry_date(self):
        for today in (dt.date(2027, 1, 6), dt.date(2027, 3, 1)):
            self.assertRejected(valid_document(), "expired on 2027-01-06", today=today)

    def test_exception_is_valid_the_day_before_expiry(self):
        self.assertEqual([], self.errors(valid_document(), today=dt.date(2027, 1, 5)))

    def test_validity_longer_than_90_days_is_rejected(self):
        d = valid_document(); self.group(d)["expires"] = "2027-03-08"  # 91 days
        self.assertRejected(d, "exceeds the maximum of 90")
        d = valid_document(); self.group(d)["expires"] = "2027-03-07"  # 90 days
        self.assertEqual([], self.errors(d))

    def test_missing_or_malformed_dates_are_rejected(self):
        d = valid_document(); del self.group(d)["expires"]
        self.assertRejected(d, "missing field 'expires'")
        for value in ("2027-1-6", "2027-02-30", "06/01/2027", 20270106, None):
            d = valid_document(); self.group(d)["expires"] = value
            self.assertRejected(d, "expires")

    def test_created_in_the_future_or_after_expiry_is_rejected(self):
        d = valid_document(); self.group(d)["created"] = "2026-12-08"
        self.assertRejected(d, "is in the future")
        d = valid_document(); self.group(d)["created"] = "2026-12-01"; self.group(d)["expires"] = "2026-11-30"
        self.assertRejected(d, "must be after created", today=dt.date(2026, 11, 1))

    # classification and status
    def test_unknown_classification_or_status_is_rejected(self):
        d = valid_document(); self.group(d)["classification"] = "not-applicable"
        self.assertRejected(d, "classification: must be one of")
        d = valid_document(); self.group(d)["status"] = "renewed"
        self.assertRejected(d, "status: must be one of")

    # bindings
    def test_cve_only_exception_is_rejected(self):
        d = valid_document(); self.group(d)["findings"] = [{"id": "CVE-2026-86138"}]
        self.assertRejected(d, "missing field 'purl' (no exception may be bound to a vulnerability id alone)")
        self.assertRejected(d, "missing field 'location'")

    def test_package_url_without_version_is_rejected(self):
        d = valid_document(); self.group(d)["findings"][0]["purl"] = "pkg:apk/alpine/libxml2?distro=3.24.4"
        self.assertRejected(d, "must be a package URL with a version")

    def test_os_package_url_without_distro_is_rejected(self):
        d = valid_document(); self.group(d)["findings"][0]["purl"] = "pkg:apk/alpine/libxml2@2.13.9-r2?arch=x86_64"
        self.assertRejected(d, "must carry the distro qualifier")

    def test_glob_location_is_rejected(self):
        for location in ("*", "usr/local/bin/*", "**/gosu", "opt/[a-z]"):
            d = valid_document(); self.group(d)["findings"][1]["location"] = location
            self.assertRejected(d, "without glob characters")

    def test_os_finding_bound_to_another_image_target_is_rejected(self):
        d = valid_document(); self.group(d)["findings"][0]["location"] = TARGET_B
        self.assertRejected(d, "must be bound to the image's OS target")

    def test_invalid_vulnerability_id_is_rejected(self):
        d = valid_document(); self.group(d)["findings"][0]["id"] = "CVE-*"
        self.assertRejected(d, "not a CVE, GHSA or GO identifier")

    def test_image_without_digest_or_outside_compose_is_rejected(self):
        d = valid_document(); self.group(d)["image"] = "registry.example/db:1.0"
        self.assertRejected(d, "pinned by digest")
        self.assertRejected(valid_document(), "is not an image of compose.yaml", compose=(IMAGE_B,))

    def test_a_platform_is_optional_but_never_loose(self):
        d = valid_document(); self.group(d)["platform"] = "linux/amd64"
        self.assertEqual([], self.errors(d))
        for value in (None, "", "amd64", "linux", "linux/*", "linux/AMD64", "Linux/amd64", " linux/amd64", "linux/amd64\n",
                      "linux/amd64/v3", "linux/arm64", "any", ["linux/amd64"], {"os": "linux", "architecture": "amd64"}, 1, True):
            with self.subTest(value=value):
                d = valid_document(); self.group(d)["platform"] = value
                self.assertRejected(d, "groups[0].platform: must be one of linux/amd64")

    def test_a_package_of_another_architecture_contradicts_the_platform(self):
        d = valid_document(); self.group(d)["platform"] = "linux/amd64"
        self.group(d)["findings"][0]["purl"] = APK.replace("x86_64", "aarch64")
        self.assertRejected(d, "architecture 'aarch64' is not of the group's platform linux/amd64")
        del self.group(d)["platform"]
        self.assertEqual([], self.errors(d))

    def test_duplicates_and_unknown_fields_are_rejected(self):
        d = valid_document(); self.group(d)["findings"].append(dict(self.group(d)["findings"][0]))
        self.assertRejected(d, "duplicate")
        d = valid_document(); self.group(d)["expired_at"] = "2027-01-06"
        self.assertRejected(d, "unknown field 'expired_at'")
        d = valid_document(); self.group(d)["findings"][0]["paths"] = ["x"]
        self.assertRejected(d, "unknown field 'paths'")
        d = valid_document(); d["exceptions"] = []
        self.assertRejected(d, "unknown field 'exceptions'")

    def test_wrong_schema_or_empty_findings_is_rejected(self):
        d = valid_document(); d["schema"] = 2
        self.assertRejected(d, "'schema' must be 1")
        d = valid_document(); self.group(d)["findings"] = []
        self.assertRejected(d, "non-empty list")


class CommandLineTest(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.compose = self.dir / "compose.yaml"
        self.compose.write_text(f"services:\n  a:\n    image: {IMAGE_A}\n  b:\n    image: {IMAGE_B}\n", encoding="utf-8")

    def write(self, content):
        path = self.dir / "exceptions.json"
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return path

    def report(self, image):
        path = self.dir / (image[-4:] + ".json")
        path.write_text(json.dumps(report(image, [])), encoding="utf-8")
        return str(path)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ie.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_malformed_json_fails(self):
        code, _, err = self.run_main("validate", "--file", str(self.write("{ not json")), "--compose", str(self.compose))
        self.assertEqual(1, code)
        self.assertIn("not valid JSON", err)

    def test_expired_file_fails_validation_and_generation(self):
        path = self.write(valid_document())
        for command in (["validate"], ["generate", "--image", IMAGE_A, "--report", self.report(IMAGE_A),
                                      "--output", str(self.dir / "x.yaml")]):
            code, _, err = self.run_main(*command, "--file", str(path), "--compose", str(self.compose), "--today", "2027-01-06")
            self.assertEqual(1, code)
            self.assertIn("expired on 2027-01-06", err)
        self.assertFalse((self.dir / "x.yaml").exists())

    def test_generation_is_per_image_digest(self):
        path = self.write(valid_document())
        out_a, out_b = self.dir / "a.yaml", self.dir / "b.yaml"
        self.assertEqual(0, self.run_main("generate", "--file", str(path), "--compose", str(self.compose),
                                          "--today", "2026-12-07", "--image", IMAGE_A, "--report", self.report(IMAGE_A),
                                          "--output", str(out_a))[0])
        self.assertEqual(0, self.run_main("generate", "--file", str(path), "--compose", str(self.compose),
                                          "--today", "2026-12-07", "--image", IMAGE_B, "--report", self.report(IMAGE_B),
                                          "--output", str(out_b))[0])
        text_a = out_a.read_text(encoding="utf-8")
        self.assertEqual(2, text_a.count("- id:"))
        self.assertIn(f'"{APK}"', text_a)
        self.assertIn(f'"{TARGET_A}"', text_a)
        self.assertIn("expired_at: 2027-01-06", text_a)
        self.assertIn("vulnerabilities: []", out_b.read_text(encoding="utf-8"))

    def test_proposed_file_is_not_generated_without_review_mode(self):
        d = valid_document(); d["groups"][0]["status"] = "proposed"; del d["groups"][0]["approval"]
        path, out = self.write(d), self.dir / "p.yaml"
        common = ["--file", str(path), "--compose", str(self.compose), "--today", "2026-12-07", "--image", IMAGE_A,
                  "--report", self.report(IMAGE_A), "--output", str(out)]
        code, _, err = self.run_main("generate", *common)
        self.assertEqual(1, code)
        self.assertIn("'proposed' exceptions are not applied here", err)
        self.assertFalse(out.exists())
        code, stdout, _ = self.run_main("generate", "--allow-proposed", *common)
        self.assertEqual(0, code)
        self.assertIn("proposed", out.read_text(encoding="utf-8"))

    def test_generation_for_an_image_outside_compose_fails(self):
        path = self.write(valid_document())
        other = "registry.example/db:1.1@sha256:" + "c" * 64
        code, _, err = self.run_main("generate", "--file", str(path), "--compose", str(self.compose),
                                     "--today", "2026-12-07", "--image", other, "--report", self.report(other),
                                     "--output", str(self.dir / "c.yaml"))
        self.assertEqual(1, code)
        self.assertIn("is not an image of compose.yaml", err)

    def test_changing_a_digest_in_compose_invalidates_its_exceptions(self):
        new_digest = IMAGE_A.replace("a" * 64, "d" * 64)
        self.compose.write_text(f"services:\n  a:\n    image: {new_digest}\n  b:\n    image: {IMAGE_B}\n", encoding="utf-8")
        code, _, err = self.run_main("validate", "--file", str(self.write(valid_document())), "--compose",
                                     str(self.compose), "--today", "2026-12-07")
        self.assertEqual(1, code)
        self.assertIn(f"{IMAGE_A} is not an image of compose.yaml", err)


class ReconcileTest(unittest.TestCase):

    def reconcile(self, image, results):
        return ie.reconcile(valid_document(), image, report(image, results))

    def test_exact_matches_are_suppressed(self):
        suppressed, unsuppressed, unused = self.reconcile(IMAGE_A, [
            (TARGET_A, [finding("CVE-2026-86138", APK)]),
            ("usr/local/bin/gosu", [finding("CVE-2025-68121", GO, severity="CRITICAL")])])
        self.assertEqual((2, [], []), (len(suppressed), unsuppressed, unused))

    def test_qualifier_order_does_not_matter(self):
        reordered = "pkg:apk/alpine/libxml2@2.13.9-r2?distro=3.24.4&arch=x86_64"
        _, unsuppressed, _ = self.reconcile(IMAGE_A, [(TARGET_A, [finding("CVE-2026-86138", reordered)])])
        self.assertEqual([], unsuppressed)

    def test_another_package_version_is_not_covered(self):
        newer = APK.replace("2.13.9-r2", "2.13.9-r3")
        _, unsuppressed, unused = self.reconcile(IMAGE_A, [(TARGET_A, [finding("CVE-2026-86138", newer)])])
        self.assertEqual(1, len(unsuppressed))
        self.assertEqual(2, len(unused))

    def test_another_package_with_the_same_cve_is_not_covered(self):
        other = APK.replace("libxml2", "libxml2-utils")
        _, unsuppressed, _ = self.reconcile(IMAGE_A, [(TARGET_A, [finding("CVE-2026-86138", other)])])
        self.assertEqual(1, len(unsuppressed))

    def test_same_package_in_another_location_is_not_covered(self):
        _, unsuppressed, _ = self.reconcile(IMAGE_A, [("usr/bin/other-binary", [finding("CVE-2025-68121", GO)])])
        self.assertEqual(1, len(unsuppressed))

    def test_another_image_inherits_nothing(self):
        _, unsuppressed, _ = self.reconcile(IMAGE_B, [
            (TARGET_B, [finding("CVE-2026-86138", APK)]),
            ("usr/local/bin/gosu", [finding("CVE-2025-68121", GO)])])
        self.assertEqual(2, len(unsuppressed))

    def test_finding_without_package_url_is_never_covered(self):
        _, unsuppressed, _ = self.reconcile(IMAGE_A, [(TARGET_A, [finding("CVE-2026-86138", None)])])
        self.assertEqual(1, len(unsuppressed))
        self.assertIn("no package URL", unsuppressed[0])

    def test_unfixed_and_lower_severity_findings_are_not_gated(self):
        suppressed, unsuppressed, _ = self.reconcile(IMAGE_A, [(TARGET_A, [
            finding("CVE-2026-1", APK, fixed=""), finding("CVE-2026-2", APK, severity="MEDIUM")])])
        self.assertEqual(([], []), (suppressed, unsuppressed))

    def test_report_of_another_image_is_an_operational_failure(self):
        with self.assertRaisesRegex(ie.Violation, "not for"):
            ie.reconcile(valid_document(), IMAGE_A, report(IMAGE_B, []))

    def test_language_package_is_bound_by_its_file_path(self):
        doc = copy.deepcopy(valid_document())
        jar = "opt/app/lib/guava-33.6.0-jre.jar"
        doc["groups"][0]["findings"] = [{"id": "CVE-2026-102554", "purl": "pkg:maven/com.google.guava/guava@33.6.0-jre", "location": jar}]
        ok = ie.reconcile(doc, IMAGE_A, report(IMAGE_A, [("Java", [finding("CVE-2026-102554", "pkg:maven/com.google.guava/guava@33.6.0-jre", pkg_path=jar)])]))
        moved = ie.reconcile(doc, IMAGE_A, report(IMAGE_A, [("Java", [finding("CVE-2026-102554", "pkg:maven/com.google.guava/guava@33.6.0-jre", pkg_path="opt/other/guava-33.6.0-jre.jar")])]))
        self.assertEqual(([], 1), (ok[1], len(moved[1])))


if __name__ == "__main__":
    unittest.main()
