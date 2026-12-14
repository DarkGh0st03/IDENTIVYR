"""End-to-end tests of the image-scan gate with the real Trivy binary and the pinned images.

Shows that expired exceptions, exceptions for other package versions or locations, and a new
image cannot pass the gate silently. Runs only when TRIVY_BIN names a Trivy binary whose
vulnerability database is already downloaded (in CI: after scan-images.sh); skipped otherwise.

Run: TRIVY_BIN=/path/to/trivy python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADMIN_PLANE = HERE.parent
TOOL = ADMIN_PLANE / "image_exceptions.py"
TRIVY = os.environ.get("TRIVY_BIN")
# Same mode as the scan (scan-images.sh): proposed exceptions are applied only for review on a pull
# request or feature branch; on main, and by default, only accepted ones.
REVIEW = os.environ.get("IDV_EXCEPTIONS_MODE", "accepted-only") == "review"

# The pinned PostgreSQL image, and the official Debian-based image of the same release, which
# stands in for "a new image or digest": it contains the identical gosu binary.
POSTGRES = re.search(r"image:\s*(postgres:\S+@sha256:[0-9a-f]{64})",
                     (ADMIN_PLANE / "compose.yaml").read_text(encoding="utf-8")).group(1)
NEW_IMAGE = os.environ.get(
    "IDV_NEW_IMAGE",
    "postgres:18.7-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328")


@unittest.skipUnless(TRIVY, "TRIVY_BIN not set: the Trivy end-to-end gate tests need Trivy and its database")
class ExceptionGateTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="idv-gate-"))
        cls.ignore = cls.dir / "postgres.trivyignore.yaml"
        cls.tool("generate", "--image", POSTGRES, "--output", str(cls.ignore))
        cls.text = cls.ignore.read_text(encoding="utf-8")

    @classmethod
    def tool(cls, *args, compose=None, check=True):
        command = [sys.executable, str(TOOL), *args]
        if REVIEW:
            command.append("--allow-proposed")
        if compose:
            command += ["--compose", str(compose)]
        result = subprocess.run(command, capture_output=True, text=True)
        if check and result.returncode != 0:
            raise AssertionError(f"{command} failed: {result.stderr}")
        return result

    def gate(self, image, ignore_text):
        """Runs the gate as scan-images.sh does; returns (exit code, findings left unsuppressed)."""
        ignore = self.dir / f"case-{self.id().rsplit('.', 1)[-1]}.yaml"
        ignore.write_text(ignore_text, encoding="utf-8")
        output = ignore.with_suffix(".json")
        result = subprocess.run(
            [TRIVY, "image", "--quiet", "--skip-db-update", "--skip-java-db-update", "--scanners", "vuln",
             "--severity", "CRITICAL,HIGH", "--ignore-unfixed", "--ignorefile", str(ignore),
             "--format", "json", "--output", str(output), "--exit-code", "1", image],
            capture_output=True, text=True, env={**os.environ, "TRIVY_DISABLE_VEX_NOTICE": "true"})
        self.assertIn(result.returncode, (0, 1), result.stderr)
        report = json.loads(output.read_text(encoding="utf-8"))
        left = [(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"])
                for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []]
        return result.returncode, left

    def test_generated_exceptions_pass(self):
        code, left = self.gate(POSTGRES, self.text)
        self.assertEqual((0, []), (code, left))

    def test_expired_exceptions_fail_the_gate(self):
        yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
        expired = re.sub(r"expired_at: \S+", f"expired_at: {yesterday}", self.text)
        code, left = self.gate(POSTGRES, expired)
        self.assertEqual(1, code)
        self.assertEqual(self.text.count("- id:"), len(left))

    def test_exceptions_for_other_package_versions_do_not_apply(self):
        other_versions = (self.text.replace("@1.37.0-r31", "@1.37.0-r30").replace("@3.5.9-r0", "@3.5.8-r0")
                          .replace("@2.13.9-r2", "@2.13.9-r1").replace("@v1.24.6", "@v1.24.5"))
        code, left = self.gate(POSTGRES, other_versions)
        self.assertEqual(1, code)
        self.assertEqual(self.text.count("- id:"), len(left))

    def test_os_exceptions_bound_to_another_image_do_not_apply(self):
        target = re.search(r'"(postgres:[^"]+ \(alpine [^)]+\))"', self.text).group(1)
        moved = self.text.replace(target, NEW_IMAGE + " (debian 13.8)")
        code, left = self.gate(POSTGRES, moved)
        self.assertEqual(1, code)
        self.assertEqual(self.text.count(target), len(left))
        self.assertNotIn("stdlib", {pkg for _, pkg, _ in left})

    def test_a_new_image_inherits_no_exception(self):
        compose = self.dir / "compose-with-new-image.yaml"
        compose.write_text((ADMIN_PLANE / "compose.yaml").read_text(encoding="utf-8")
                           + f"\n  # simulated new service\n  new-db:\n    image: {NEW_IMAGE}\n", encoding="utf-8")
        generated = self.dir / "new.trivyignore.yaml"
        self.tool("generate", "--image", NEW_IMAGE, "--output", str(generated), compose=compose)
        self.assertIn("vulnerabilities: []", generated.read_text(encoding="utf-8"))
        code, left = self.gate(NEW_IMAGE, generated.read_text(encoding="utf-8"))
        self.assertEqual(1, code)
        self.assertIn(("CVE-2025-68121", "stdlib", "v1.24.6"), left)

    def test_a_digest_change_without_reassessment_fails_validation(self):
        compose = self.dir / "compose-new-digest.yaml"
        compose.write_text((ADMIN_PLANE / "compose.yaml").read_text(encoding="utf-8").replace(POSTGRES, NEW_IMAGE),
                           encoding="utf-8")
        result = self.tool("validate", compose=compose, check=False)
        self.assertEqual(1, result.returncode)
        self.assertIn(f"{POSTGRES} is not an image of compose.yaml", result.stderr)

    def test_characterisation_trivy_alone_matches_identical_binaries_across_images(self):
        # Why the ignore file is generated per digest: fed directly to another image, Trivy's own
        # matching (id + purl + path) also suppresses the findings of an identical gosu binary at
        # the same path. The OS entries, bound to the image's OS target, do not carry over.
        code, left = self.gate(NEW_IMAGE, self.text)
        self.assertEqual(1, code)
        self.assertNotIn("stdlib", {pkg for _, pkg, _ in left})
        self.assertTrue(left)


if __name__ == "__main__":
    unittest.main()
