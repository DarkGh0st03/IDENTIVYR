"""Tests of the FIPS preflight of admin-plane.sh and start-keycloak.sh. Needs bash (Git Bash on
Windows); skipped without it. No container is started: `docker` is replaced by a shell function.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

ADMIN_PLANE = Path(__file__).resolve().parent.parent
SCRIPT = (ADMIN_PLANE / "admin-plane.sh").read_text(encoding="utf-8")
START = (ADMIN_PLANE / "keycloak" / "start-keycloak.sh").read_text(encoding="utf-8")


def find_bash():
    git = shutil.which("git")
    if git:
        for up in Path(git).resolve().parents:
            if (up / "bin" / "bash.exe").is_file():
                return str(up / "bin" / "bash.exe")
    return shutil.which("bash")


def function(name):
    return re.search(r"^" + name + r"\(\) \{\n.*?^\}\n", SCRIPT, re.M | re.S).group(0)


@unittest.skipUnless(find_bash(), "needs bash")
class FipsPreflightTest(unittest.TestCase):
    def bash(self, script):
        r = subprocess.run([find_bash(), "-c", script], capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def preflight(self, answer, status=0):
        """The real preflight, with the container's answer replaced."""
        return self.bash("set -euo pipefail\n" + "".join(function(f) for f in ("fail", "pass", "fips_state",
                         "fips_facts", "require_non_fips_host"))
                         + "compose() { echo image; }\n"
                         + f"docker() {{ printf '%s\\n' '{answer}'; return {status}; }}\n"
                         + "require_non_fips_host\necho started\n")

    def test_only_a_verified_non_fips_host_passes(self):
        for answer in ("0 no", "0 yes", "0 unknown", "absent no"):
            with self.subTest(answer):
                code, out = self.preflight(answer)
                self.assertEqual(0, code, out)
                self.assertIn("started", out)

    def test_a_fips_host_is_refused(self):
        for answer in ("1 yes", "1 unknown", "1 no"):
            with self.subTest(answer):
                code, out = self.preflight(answer)
                self.assertNotEqual(0, code)
                self.assertIn("in FIPS mode", out)
                self.assertNotIn("started", out)

    def test_an_undetermined_state_is_refused_and_not_called_non_fips(self):
        for answer in ("absent unknown", "absent yes", "unreadable no", "unreadable unknown", "empty no", "2 no",
                       "00 no", "absent maybe"):
            with self.subTest(answer):
                code, out = self.preflight(answer)
                self.assertNotEqual(0, code)
                self.assertIn("not determined", out)
                self.assertNotIn("started", out)

    def test_a_failed_or_malformed_reading_is_refused(self):
        for answer, status in (("0 no", 1), ("", 0), ("0", 0)):
            with self.subTest(answer=answer, status=status):
                code, out = self.preflight(answer, status)
                self.assertNotEqual(0, code)
                self.assertNotIn("started", out)

    def test_every_start_goes_through_the_preflight(self):
        up = function("cmd_up")
        self.assertLess(up.index("require_non_fips_host"), up.index("compose up"))
        self.assertEqual(1, len(re.findall(r"^\s*compose (?:up|start|run|create)\b", SCRIPT, re.M)))

    def test_the_start_script_refuses_fips_from_the_environment_before_reading_a_secret(self):
        code, out = self.bash("export NSS_FIPS=1\n" + START)
        self.assertNotEqual(0, code)
        self.assertIn("FIPS mode is not supported", out)
        code, out = self.bash("unset NSS_FIPS\n" + START)      # positive control: goes on to the secrets
        self.assertIn("required secret", out)

    def test_nothing_disables_fips(self):
        for text in (SCRIPT, START, (ADMIN_PLANE / "compose.yaml").read_text(encoding="utf-8")):
            self.assertNotIn("com.redhat.fips", text)
            self.assertNotIn("fips.provider", text)


if __name__ == "__main__":
    unittest.main()
