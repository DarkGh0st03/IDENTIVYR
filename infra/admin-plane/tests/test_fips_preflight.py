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

    def preflight(self, answer, status=0, installed=None, image=True):
        """The real preflight, with the containers' answers replaced. `answer` is that of the first container;
        `installed` that of the second, which reads /boot/config-<release>: None if the file does not exist.
        `image`: whether the image of these containers exists."""
        second = "return 125" if installed is None else f"printf '%s\\n' '{installed}'; return 0"
        assignment = re.search(r"^FIPS_SUPPORT='.*?'$", SCRIPT, re.M | re.S).group(0)
        return self.bash("set -euo pipefail\n" + assignment + "\n" + "".join(function(f) for f in ("fail", "pass", "fips_state",
                         "fips_probe", "fips_facts", "require_non_fips_host"))
                         + "compose() { echo image; }\n"
                         + f"docker() {{ case \"$*\" in 'image inspect image') return {0 if image else 1} ;; *source=/boot/config-6.1-test,*) {second} ;; *source=*) echo no ;; "
                         + f"*) printf '%s\\n' '{answer}'; return {status} ;; esac; }}\n"
                         + "require_non_fips_host\necho started\n")

    def support(self, configuration):
        """The real reading of a kernel configuration."""
        assignment = re.search(r"^FIPS_SUPPORT='.*?'$", SCRIPT, re.M | re.S).group(0)
        code, out = self.bash(assignment + f"\nprintf '%s' '{configuration}' | sh -c \"$FIPS_SUPPORT\"")
        self.assertEqual(0, code, out)
        return out.strip()

    def test_the_configuration_says_no_only_when_it_is_complete(self):
        end = "# end of Kernel hacking\n"
        self.assertEqual("no", self.support("CONFIG_CRYPTO=y\n# CONFIG_CRYPTO_FIPS is not set\n" + end))
        self.assertEqual("no", self.support("CONFIG_CRYPTO=y\n" + end))
        self.assertEqual("yes", self.support("CONFIG_CRYPTO=y\nCONFIG_CRYPTO_FIPS=y\n" + end))
        self.assertEqual("yes", self.support("CONFIG_CRYPTO_FIPS=y\n"))
        for partial in ("", "CONFIG_CRYPTO=y\n", end, "# CONFIG_CRYPTO is not set\n" + end, "<html>not found</html>\n",
                        "CONFIG_CRYPTO=y\n# CONFIG_CRYPTO_FIPS is not set\n"):
            with self.subTest(partial):
                self.assertEqual("unknown", self.support(partial))

    def test_the_installed_configuration_of_the_running_kernel_decides_when_the_kernel_publishes_none(self):
        code, out = self.preflight("absent unknown 6.1-test", installed="no")
        self.assertEqual(0, code, out)
        self.assertIn("built without FIPS support", out)
        for installed in (None, "yes", "unknown", "", "no no"):
            with self.subTest(installed=installed):
                code, out = self.preflight("absent unknown 6.1-test", installed=installed)
                self.assertNotEqual(0, code)
                self.assertIn("not determined", out)
                self.assertNotIn("started", out)

    def test_the_installed_configuration_never_overrides_what_the_kernel_says(self):
        for answer in ("1 unknown 6.1-test", "unreadable unknown 6.1-test", "absent yes 6.1-test", "2 unknown 6.1-test"):
            with self.subTest(answer):
                code, out = self.preflight(answer, installed="no")
                self.assertNotEqual(0, code)
                self.assertNotIn("started", out)

    def test_a_release_that_is_not_a_plain_name_is_not_used_as_a_path(self):
        for release in ("../../etc/x", "a,readonly=false", "-x", "a b", ""):
            with self.subTest(release):
                code, out = self.preflight("absent unknown " + release, installed="no")
                self.assertNotEqual(0, code)
                self.assertNotIn("started", out)

    def test_only_a_verified_non_fips_host_passes(self):
        for answer in ("0 no r", "0 yes r", "0 unknown r", "absent no r"):
            with self.subTest(answer):
                code, out = self.preflight(answer)
                self.assertEqual(0, code, out)
                self.assertIn("started", out)

    def test_a_fips_host_is_refused(self):
        for answer in ("1 yes", "1 unknown", "1 no"):
            with self.subTest(answer):
                code, out = self.preflight(answer + " r")
                self.assertNotEqual(0, code)
                self.assertIn("in FIPS mode", out)
                self.assertNotIn("started", out)

    def test_an_undetermined_state_is_refused_and_not_called_non_fips(self):
        for answer in ("absent unknown", "absent yes", "unreadable no", "unreadable unknown", "empty no", "2 no",
                       "00 no", "absent maybe"):
            with self.subTest(answer):
                code, out = self.preflight(answer + " 6.1-test")
                self.assertNotEqual(0, code)
                self.assertIn("not determined", out)
                self.assertNotIn("started", out)

    def test_a_failed_or_malformed_reading_is_refused(self):
        for answer, status in (("0 no r", 1), ("", 0), ("0", 0), ("0 no", 0)):
            with self.subTest(answer=answer, status=status):
                code, out = self.preflight(answer, status)
                self.assertNotEqual(0, code)
                self.assertNotIn("started", out)

    def test_a_missing_image_is_refused_and_not_called_a_problem_of_fips(self):
        for answer in ("0 no r", "1 yes r"):
            with self.subTest(answer):
                code, out = self.preflight(answer, image=False)
                self.assertNotEqual(0, code)
                self.assertIn("image is missing", out)
                self.assertNotIn("in FIPS mode", out)
                self.assertNotIn("started", out)

    def test_every_start_goes_through_the_preflight(self):
        up = function("cmd_up")
        self.assertLess(up.index("build_postgresql_image"), up.index("require_non_fips_host"), "the preflight needs the image")
        roles = function("cmd_roles")
        self.assertLess(roles.index("require_non_fips_host"), roles.index("compose stop"), "a refusal leaves Keycloak running")
        # Wherever it is in the line, after a pipe too.
        start = re.compile(r"^(?!\s*#).*?\bcompose (?:up|start|restart|run|create)\b", re.M)
        for command in (up, roles):
            self.assertLess(command.index("require_non_fips_host"), start.search(command).start())
        self.assertEqual(len(start.findall(up)) + len(start.findall(roles)), len(start.findall(SCRIPT)), "a start in another command")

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
