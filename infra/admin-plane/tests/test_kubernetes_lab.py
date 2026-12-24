"""Whether the Kubernetes lab finds its Kind cluster beside others. Needs bash (Git Bash on Windows); skipped
without it. No cluster is created: `kind` is replaced by a shell function.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[2] / "kubernetes-lab" / "kubernetes-lab.sh").read_text(encoding="utf-8")


def find_bash():
    git = shutil.which("git")
    if git:
        for up in Path(git).resolve().parents:
            if (up / "bin" / "bash.exe").is_file():
                return str(up / "bin" / "bash.exe")
    return shutil.which("bash")


@unittest.skipUnless(find_bash(), "needs bash")
class ClusterExistsTest(unittest.TestCase):

    def answer(self, kind):
        """What the script's own cluster_exists says of the cluster `lab`, with the body of `kind` given."""
        function = re.search(r"^cluster_exists\(\) \{\n.*?^\}\n", SCRIPT, re.M | re.S).group(0)
        script = ("set -euo pipefail\nfail() { echo \"FAIL: $1\"; exit 1; }\nKIND_BIN=kind CLUSTER=lab\n"
                  f"kind() {{ {kind}; }}\n{function}if cluster_exists; then echo yes; else echo no; fi\n")
        return subprocess.run([find_bash(), "-c", script], capture_output=True, text=True, timeout=60).stdout.strip()

    def test_a_cluster_is_found_when_kind_goes_on_writing_after_its_name(self):
        self.assertEqual("yes", self.answer("echo lab; sleep 0.5; echo other"))

    def test_the_place_in_the_list_does_not_matter(self):
        self.assertEqual("yes", self.answer("echo other; sleep 0.5; echo lab"))

    def test_only_the_whole_name_counts(self):
        self.assertEqual("no", self.answer("echo lab-2; echo my-lab"))
        self.assertEqual("no", self.answer(":"))

    def test_a_kind_that_fails_is_not_a_missing_cluster(self):
        self.assertIn("FAIL: kind cannot list the clusters", self.answer("echo lab; return 1"))


if __name__ == "__main__":
    unittest.main()
