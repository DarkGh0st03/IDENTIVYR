"""Whether the labs find a line in the core's log. Needs bash (Git Bash on Windows); skipped without it.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parent.parent / "admin-plane.sh").read_text(encoding="utf-8")


def find_bash():
    git = shutil.which("git")
    if git:
        for up in Path(git).resolve().parents:
            if (up / "bin" / "bash.exe").is_file():
                return str(up / "bin" / "bash.exe")
    return shutil.which("bash")


@unittest.skipUnless(find_bash(), "needs bash")
class CoreLogTest(unittest.TestCase):

    def answer(self, lines, mark, text):
        function = re.search(r"^core_logged_since\(\) \{.*?^\}\n", SCRIPT, re.M | re.S).group(0)
        script = ("set -euo pipefail\nfail() { echo \"FAIL: $1\"; exit 1; }\nCORE_LOG=core.log\n"
                  f"{function}if core_logged_since {mark} '{text}'; then echo yes; else echo no; fi\n")
        with tempfile.TemporaryDirectory() as directory:
            if lines is not None:
                (Path(directory) / "core.log").write_text("".join(line + "\n" for line in lines), encoding="utf-8", newline="\n")
            return subprocess.run([find_bash(), "-c", script], cwd=directory, capture_output=True, text=True, timeout=60).stdout.strip()

    def test_a_line_is_found_at_the_start_of_a_long_log(self):
        """More than a pipe holds: the command that writes is still writing when the line is found."""
        self.assertEqual("yes", self.answer(["run-in-progress", *["x" * 100] * 50_000], 0, "run-in-progress"))

    def test_only_what_follows_the_mark_counts(self):
        self.assertEqual("no", self.answer(["run-in-progress", "other"], 1, "run-in-progress"))
        self.assertEqual("yes", self.answer(["other", "403 source-identity-changed"], 1, "source-identity-(mismatch|changed)"))

    def test_a_log_that_cannot_be_read_is_not_a_missing_line(self):
        self.assertIn("FAIL", self.answer(None, 0, "run-in-progress"))

    def test_no_answer_is_searched_while_it_is_still_being_written(self):
        """In the labs' scripts, where pipefail is on: `grep -q` after a pipe can say "no" for a line that exists."""
        self.assertNotRegex(SCRIPT, r"core_log\w* [^\n]*\| *grep")


if __name__ == "__main__":
    unittest.main()
