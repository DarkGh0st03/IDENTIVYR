"""The keys with which the ledger names what somebody looked at (ADR-065), without a database."""

import contextlib
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import maintenance  # noqa: E402

KEY = bytes(range(32)).hex()
NAME = "f07f7f86c441c561"  # the same vector as in ViewedObjectsTest of the core
OTHER = "f0e1d2c3b4a5968778695a4b3c2d1e0f" * 2


class ViewedKeysTest(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = pathlib.Path(directory.name) / "core-viewed-objects" / "viewed_object_keys"
        self.rows, self.fresh = {}, False
        for name, value in (("VIEWED_KEYS", self.file), ("viewed_rows", lambda: self.ledger()), ("core_was_never_made", lambda: self.fresh)):
            patch = mock.patch.object(maintenance, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.said = ""

    def ledger(self):
        if self.rows is None:
            raise maintenance.Failure("platform-db: psql failed")
        return self.rows

    def run_command(self, *arguments):
        """The exit status. What was printed never has a key, before or after."""
        before = self.keys()
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["maintenance.py", *arguments]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = maintenance.main()
        self.said = out.getvalue()
        for key in {*before, *self.keys()}:
            self.assertNotIn(key[:16], self.said)
        return status

    def keys(self):
        return self.file.read_text().split() if self.file.exists() else []

    def put(self, *keys):
        self.file.parent.mkdir(exist_ok=True)
        self.file.write_text("".join(k + "\n" for k in keys))

    def test_the_name_is_the_one_that_the_core_writes(self):
        self.assertEqual(NAME, maintenance.viewed_key_name(KEY))

    def test_the_first_key(self):
        self.assertEqual(0, self.run_command("create-viewed-key"))
        [key] = self.keys()
        self.assertRegex(key, "^[0-9a-f]{64}$")
        self.assertEqual(0o600, stat.S_IMODE(self.file.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.file.parent.stat().st_mode))
        self.assertNotIn("WARNING", self.said)
        self.assertEqual(0, self.run_command("create-viewed-key"))
        self.assertEqual([key], self.keys(), "the one that is there is kept")

    def test_a_lost_key_is_not_replaced_in_silence(self):
        self.rows = {NAME: 12}
        self.assertEqual(1, self.run_command("create-viewed-key"))
        self.assertEqual([], self.keys())
        self.assertIn("12 rows", self.said)
        self.assertIn(NAME, self.said)
        self.assertEqual(0, self.run_command("create-viewed-key", "--without-the-old-rows"))
        self.assertEqual(1, len(self.keys()))

    def test_a_ledger_that_does_not_answer(self):
        self.rows = None
        self.assertEqual(0, self.run_command("create-viewed-key"))
        self.assertIn("WARNING", self.said)
        self.file.unlink()
        self.fresh = True
        self.assertEqual(0, self.run_command("create-viewed-key"))
        self.assertNotIn("WARNING", self.said, "a new installation has nothing to lose")

    def test_a_rotation_keeps_the_others_below(self):
        self.put(KEY)
        self.assertEqual(0, self.run_command("rotate-viewed-key"))
        self.assertEqual(2, len(self.keys()))
        self.assertEqual(KEY, self.keys()[1])
        self.assertIn("restart", self.said)
        while len(self.keys()) < 8:
            self.assertEqual(0, self.run_command("rotate-viewed-key"))
        eight = self.keys()
        self.assertEqual(8, len(set(eight)))
        self.assertEqual(1, self.run_command("rotate-viewed-key"))
        self.assertEqual(eight, self.keys())

    def test_an_interrupted_rotation_changes_nothing(self):
        self.put(KEY)
        for step in ("replace", "fsync"):
            with self.subTest(step), mock.patch.object(os, step, side_effect=OSError("no space")):
                self.assertEqual(1, self.run_command("rotate-viewed-key"))
            self.assertEqual([KEY], self.keys())
            self.assertEqual([self.file], list(self.file.parent.iterdir()), "no key is left in another file")

    def test_forgetting(self):
        self.put(OTHER, KEY)
        current = maintenance.viewed_key_name(OTHER)
        for arguments, why in (((NAME,), "cannot be undone"), ((current, "--destroy"), "names the new rows"), (("0" * 16, "--destroy"), "no key has this name"),
                               ((NAME[:8], "--destroy"), "no key has this name")):
            with self.subTest(why):
                self.assertEqual(1, self.run_command("forget-viewed-key", *arguments))
                self.assertIn(why, self.said)
                self.assertEqual([OTHER, KEY], self.keys())
        self.assertEqual(0, self.run_command("forget-viewed-key", NAME, "--destroy"))
        self.assertEqual([OTHER], self.keys())
        self.assertIn("restart", self.said)

    def test_the_list_has_names_and_rows_only(self):
        self.put(OTHER, KEY)
        self.rows = {NAME: 3, "a" * 16: 5}
        self.assertEqual(0, self.run_command("list-viewed-keys"))
        self.assertEqual([f"list-viewed-keys: {maintenance.viewed_key_name(OTHER)} writes and searches, 0 rows", f"list-viewed-keys: {NAME} searches, 3 rows",
                          f"list-viewed-keys: {'a' * 16} is not in the file, 5 rows that nobody can search"], self.said.splitlines())

    def test_a_file_that_the_core_refuses_is_refused(self):
        for text in ("", "\n", KEY + "\n\n", KEY + "\n" + KEY + "\n", KEY[1:], KEY.upper(), "a" * 64, "\n".join(KEY[1:] + str(i) for i in range(9)), "è" * 64):
            for command in (("rotate-viewed-key",), ("list-viewed-keys",), ("create-viewed-key",), ("forget-viewed-key", NAME, "--destroy")):
                with self.subTest(text=text, command=command):
                    self.file.parent.mkdir(exist_ok=True)
                    self.file.write_text(text, encoding="utf-8")
                    self.assertEqual(1, self.run_command(*command))
                    self.assertEqual(text, self.file.read_text(encoding="utf-8"))

    def test_after_a_restore_the_lost_keys_are_named(self):
        self.rows = {NAME: 3}
        for keys, warned in (((KEY,), False), ((OTHER, KEY), False), ((OTHER,), True), ((), True)):
            with self.subTest(keys):
                self.put(*keys)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    maintenance.warn_of_lost_keys()
                self.assertEqual(warned, "WARNING" in out.getvalue() and NAME in out.getvalue())


class FreshInstallationTest(unittest.TestCase):

    def test_only_docker_can_say_that_there_is_no_database(self):
        volume = f"{maintenance.PROJECT}_platform-pg-data"
        for status, listed, fresh in ((0, "", True), (0, volume + "\n", False), (0, volume + "-old\n", True), (1, "", False)):
            with self.subTest(listed), mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], status, listed, "")):
                self.assertEqual(fresh, maintenance.core_was_never_made())


if __name__ == "__main__":
    unittest.main()
