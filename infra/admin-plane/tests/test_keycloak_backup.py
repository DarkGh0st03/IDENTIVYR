"""keycloak_backup.py without a database: what it refuses, what it says, and when it sends COMMIT."""

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import keycloak_backup  # noqa: E402
from maintenance import REPOSITORY, Failure  # noqa: E402

PERSON = {"id": "1", "enabled": True, "password": "a", "factors": ["f"], "actions": ["TERMS"], "roles": ["approver"]}


class ManifestTest(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.where = pathlib.Path(directory.name)
        (self.where / keycloak_backup.DUMP).write_bytes(b"dump")
        self.manifest = {"format": 1, "kind": "identivyr-keycloak", "takenAt": "now", "keycloakVersion": "1.2.3", "schemaChanges": 5,
                         "sha256": hashlib.sha256(b"dump").hexdigest(),
                         "tables": {"user_entity": {"rows": 1, "hash": "-7"}, "offline_user_session": {"rows": 0, "hash": "0"}}}

    def read(self):
        (self.where / "manifest.json").write_text(json.dumps(self.manifest))
        return keycloak_backup.checked_manifest(self.where)

    def test_a_whole_copy_is_accepted(self):
        self.assertEqual(self.manifest, self.read())

    def test_every_missing_field_is_refused(self):
        for field in list(self.manifest):
            with self.subTest(field):
                value = self.manifest.pop(field)
                self.assertRaises(Failure, self.read)
                self.manifest[field] = value

    def test_a_table_entry_that_would_become_sql_is_refused(self):
        for tables in ({"x\"; DROP TABLE y": {"rows": 0, "hash": "0"}}, {"x": {"rows": "0", "hash": "0"}}, {"x": {"rows": 0, "hash": "0'"}},
                       {"x": {"rows": 0, "hash": "0\n"}}, {"x\n": {"rows": 0, "hash": "0"}}, {"x": None}):
            with self.subTest(tables):
                self.manifest["tables"] = {"user_entity": {"rows": 1, "hash": "1"}, **tables}
                self.assertRaisesRegex(Failure, "incomplete", self.read)

    def test_another_file_is_refused(self):
        (self.where / keycloak_backup.DUMP).write_bytes(b"dum")
        self.assertRaisesRegex(Failure, "not the file", self.read)

    def test_a_copy_with_sessions_is_refused(self):
        self.manifest["tables"]["offline_user_session"]["rows"] = 1
        self.assertRaisesRegex(Failure, "holds sessions", self.read)


class GoesBackTest(unittest.TestCase):

    def test_nothing_changed(self):
        self.assertEqual([], keycloak_backup.goes_back({"p": PERSON}, {"p": dict(PERSON)}))

    def test_each_change_is_said_once(self):
        for before, text in (({"enabled": False}, "ENABLED again"), ({"password": "b"}, "password is the older one"), ({"factors": []}, "second factor"),
                             ({"roles": []}, "these roles again: approver"), ({"roles": ["approver", "x"]}, "no longer has these roles: x"),
                             ({"actions": ["TERMS", "UPDATE_PASSWORD"]}, "no longer has to do at the next sign-in: UPDATE_PASSWORD"),
                             ({"actions": []}, "has to do again at the next sign-in: TERMS"), ({"id": "2"}, "identifier 1 again, not 2")):
            with self.subTest(text):
                said = keycloak_backup.goes_back({"p": {**PERSON, **before}}, {"p": PERSON})
                self.assertEqual(1, len(said))
                self.assertIn(text, said[0])

    def test_accounts_that_appear_and_disappear(self):
        self.assertEqual(["new: no longer exists, it was created after the backup", "old: exists again"],
                         keycloak_backup.goes_back({"new": PERSON}, {"old": PERSON}))


class ReplaceTest(unittest.TestCase):
    """With a program in the place of psql, that keeps what it is sent."""

    def replace(self, program):
        with tempfile.TemporaryDirectory() as directory:
            where, got = pathlib.Path(directory), pathlib.Path(directory) / "got"
            (where / keycloak_backup.DUMP).write_bytes(b"dump")
            with mock.patch.object(keycloak_backup.KEYCLOAK, "run", return_value=b"SELECT 'the dump';\n"), \
                    mock.patch.object(keycloak_backup.KEYCLOAK, "command", return_value=[sys.executable, "-c", program, str(got)]):
                try:
                    keycloak_backup.replace(where, {"tables": {"user_entity": {"rows": 1, "hash": "1"}}})
                    return got.read_text(), None
                except Failure as e:
                    return got.read_text() if got.exists() else "", str(e)

    ANSWERS = """
import sys
with open(sys.argv[1], "w") as got:
    for line in sys.stdin:
        got.write(line)
        if "'compared'" in line:
            {}
"""

    def test_commit_is_the_answer_to_the_comparison(self):
        sent, failure = self.replace(self.ANSWERS.format("print('compared', flush=True)"))
        self.assertIsNone(failure)
        self.assertTrue(sent.startswith("BEGIN;\n"))
        self.assertTrue(sent.endswith("SELECT 'compared';\nCOMMIT;\n"))
        self.assertEqual(1, sent.count("COMMIT"))

    def test_without_the_answer_there_is_no_commit(self):
        sent, failure = self.replace(self.ANSWERS.format("print('something else', flush=True)"))
        self.assertIn("nothing was replaced", failure)
        self.assertNotIn("COMMIT", sent)

    def test_the_reason_is_told(self):
        _, failure = self.replace("import sys; print('ERROR: the reason', file=sys.stderr); sys.exit(3)")
        self.assertIn("nothing was replaced: ERROR: the reason", failure)

    def test_an_end_at_commit_is_not_called_nothing(self):
        _, failure = self.replace(self.ANSWERS.format("print('compared', flush=True); sys.exit(2)"))
        self.assertIn("ended at COMMIT", failure)


class CommandTest(unittest.TestCase):

    def test_a_directory_in_the_repository_is_refused(self):
        self.assertRaisesRegex(Failure, "does not belong", keycloak_backup.backup, REPOSITORY / "copies")
        self.assertFalse((REPOSITORY / "copies").exists())

    def test_restore_without_a_copy_ends_with_one_line(self):
        result = subprocess.run([sys.executable, keycloak_backup.__file__, "restore", "/nowhere"], capture_output=True, text=True)
        self.assertEqual(1, result.returncode)
        self.assertEqual(1, len(result.stderr.splitlines()))


if __name__ == "__main__":
    unittest.main()
