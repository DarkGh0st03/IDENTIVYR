"""The core listens on the gateway of a target's network, so a network created again needs a new address.

Beside other labs the new network can have another subnet, and the core then cannot bind to the old one.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import re
import unittest
from pathlib import Path

INFRA = Path(__file__).resolve().parents[2]
SCRIPT = (INFRA / "admin-plane" / "admin-plane.sh").read_text(encoding="utf-8")


class IngestAddressTest(unittest.TestCase):

    def test_the_address_is_read_again_after_a_target_is_reprovisioned(self):
        steps = re.findall(r'^\s*("\$\w+_LAB" reprovision|INGEST_ADDRESS="\$\(ingest_bind |start_core$)', SCRIPT, re.M)
        reprovisions = [i for i, step in enumerate(steps) if "reprovision" in step]
        self.assertTrue(reprovisions, "no reprovisioning found: this test looks for the wrong text")
        for i in reprovisions:
            self.assertTrue(steps[i + 1].startswith("INGEST_ADDRESS="), "the core starts on the address of the removed network")

    def test_no_other_lab_command_removes_a_network_and_goes_on(self):
        """A new one must be added to the test above."""
        for lab in ("active-directory-lab/ad-lab.sh", "postgresql-lab/postgresql-lab.sh", "kubernetes-lab/kubernetes-lab.sh"):
            text = (INFRA / lab).read_text(encoding="utf-8")
            functions = re.findall(r"^(cmd_\w+)\(\) \{\n(.*?)^\}\n", text, re.M | re.S)
            removing = {name for name, body in functions if re.search(r"compose down|network rm", body)}
            self.assertLessEqual(removing, {"cmd_teardown", "cmd_reprovision"}, lab)
            self.assertIn("cmd_teardown", removing, lab)


if __name__ == "__main__":
    unittest.main()
