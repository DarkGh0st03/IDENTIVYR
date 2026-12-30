"""The catalogue, the scenarios, the faults and the report must say the same."""

import os
import re
import unittest
from collections import Counter
from pathlib import Path

# The modules of verification.sh take the lab from the environment when they are imported.
for name, value in {"GATE_SOURCE": str(Path(__file__).resolve().parents[3]), "GATE_V_WORK": "none", "GATE_V_PLATFORM_DB": "none", "GATE_V_APPROVAL_DB": "none"}.items():
    os.environ.setdefault(name, value)

from gate import authority, authority_faults, executor_faults, identity, keycloak, verification, verification_faults  # noqa: E402
from gate.doubles import verifier  # noqa: E402
from gate.negative import DETECTED_BY  # noqa: E402
from gate.run import CASES, SCENARIOS  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
# What verification.sh runs on the product: "-b" is a variant, C05 is not a case.
VERIFICATION = ({c for c in verification.ALL if "-" not in c} - {"C05"}) | {"C01", "C02", "C03", "C04", "C06", "C07", "C08", "C09", "C10", "C11", "C13", "L01", "L02", "L03", "L04", "L05", "L06", "L07", "S03"}
REPORT = HERE.parents[1] / "docs" / "security" / "remediation-tests.md"


def faults_of_the_double() -> set[str]:
    # The double is a program: importing it would start it.
    source = (HERE / "gate/doubles/executor.py").read_text()
    return set(re.findall(r'^    "([a-z0-9-]+)": "', source.split("FAULTS = {")[1].split("\n}")[0], re.M))


class Catalogue(unittest.TestCase):

    def test_fields(self):
        for case in CASES.values():
            with self.subTest(case["id"]):
                self.assertIn(case["status"], ("ready", "waiting", "not-executable"))
                self.assertTrue(case["expected"])
                self.assertTrue(set(case["invariants"]) <= {1, 2, 3, 4, 5})
                self.assertIn(case["basis"], ("contract", "contract-announced", "threat-model", "plan"))

    def test_every_ready_case_has_a_scenario(self):
        ready = {i for i, c in CASES.items() if c["status"] == "ready" and not i.startswith("B")}
        self.assertEqual(ready, {c for c in (*SCENARIOS, *authority.ORDER, *keycloak.ORDER, *identity.ORDER, *VERIFICATION) if not c.startswith("B")})
        self.assertTrue(all(hasattr(keycloak.KeycloakCases, c) for c in keycloak.ORDER))
        self.assertTrue(all(hasattr(authority.Cases, c) for c in authority.ORDER))
        self.assertTrue(authority.HONEST <= set(SCENARIOS))

    def test_every_fault_has_a_case(self):
        self.assertEqual(set(DETECTED_BY), faults_of_the_double() | set(verifier.FAULTS))
        self.assertTrue({c.split("/")[0] for cases in DETECTED_BY.values() for c in cases} <= set(SCENARIOS))

    def test_the_real_executor_has_the_faults_of_its_double(self):
        real = executor_faults.FAULTS
        self.assertEqual(faults_of_the_double() - set(real), set(executor_faults.NOT_HERE))
        self.assertTrue({c.split("/")[0] for _, cases, _ in real.values() for c in cases} <= set(SCENARIOS))
        self.assertTrue(set(executor_faults.DATABASE) <= set(real))

    def test_every_case_of_the_authority_has_a_fault(self):
        faults = {**authority_faults.FAULTS, **authority_faults.SETTINGS}
        self.assertEqual({c for _, cases, _ in faults.values() for c in cases}, set(authority.ORDER))

    def test_every_case_of_the_verification_has_a_fault(self):
        seen = {c for _, cases, _ in verification_faults.ALL.values() for c in cases}
        self.assertEqual({c for c in VERIFICATION if c[0] in "VE"} | {"C06", "C11", "C13", "L07"}, seen)

    def test_every_security_test_of_the_mandate_has_a_case(self):
        named = {st for c in CASES.values() for st in c["st"]}
        self.assertEqual({f"ST{n:02d}" for n in (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 17, 18, 19, 20, 24, 28, 30)} - named, set())

    def test_report_counts(self):
        counts = Counter(c["status"] for c in CASES.values())
        self.assertIn(f"{len(CASES)} cases: {counts['ready']} ready, {counts['waiting']} waiting, {counts['not-executable']} not executable",
                      REPORT.read_text())


if __name__ == "__main__":
    unittest.main()
