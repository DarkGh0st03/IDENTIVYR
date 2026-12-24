"""Unit tests of the synthetic organization generator (M0.3; OR-006, DR-001).

Run: python3 -m unittest discover -s tools/synthetic-org/tests -v
"""

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent
sys.path.insert(0, str(TOOL))
import synthetic_org as so  # noqa: E402
import kubernetes_fixtures as kf  # noqa: E402
import governance_fixtures as gf  # noqa: E402
import postgresql_fixtures as pf  # noqa: E402
import ad_fixtures as af  # noqa: E402


def small(seed=42, **sizes):
    return so.generate(so.Config.of("small", seed, **sizes))


class DeterminismTest(unittest.TestCase):

    def test_same_seed_gives_byte_identical_output(self):
        a, ga = small()
        b, gb = small()
        self.assertEqual(so.canonical_bytes(a), so.canonical_bytes(b))
        self.assertEqual(so.canonical_bytes(ga), so.canonical_bytes(gb))

    def test_known_digest_of_the_small_profile(self):
        # Pins the output across platforms and Python versions. Update deliberately, with a
        # generator version change, if the generation logic changes.
        organization, _ = small()
        digest = hashlib.sha256(so.canonical_bytes(organization)).hexdigest()
        self.assertEqual(KNOWN_SMALL_SEED_42, digest)

    def test_different_seeds_give_different_organizations(self):
        a, _ = small(seed=1)
        b, _ = small(seed=2)
        self.assertNotEqual(so.canonical_bytes(a), so.canonical_bytes(b))
        self.assertNotEqual(a["hr_records"][0]["id"], b["hr_records"][0]["id"])

    def test_ids_are_stable_when_other_sizes_change(self):
        base, _ = small()
        more, _ = small(accounts=600, resources=700, relationships=6000)
        self.assertEqual([p["id"] for p in base["hr_records"]], [p["id"] for p in more["hr_records"]])
        self.assertEqual([p["display_name"] for p in base["hr_records"]], [p["display_name"] for p in more["hr_records"]])
        self.assertEqual([n["id"] for n in base["non_human_identities"]], [n["id"] for n in more["non_human_identities"]])

    def test_ids_are_uuids_and_unique(self):
        organization, _ = small()
        ids = [item["id"] for section in ("hr_records", "accounts", "groups", "non_human_identities", "resources",
                                          "memberships", "grants") for item in organization[section]]
        self.assertEqual(len(ids), len(set(ids)))
        for value in ids[:50]:
            self.assertRegex(value, r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


class IntegrityTest(unittest.TestCase):

    def test_small_profile_matches_its_sizes_and_is_consistent(self):
        organization, truth = small()
        self.assertEqual([], so.check_integrity(organization, truth))
        self.assertEqual(100, len(organization["hr_records"]))
        self.assertEqual(100, len(organization["non_human_identities"]))
        self.assertEqual(500, len(organization["accounts"]))
        self.assertEqual(500, len(organization["resources"]))
        self.assertEqual(5000, len(organization["memberships"]) + len(organization["grants"]))
        self.assertEqual(["Human Resources", "Finance", "IT Operations", "Engineering", "Security", "Audit and Compliance"],
                         [d["name"] for d in organization["organization"]["departments"]])

    def test_configurable_sizes(self):
        organization, truth = so.generate(so.Config.of("small", 7, humans=40, nhi=20, accounts=120, resources=60,
                                                       relationships=600, groups=20))
        self.assertEqual([], so.check_integrity(organization, truth))
        self.assertEqual(40, len(organization["hr_records"]))
        self.assertEqual(600, len(organization["memberships"]) + len(organization["grants"]))

    def test_manager_hierarchy_is_acyclic_and_within_the_department(self):
        organization, _ = small()
        people = {p["employee_number"]: p for p in organization["hr_records"]}
        for p in people.values():
            seen = set()
            current = p
            while current["manager_employee_number"]:
                self.assertNotIn(current["employee_number"], seen)
                seen.add(current["employee_number"])
                manager = people[current["manager_employee_number"]]
                self.assertEqual(current["department_id"], manager["department_id"])
                current = manager

    def test_integrity_check_detects_broken_references(self):
        organization, truth = small()
        organization["memberships"][0]["group_id"] = "00000000-0000-0000-0000-000000000000"
        organization["hr_records"][3]["manager_employee_number"] = "E999999"
        problems = so.check_integrity(organization, truth)
        self.assertTrue(any("membership" in p for p in problems))
        self.assertTrue(any("unknown manager" in p for p in problems))


class GroundTruthTest(unittest.TestCase):
    """Each seeded finding, recomputed from the source fixtures alone, equals the ground truth."""

    @classmethod
    def setUpClass(cls):
        cls.org, cls.truth = small()
        cls.scenarios = {s["kind"]: set(s["entity_ids"]) for s in cls.truth["scenarios"]}
        cls.ref = dt.datetime.fromisoformat(so.DEFAULT_REFERENCE_DATE + "T00:00:00+00:00")
        cls.owners = {o["account_id"]: o["owner"] for o in cls.truth["account_owners"]}
        cls.people = {p["id"]: p for p in cls.org["hr_records"]}

    def test_every_scenario_is_seeded(self):
        for kind, entities in self.scenarios.items():
            self.assertEqual(3, len(entities), kind)

    def test_terminated_employees_with_enabled_accounts(self):
        found = {a["id"] for a in self.org["accounts"] if a["enabled"] and self.owners[a["id"]]
                 and self.owners[a["id"]]["kind"] == "human"
                 and self.people[self.owners[a["id"]]["hr_record_id"]]["employment_status"] == "terminated"}
        self.assertEqual(self.scenarios["terminated-employee-active-account"], found)

    def test_orphan_accounts(self):
        found = {a["id"] for a in self.org["accounts"] if self.owners[a["id"]] is None}
        self.assertEqual(self.scenarios["orphan-account"], found)

    def test_dormant_accounts(self):
        limit = self.ref - dt.timedelta(days=so.DORMANT_DAYS)
        found = {a["id"] for a in self.org["accounts"] if a["enabled"] and a["account_type"] == "user"
                 and a["last_login_at"] and dt.datetime.fromisoformat(a["last_login_at"].replace("Z", "+00:00")) < limit}
        self.assertEqual(self.scenarios["dormant-account"], found)

    def test_nhi_findings(self):
        numbers = {p["employee_number"]: p for p in self.org["hr_records"]}
        nhis = self.org["non_human_identities"]
        self.assertEqual(self.scenarios["nhi-without-owner"], {n["id"] for n in nhis if n["owner_employee_number"] is None})
        self.assertEqual(self.scenarios["nhi-owner-terminated"],
                         {n["id"] for n in nhis if n["owner_employee_number"]
                          and numbers[n["owner_employee_number"]]["employment_status"] == "terminated"})
        limit = self.ref - dt.timedelta(days=so.ROTATION_DAYS)
        self.assertEqual(self.scenarios["stale-nhi-credential"],
                         {n["id"] for n in nhis if dt.datetime.fromisoformat(
                             n["credential"]["last_rotated_at"].replace("Z", "+00:00")) < limit})

    def test_sod_conflicts(self):
        resources = {r["id"]: r for r in self.org["resources"]}
        group_grants, account_grants = {}, {}
        for g in self.org["grants"]:
            target = group_grants if g["subject_type"] == "group" else account_grants
            target.setdefault(g["subject_id"], set()).add(resources[g["resource_id"]]["native_id"])
        held = {}
        for m in self.org["memberships"]:
            owner = self.owners[m["account_id"]]
            if owner and owner["kind"] == "human":
                held.setdefault(owner["hr_record_id"], set()).update(group_grants.get(m["group_id"], set()))
        for account, natives in account_grants.items():
            owner = self.owners[account]
            if owner and owner["kind"] == "human":
                held.setdefault(owner["hr_record_id"], set()).update(natives)
        conflicting = {f"finance-api:{p}" for p in so.SOD_PERMISSIONS}
        found = {person for person, natives in held.items() if conflicting <= natives}
        self.assertEqual(self.scenarios["sod-conflict"], found)


class PrivacyTest(unittest.TestCase):
    """No real personal information, no credentials, no secret material (OR-006, SR-027)."""

    def test_only_reserved_domains_and_no_sensitive_fields(self):
        organization, truth = small()
        text = so.canonical_bytes(organization).decode() + so.canonical_bytes(truth).decode()
        for email in re.findall(r"[\w.+-]+@[\w.-]+", text):
            self.assertTrue(email.endswith("@" + so.DOMAIN), email)
        keys = set(re.findall(r'"([a-z_]+)":', text))
        for forbidden in ("password", "secret", "token", "ssn", "phone", "address", "birth", "iban", "salary", "private_key"):
            self.assertFalse([k for k in keys if forbidden in k], forbidden)
        self.assertNotRegex(text, r"-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.")
        self.assertTrue(organization["metadata"]["fictional"])

    def test_credentials_are_metadata_only(self):
        organization, _ = small()
        for nhi in organization["non_human_identities"]:
            self.assertEqual({"type", "storage_ref", "created_at", "last_rotated_at", "rotation_policy_days"},
                             set(nhi["credential"]))

    def test_source_fixtures_do_not_resolve_account_owners(self):
        # Correlation is discovery's job (M1): accounts carry source attributes, never an owner link.
        organization, truth = small()
        for account in organization["accounts"]:
            self.assertNotIn("owner", account)
            self.assertFalse(set(account["attributes"]) - {"email", "employee_number"})
        without_hint = [a for a in organization["accounts"] if a["account_type"] == "user" and not a["attributes"]]
        self.assertTrue(without_hint, "some accounts carry no correlation attribute at all")
        self.assertIn("Evaluation only", truth["usage"])


class ConfigurationTest(unittest.TestCase):

    def test_invalid_configurations_are_rejected(self):
        cases = [
            ({"profile": "huge", "seed": 1}, "unknown profile"),
            ({"profile": "small", "seed": -1}, "seed"),
            ({"profile": "small", "seed": True}, "seed"),
            ({"profile": "small", "seed": "42"}, "seed"),
            ({"profile": "small", "seed": 1, "humans": 10}, "humans"),
            ({"profile": "small", "seed": 1, "humans": 0}, "humans"),
            ({"profile": "small", "seed": 1, "accounts": 250}, "accounts must be at least"),
            ({"profile": "small", "seed": 1, "relationships": 50}, "relationships"),
            ({"profile": "small", "seed": 1, "relationships": 10**6}, "relationships"),
            ({"profile": "small", "seed": 1, "groups": 3}, "groups"),
            ({"profile": "small", "seed": 1, "nhi": 2}, "nhi"),
            ({"profile": "small", "seed": 1, "colours": 3}, "unknown size"),
            ({"profile": "small", "seed": 1, "reference_date": "yesterday"}, "reference date"),
        ]
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(so.ConfigurationError) as raised:
                    so.Config.of(**kwargs)
                self.assertIn(message, str(raised.exception))


class FilesAndCliTest(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-synthetic-"))

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL / "generate.py"), *args], capture_output=True, text=True)

    def test_generate_validate_and_reproduce(self):
        out = self.dir / "a"
        result = self.run_cli("generate", "--seed", "42", "--output", str(out))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(0, self.run_cli("validate", str(out)).returncode)
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(so.MANIFEST_SCHEMA, manifest["schema"])
        # Regenerating from the manifest's metadata reproduces the dataset exactly.
        again = so.write(so.config_from_metadata(manifest["metadata"]), self.dir / "b")
        self.assertEqual(manifest["dataset_id"], again["dataset_id"])
        for name in ("organization.json", "ground-truth.json", "manifest.json"):
            self.assertEqual((out / name).read_bytes(), (self.dir / "b" / name).read_bytes(), name)

    def test_validation_detects_modified_files(self):
        out = self.dir / "a"
        self.run_cli("generate", "--seed", "3", "--output", str(out))
        data = (out / "organization.json").read_bytes().replace(b'"enabled":true', b'"enabled":false', 1)
        (out / "organization.json").write_bytes(data)
        result = self.run_cli("validate", str(out))
        self.assertEqual(1, result.returncode)
        self.assertIn("SHA-256 differs", result.stderr)

    def test_refuses_to_overwrite_unrelated_or_existing_data(self):
        unrelated = self.dir / "unrelated"
        unrelated.mkdir()
        (unrelated / "notes.txt").write_text("keep me", encoding="utf-8")
        result = self.run_cli("generate", "--seed", "1", "--output", str(unrelated))
        self.assertEqual(2, result.returncode)
        self.assertEqual("keep me", (unrelated / "notes.txt").read_text(encoding="utf-8"))
        out = self.dir / "a"
        self.assertEqual(0, self.run_cli("generate", "--seed", "1", "--output", str(out)).returncode)
        self.assertEqual(2, self.run_cli("generate", "--seed", "2", "--output", str(out)).returncode)
        self.assertEqual(0, self.run_cli("generate", "--seed", "2", "--output", str(out), "--force").returncode)

    def test_invalid_configuration_exits_2_and_writes_nothing(self):
        out = self.dir / "bad"
        result = self.run_cli("generate", "--seed", "1", "--output", str(out), "--accounts", "10")
        self.assertEqual(2, result.returncode)
        self.assertIn("invalid configuration", result.stderr)
        self.assertFalse(out.exists())

    def test_seed_is_mandatory(self):
        self.assertEqual(2, self.run_cli("generate", "--output", str(self.dir / "x")).returncode)


class HrExportTest(unittest.TestCase):
    """HR source export for the M1.1 HR connector: CSV, minimal attributes, no ground truth, read-only."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-hr-export-"))
        self.dataset = self.dir / "org"
        so.write(so.Config.of("small", 42), self.dataset)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL / "generate.py"), *args], capture_output=True, text=True)

    def test_export_is_deterministic_and_read_only(self):
        first = so.export_hr(self.dataset, self.dir / "hr-a")
        second = so.export_hr(self.dataset, self.dir / "hr-b")
        self.assertEqual(first, second)
        for name in so.HR_FILES:
            path = self.dir / "hr-a" / name
            self.assertFalse(path.stat().st_mode & 0o222, f"{name} is writable")
            self.assertNotIn(b"\r\n", path.read_bytes())

    def test_tables_hold_every_employee_and_unit_with_minimal_attributes(self):
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        so.export_hr(self.dataset, self.dir / "hr")
        import csv
        with open(self.dir / "hr" / "employees.csv", encoding="utf-8", newline="") as f:
            employees = list(csv.DictReader(f))
        with open(self.dir / "hr" / "org_units.csv", encoding="utf-8", newline="") as f:
            units = list(csv.DictReader(f))
        self.assertEqual(len(organization["hr_records"]), len(employees))
        self.assertEqual(len(organization["organization"]["departments"]), len(units))
        self.assertEqual(list(so.EMPLOYEE_COLUMNS), list(employees[0].keys()))
        unit_ids = {u["org_unit_id"] for u in units}
        numbers = {e["employee_number"] for e in employees}
        for e in employees:
            self.assertIn(e["org_unit_id"], unit_ids)
            self.assertTrue(e["manager_employee_number"] == "" or e["manager_employee_number"] in numbers)
            self.assertIn(e["employment_status"], {"active", "terminated"})
        self.assertTrue(any(e["employment_status"] == "terminated" and e["termination_date"] for e in employees))

    def test_export_contains_no_ground_truth_internal_ids_or_contact_data(self):
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        ground_truth = (self.dataset / "ground-truth.json").read_text(encoding="utf-8")
        so.export_hr(self.dataset, self.dir / "hr")
        exported = "".join((self.dir / "hr" / n).read_text(encoding="utf-8") for n in so.HR_FILES)
        internal_ids = re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ground_truth)
        internal_ids += [p["id"] for p in organization["hr_records"]]
        internal_ids += [d["id"] for d in organization["organization"]["departments"]]
        self.assertTrue(internal_ids)
        for value in internal_ids:
            self.assertNotIn(value, exported)
        self.assertNotIn("@", exported)
        self.assertNotIn("given_name", exported)
        for word in ("owner", "scenario", "orphan", "dormant", "ground"):
            self.assertNotIn(word, exported.lower())

    def test_cli_refuses_to_overwrite_without_force_or_unrelated_files(self):
        out = self.dir / "hr"
        self.assertEqual(0, self.run_cli("export-hr", str(self.dataset), "--output", str(out)).returncode)
        self.assertEqual(2, self.run_cli("export-hr", str(self.dataset), "--output", str(out)).returncode)
        result = self.run_cli("export-hr", str(self.dataset), "--output", str(out), "--force")
        self.assertEqual(0, result.returncode, result.stderr)
        unrelated = self.dir / "unrelated"
        unrelated.mkdir()
        (unrelated / "notes.txt").write_text("keep me", encoding="utf-8")
        self.assertEqual(2, self.run_cli("export-hr", str(self.dataset), "--output", str(unrelated)).returncode)

    def test_cli_refuses_an_invalid_dataset(self):
        data = (self.dataset / "organization.json").read_bytes().replace(b'"active"', b'"activ"', 1)
        (self.dataset / "organization.json").write_bytes(data)
        result = self.run_cli("export-hr", str(self.dataset), "--output", str(self.dir / "hr"))
        self.assertEqual(2, result.returncode)
        self.assertFalse((self.dir / "hr").exists())


class KubernetesExportTest(unittest.TestCase):
    """Kubernetes RBAC fixtures for the M1.2 lab, and their evaluation manifest kept apart."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-k8s-export-"))
        self.dataset = self.dir / "org"
        so.write(so.Config.of("small", 42), self.dataset)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL / "generate.py"), *args], capture_output=True, text=True)

    def export(self, name="a", namespaces=4):
        kf.export_kubernetes(self.dataset, self.dir / name / "fixtures", self.dir / name / "evaluation", namespaces)
        fixtures = json.loads((self.dir / name / "fixtures" / kf.FIXTURES_FILE).read_bytes())
        evaluation = json.loads((self.dir / name / "evaluation" / kf.EVALUATION_FILE).read_bytes())
        return fixtures, evaluation

    def test_export_is_deterministic_and_bounded(self):
        a = kf.export_kubernetes(self.dataset, self.dir / "a" / "f", self.dir / "a" / "e")
        b = kf.export_kubernetes(self.dataset, self.dir / "b" / "f", self.dir / "b" / "e")
        self.assertEqual(sorted(a.values()), sorted(b.values()))
        fixtures, evaluation = self.export("c", namespaces=2)
        self.assertEqual(2, len(evaluation["namespaces"]))
        with self.assertRaises(so.ConfigurationError):
            kf.kubernetes_objects(json.loads((self.dataset / "organization.json").read_bytes()), kf.MAX_NAMESPACES + 1)

    def test_fixtures_and_evaluation_agree(self):
        fixtures, evaluation = self.export()
        items = fixtures["items"]
        kinds = {}
        for item in items:
            kinds.setdefault(item["kind"], []).append(item)
        covered = set(evaluation["namespaces"])
        self.assertEqual(covered, {n["metadata"]["name"] for n in kinds["Namespace"]} - {kf.OUTSIDE_NAMESPACE})
        self.assertTrue(all(n.startswith("idv-") for n in covered))
        in_scope = lambda kind: [i for i in kinds[kind] if i["metadata"].get("namespace") in covered]
        self.assertEqual(len(in_scope("ServiceAccount")), len(evaluation["service_accounts"]))
        self.assertEqual(len(in_scope("Role")), len(evaluation["roles"]))
        self.assertEqual(len(in_scope("RoleBinding")), len(evaluation["role_bindings"]))
        self.assertEqual(len(kinds["ClusterRole"]), len(evaluation["cluster_roles"]))
        rules = [r for role in evaluation["roles"] for r in role["rules"]]
        self.assertTrue(any(r["resource_names"] for r in rules), "a rule with resource names")
        self.assertTrue(any(any("/" in x for x in r["resources"]) for r in rules), "a rule with a sub-resource")
        self.assertTrue(any(r["verbs"] == ["*"] and r["resources"] == ["*"] for r in rules), "a wildcard rule")
        self.assertTrue(any("" in r["api_groups"] for r in rules), "the core API group")
        cluster_rules = [r for role in evaluation["cluster_roles"] for r in role["rules"]]
        self.assertTrue(any(r["non_resource_urls"] for r in cluster_rules), "a non-resource URL rule")
        self.assertTrue(any(c["aggregated"] for c in evaluation["cluster_roles"]))
        subjects = [s for b in evaluation["role_bindings"] + evaluation["cluster_role_bindings"] for s in b["subjects"]]
        self.assertEqual({"User", "Group", "ServiceAccount"}, {s["kind"] for s in subjects})
        self.assertTrue(any(s["kind"] == "ServiceAccount" and s["namespace"] == kf.OUTSIDE_NAMESPACE for s in subjects))
        refs = {(b["namespace"], b["role_ref"]["name"]) for b in evaluation["role_bindings"] if b["role_ref"]["kind"] == "Role"}
        roles = {(r["namespace"], r["name"]) for r in evaluation["roles"]}
        self.assertEqual(1, len(refs - roles), "exactly one dangling roleRef")

    def test_evaluation_is_kept_apart_and_fixtures_hold_no_ground_truth(self):
        with self.assertRaises(so.ConfigurationError):
            kf.export_kubernetes(self.dataset, self.dir / "same", self.dir / "same")
        fixtures, evaluation = self.export()
        text = json.dumps(fixtures)
        ground_truth = (self.dataset / "ground-truth.json").read_text(encoding="utf-8")
        for value in re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ground_truth):
            self.assertNotIn(value, text)
        for word in ("owner", "scenario", "orphan", "dormant", "ground", "evaluation"):
            self.assertNotIn(word, text.lower())
        secrets = [i for i in fixtures["items"] if i["kind"] == "Secret"]
        self.assertEqual(["idv-canary"], [s["metadata"]["name"] for s in secrets])
        self.assertEqual(evaluation["never_observed"]["values"], list(secrets[0]["stringData"].values()))

    def test_cli(self):
        args = ("export-kubernetes", str(self.dataset), "--output", str(self.dir / "f"), "--evaluation", str(self.dir / "e"))
        self.assertEqual(0, self.run_cli(*args).returncode)
        self.assertEqual(2, self.run_cli(*args).returncode)
        result = self.run_cli(*args, "--force")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(2, self.run_cli(*args, "--force", "--namespaces", "99").returncode)


class PostgresqlExportTest(unittest.TestCase):
    """PostgreSQL catalog fixtures for the M1.3 lab, and their evaluation manifest kept apart."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-pg-export-"))
        self.dataset = self.dir / "org"
        so.write(so.Config.of("small", 42), self.dataset)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL / "generate.py"), *args], capture_output=True, text=True)

    def export(self, name="a"):
        pf.export_postgresql(self.dataset, self.dir / name / "fixtures", self.dir / name / "evaluation")
        script = (self.dir / name / "fixtures" / pf.FIXTURES_FILE).read_text(encoding="utf-8")
        evaluation = json.loads((self.dir / name / "evaluation" / pf.EVALUATION_FILE).read_bytes())
        return script, evaluation

    def test_export_is_deterministic(self):
        a = pf.export_postgresql(self.dataset, self.dir / "a" / "f", self.dir / "a" / "e")
        b = pf.export_postgresql(self.dataset, self.dir / "b" / "f", self.dir / "b" / "e")
        self.assertEqual(sorted(a.values()), sorted(b.values()))

    def test_dataset_roles_tables_and_grants_are_represented(self):
        script, evaluation = self.export()
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        system = next(s["id"] for s in organization["source_systems"] if s["key"] == pf.SOURCE_KEY)
        logins = {a["login"] for a in organization["accounts"] if a["source_system_id"] == system}
        tables = {r["name"] for r in organization["resources"] if r["source_system_id"] == system and r["resource_type"] == "table"}
        roles = {r["name"] for r in evaluation["roles"]}
        self.assertTrue(logins <= roles)
        self.assertEqual(tables, {r["name"] for r in evaluation["relations"] if r["schema"] == "payments"})
        for login in logins:
            self.assertIn(f'CREATE ROLE "{login}" ', script)
        granted = [e for e in evaluation["acl"] if e["schema"] == "payments" and e["grantee"] != pf.OWNER]
        self.assertTrue(granted)
        self.assertGreater(evaluation["dataset_grants_not_representable"], 0)
        for e in granted:
            self.assertTrue(set(e["privileges"]) <= {"DELETE", "INSERT", "REFERENCES", "SELECT", "TRIGGER", "UPDATE"})

    def test_catalog_cases_are_present(self):
        _, evaluation = self.export()
        roles = {r["name"]: r for r in evaluation["roles"]}
        self.assertTrue(any(r["superuser"] for r in roles.values()))
        self.assertTrue(any(r["bypass_rls"] for r in roles.values()))
        self.assertTrue(any(not r["inherit"] for r in roles.values()))
        self.assertNotIn(pf.DISCOVERY_ROLE, roles, "the discovery identity is created by the lab, not by the fixtures")
        m = evaluation["memberships"]
        self.assertTrue(any(x["admin_option"] for x in m))
        self.assertTrue(any(not x["inherit_option"] and x["set_option"] for x in m))
        self.assertTrue(any(not x["inherit_option"] and not x["set_option"] for x in m))
        self.assertTrue(any(x["grantor"] != "postgres" for x in m))
        nested = {(x["member"], x["role"]) for x in m if x["member"] in roles and not roles[x["member"]]["can_login"]}
        self.assertTrue(nested, "a group role that is a member of another role")
        states = {r["acl_state"] for r in evaluation["relations"]}
        self.assertEqual({"default", "empty", "explicit"}, states)
        kinds = {r["kind"] for r in evaluation["relations"]}
        self.assertTrue({"table", "view", "sequence", "materialized-view", "partitioned-table"} <= kinds)
        acl = evaluation["acl"]
        self.assertTrue(any(e["grantee"] == "PUBLIC" for e in acl))
        self.assertTrue(any(e["column"] for e in acl))
        self.assertTrue(any(e["grantable"] for e in acl))
        self.assertTrue(any(e["grantor"] not in (pf.OWNER, pf.ANALYTICS_OWNER) for e in acl), "a grant by a non-owner")
        self.assertEqual({"select", "update", "insert"}, {p["command"] for p in evaluation["policies"]})
        self.assertTrue(any(not p["permissive"] for p in evaluation["policies"]))
        self.assertTrue(any(not p["roles"] for p in evaluation["policies"]))
        self.assertEqual({"ledger", None}, {d["schema"] for d in evaluation["default_acls"]})
        self.assertEqual(sorted(evaluation["databases"]), sorted(pf.DATABASES))
        self.assertNotIn(pf.OUTSIDE_DATABASE, evaluation["databases"])

    def test_evaluation_is_kept_apart_and_canaries_are_only_in_data_code_and_expressions(self):
        with self.assertRaises(so.ConfigurationError):
            pf.export_postgresql(self.dataset, self.dir / "same", self.dir / "same")
        script, evaluation = self.export()
        ground_truth = (self.dataset / "ground-truth.json").read_text(encoding="utf-8")
        for value in re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ground_truth):
            self.assertNotIn(value, script)
        for word in ("scenario", "orphan", "dormant", "ground", "evaluation", "password"):
            self.assertNotIn(word, script.lower())
        canaries = evaluation["never_observed"]["values"]
        self.assertEqual(3, len(canaries))
        for canary in canaries:
            for line in (l for l in script.splitlines() if canary in l):
                self.assertRegex(line, r"^(INSERT INTO|CREATE FUNCTION|CREATE POLICY)")

    def test_identifiers_are_quoted_and_checked(self):
        self.assertEqual('"backup-database-1"', pf.quote("backup-database-1"))
        for bad in ('x"; DROP ROLE postgres; --', "Upper", "", "a" * 64):
            with self.assertRaises(so.ConfigurationError):
                pf.quote(bad)
        self.assertEqual("'it''s'", pf.literal("it's"))

    def test_cli(self):
        args = ("export-postgresql", str(self.dataset), "--output", str(self.dir / "f"), "--evaluation", str(self.dir / "e"))
        self.assertEqual(0, self.run_cli(*args).returncode)
        self.assertEqual(2, self.run_cli(*args).returncode)
        result = self.run_cli(*args, "--force")
        self.assertEqual(0, result.returncode, result.stderr)


KNOWN_SMALL_SEED_42 = "23bfe5584291641615ba6020488313eaca66a4fe06fa6e0a625be51e233c5cee"

class ActiveDirectoryExportTest(unittest.TestCase):
    """Active Directory fixtures (LDIF) for the M1.3 lab, and their evaluation manifest kept apart."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="idv-ad-export-"))
        self.dataset = self.dir / "org"
        so.write(so.Config.of("small", 42), self.dataset)

    def export(self, name="a"):
        af.export_active_directory(self.dataset, self.dir / name / "fixtures", self.dir / name / "evaluation")
        ldif = (self.dir / name / "fixtures" / af.FIXTURES_FILE).read_text(encoding="utf-8")
        evaluation = json.loads((self.dir / name / "evaluation" / af.EVALUATION_FILE).read_bytes())
        return ldif, evaluation

    def test_export_is_deterministic_and_kept_apart(self):
        a = af.export_active_directory(self.dataset, self.dir / "a" / "f", self.dir / "a" / "e")
        b = af.export_active_directory(self.dataset, self.dir / "b" / "f", self.dir / "b" / "e")
        self.assertEqual(sorted(a.values()), sorted(b.values()))
        with self.assertRaises(so.ConfigurationError):
            af.export_active_directory(self.dataset, self.dir / "c", self.dir / "c")

    def test_dataset_accounts_groups_and_memberships_are_represented(self):
        ldif, evaluation = self.export()
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        system = next(s["id"] for s in organization["source_systems"] if s["key"] == "ad")
        accounts = {a["login"]: a for a in organization["accounts"] if a["source_system_id"] == system}
        groups = {g["name"] for g in organization["groups"] if g["source_system_id"] == system}
        objects = evaluation["objects"]
        for login, a in accounts.items():
            self.assertEqual("ad.user", objects[login]["type"])
            self.assertEqual(not a["enabled"], objects[login]["disabled"])
            self.assertEqual(a["attributes"].get("employee_number"), objects[login]["employee_id"])
        self.assertTrue(groups <= set(evaluation["members"]))
        self.assertTrue(any(o["employee_id"] is None for o in objects.values() if o["type"] == "ad.user"), "an orphan account")
        self.assertGreater(evaluation["counts"]["dataset_memberships_not_representable"], 0)
        self.assertNotIn("unicodePwd", ldif, "fixture accounts have no password")
        self.assertNotIn("svc-idv-discovery", ldif, "the discovery identity is created by the lab, not by the fixtures")

    def test_directory_cases_are_present(self):
        ldif, evaluation = self.export()
        objects, members = evaluation["objects"], evaluation["members"]
        types = {o["type"] for o in objects.values()}
        self.assertEqual({"ad.user", "ad.computer", "ad.group"}, types)
        self.assertTrue(any(o["type"] == "ad.computer" and o["disabled"] for o in objects.values()))
        self.assertTrue(any(o.get("has_spn") for o in objects.values()), "a service account with an SPN")
        scopes = {(o["group_scope"], o["security_enabled"]) for o in objects.values() if o["type"] == "ad.group"}
        self.assertTrue({("global", True), ("universal", True), ("universal", False), ("domain-local", True)} <= scopes)
        self.assertEqual([], members["grp-orphan-empty"])
        nested = [g for g, m in members.items() if any(objects.get(x, {}).get("type") == "ad.group" for x in m)]
        self.assertGreaterEqual(len(nested), 2, "nested groups, two levels")
        self.assertGreater(len(members["grp-all-staff"]), 80, "a group read in several range windows")
        self.assertEqual(["ext-auditor"], evaluation["never_observed"])
        self.assertIn("ext-auditor", members["grp-external-audit"])
        change = evaluation["primary_group_change"]
        self.assertEqual(change["group"], objects[change["account"]]["primary_group"])
        self.assertNotIn(change["account"], members[change["group"]], "the primary group is not a member value")
        # Every DN a member value names is added before the group that names it.
        position = {line[4:]: i for i, line in enumerate(ldif.splitlines()) if line.startswith("dn: ")}
        for i, line in enumerate(ldif.splitlines()):
            if line.startswith("member: "):
                self.assertLess(position[line[8:]], i, line)

    def test_identity_cases_are_seeded_with_their_expected_outcomes(self):
        # M1.4c (ADR-043): the matrix's directory cases, their expected outcomes and their owners by construction.
        ldif, evaluation = self.export()
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        hr = {p["employee_number"]: p for p in organization["hr_records"]}
        objects = evaluation["objects"]
        cases = evaluation["identity_cases"]
        by_case = {}
        for c in cases:
            by_case.setdefault(c["case"], []).append(c)
            self.assertIn(c["sam"], objects, c)
            self.assertIn(c["expected_outcome"], {"CONFIRMED", "AMBIGUOUS", "UNRESOLVED"})
            if c["true_owner_employee_number"] is not None:
                self.assertIn(c["true_owner_employee_number"], hr, c)
        self.assertEqual({"C-04", "C-04B", "C-05", "C-08", "C-18"}, set(by_case))
        # C-04 and C-04B: the same evidence (two claimants of one number); only the owner differs.
        c04 = {c["sam"]: c for c in by_case["C-04"]}
        c04b = {c["sam"]: c for c in by_case["C-04B"]}
        self.assertEqual(objects["idv-c04-admin"]["employee_id"], c04["idv-c04-admin"]["true_owner_employee_number"])
        self.assertIsNone(c04b["idv-c04b-dup"]["true_owner_employee_number"])
        for group in (c04, c04b):
            numbers = {objects[s]["employee_id"] for s in group}
            self.assertEqual(1, len(numbers), "both claim one number")
            self.assertTrue(all(c["seeded_ambiguity"] and c["expected_outcome"] == "AMBIGUOUS" for c in group.values()))
        # C-05: the two attributes differ, and both name HR records.
        disagree = objects["idv-c05-disagree"]
        self.assertNotEqual(disagree["employee_id"], disagree["employee_number"])
        self.assertTrue({disagree["employee_id"], disagree["employee_number"]} <= set(hr))
        self.assertIn(f"employeeNumber: {disagree['employee_number']}", ldif)
        # C-08: the number is in no HR record. C-18: the only claimant of its number, with an SPN.
        self.assertNotIn(objects["idv-c08-unknown"]["employee_id"], hr)
        spn = objects["idv-c18-spn"]
        self.assertTrue(spn["has_spn"])
        claimants = [s for s, o in objects.items() if o["type"] == "ad.user"
                     and spn["employee_id"] in {o.get("employee_id"), o.get("employee_number")}]
        self.assertEqual(["idv-c18-spn"], claimants)
        # No fixture name is a correlation input: the owners appear in the evaluation manifest only.
        self.assertNotIn("true_owner", ldif)

    def test_the_adversarial_spoof_is_kept_apart_from_the_baseline(self):
        # C-61: a unique spoof in its own LDIF and its own manifest section, never in the baseline.
        ldif, evaluation = self.export()
        adversarial_ldif = (self.dir / "a" / "fixtures" / af.ADVERSARIAL_FILE).read_text(encoding="utf-8")
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        hr = {p["employee_number"]: p for p in organization["hr_records"]}
        section = evaluation["adversarial"]
        self.assertEqual(["idv-adv-spoof"], list(section["objects"]))
        self.assertNotIn("idv-adv-spoof", evaluation["objects"])
        self.assertNotIn("idv-adv-spoof", ldif)
        self.assertIn("sAMAccountName: idv-adv-spoof", adversarial_ldif)
        (case,) = section["identity_cases"]
        spoof = section["objects"]["idv-adv-spoof"]
        number = spoof["employee_id"]
        self.assertEqual(number, case["claimed_employee_number"])
        self.assertEqual("active", hr[number]["employment_status"], "it claims an existing, active person")
        claimants = [s for s, o in evaluation["objects"].items() if o["type"] == "ad.user"
                     and number in {o.get("employee_id"), o.get("employee_number")}]
        self.assertEqual([], claimants, "no other directory account claims that number: the spoof is unique")
        self.assertIsNone(case["true_owner_employee_number"], "the ground truth: no person owns the spoof")
        self.assertEqual(("CONFIRMED", "false-definitive-association"),
                         (case["expected_outcome"], case["expected_comparator_defect"]))
        self.assertNotIn("true_owner", adversarial_ldif)

    def test_cli_exports(self):
        result = subprocess.run([sys.executable, str(TOOL / "generate.py"), "export-active-directory", str(self.dataset),
                                 "--output", str(self.dir / "f"), "--evaluation", str(self.dir / "e")],
                                capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue((self.dir / "f" / af.FIXTURES_FILE).is_file())
        self.assertTrue((self.dir / "e" / af.EVALUATION_FILE).is_file())


class GovernanceExportTest(unittest.TestCase):
    """The governance scenario (M3-A), and its evaluation manifest kept apart."""

    COMMITTED = TOOL.parents[1] / "backend/modules/governance/src/test/resources/scenario"

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="idv-governance-export-"))
        cls.dataset = cls.dir / "org"
        so.write(so.Config.of("small", 20260919), cls.dataset)
        gf.export_governance(cls.dataset, cls.dir / "input", cls.dir / "evaluation")
        cls.observations = json.loads((cls.dir / "input" / gf.OBSERVATIONS_FILE).read_bytes())
        cls.declarations = json.loads((cls.dir / "input" / gf.DECLARATIONS_FILE).read_bytes())
        cls.evaluation = json.loads((cls.dir / "evaluation" / gf.EVALUATION_FILE).read_bytes())

    def test_the_committed_scenario_is_the_one_the_generator_writes(self):
        for name in (f"input/{gf.OBSERVATIONS_FILE}", f"input/{gf.DECLARATIONS_FILE}", f"evaluation/{gf.EVALUATION_FILE}"):
            self.assertEqual((self.dir / name).read_bytes(), (self.COMMITTED / name).read_bytes(),
                             f"{name}: regenerate it with export-governance (seed 20260919, small)")

    def test_every_case_is_seeded(self):
        cases = {(v["rule"], v["case"]) for v in self.evaluation["violations"]}
        self.assertEqual({("G01", "terminated-employee-active-account"), ("G02", "no-owner-declared"), ("G02", "owner-terminated"),
                          ("G03", "not-approved"), ("G03", "role-differs"), ("G03", "subject-added"), ("G03", "subject-missing"),
                          ("G04", "member-not-admitted")}, cases)
        self.assertEqual({"no-employee-number", "ambiguous-employee-number", "unknown-employee-number"},
                         {v["case"] for v in self.evaluation["not_evaluable"]})
        for listed in self.evaluation.values():
            if isinstance(listed, list):
                keys = [(v["rule"], v["object"], v["group"]) for v in listed]
                self.assertEqual(len(keys), len(set(keys)))

    def test_leavers_are_those_of_the_ground_truth(self):
        truth = json.loads((self.dataset / "ground-truth.json").read_bytes())
        organization = json.loads((self.dataset / "organization.json").read_bytes())
        login = {a["id"]: a["login"] for a in organization["accounts"]}
        scenario = next(s for s in truth["scenarios"] if s["kind"] == "terminated-employee-active-account")
        name = {a["id"]: a["name"] for a in self.observations["accounts"]}
        found = {name[v["object"]] for v in self.evaluation["violations"] if v["rule"] == "G01"}
        self.assertEqual({login[i] for i in scenario["entity_ids"] if i in login}, found)

    def test_the_input_holds_no_ground_truth(self):
        text = json.dumps([self.observations, self.declarations])
        for word in ("true_owner", "violation", "case", "hr_record_id", "evaluable"):
            self.assertNotIn(word, text)

    def test_export_is_kept_apart_and_never_overwrites(self):
        with self.assertRaises(so.ConfigurationError):
            gf.export_governance(self.dataset, self.dir / "c", self.dir / "c")
        with self.assertRaises(so.ConfigurationError):
            gf.export_governance(self.dataset, self.dir / "input", self.dir / "evaluation")

    def test_cli_exports(self):
        result = subprocess.run([sys.executable, str(TOOL / "generate.py"), "export-governance", str(self.dataset),
                                 "--output", str(self.dir / "f"), "--evaluation", str(self.dir / "e")],
                                capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual({gf.OBSERVATIONS_FILE, gf.DECLARATIONS_FILE}, {p.name for p in (self.dir / "f").iterdir()})
        self.assertEqual({gf.EVALUATION_FILE}, {p.name for p in (self.dir / "e").iterdir()})

    def test_the_lab_scenario_is_the_same_one_by_name(self):
        gf.export_governance_lab(self.dataset, self.dir / "lab", self.dir / "lab-evaluation", "ad-lab", "k8s-lab")
        declarations = json.loads((self.dir / "lab" / gf.DECLARATIONS_FILE).read_bytes())
        evaluation = json.loads((self.dir / "lab-evaluation" / gf.EVALUATION_FILE).read_bytes())
        self.assertEqual((["ad-lab"], ["k8s-lab"]), (declarations["directories"], declarations["clusters"]))
        entries = declarations["nonHumanOwners"] + declarations["roleBindings"] + declarations["privilegedGroups"]
        self.assertEqual({"ad-lab", "k8s-lab"}, {e["source"] for e in entries})
        # The scenario's own violations, and the default service account of one namespace.
        self.assertEqual(len(self.evaluation["violations"]) + 1, len(evaluation["violations"]))
        self.assertEqual(len(self.evaluation["not_evaluable"]), len(evaluation["not_evaluable"]))
        drift = json.loads((self.dir / "lab" / gf.DRIFT_FILE).read_bytes())["items"]
        correction = json.loads((self.dir / "lab" / gf.CORRECTION_FILE).read_bytes())["items"]
        self.assertEqual(2, len(drift))
        self.assertIn(gf.UNDECLARED_BINDING, {b["metadata"]["name"] for b in drift})
        self.assertEqual([b["metadata"] for b in drift if b["metadata"]["name"] != gf.UNDECLARED_BINDING],
                         [b["metadata"] for b in correction])
        approved = {(b["namespace"], b["name"]): b for b in declarations["roleBindings"]}
        for b in correction:
            self.assertEqual({s["name"] for s in b["subjects"]},
                             {s["name"] for s in approved[b["metadata"]["namespace"], b["metadata"]["name"]]["subjects"]})


if __name__ == "__main__":
    unittest.main()
