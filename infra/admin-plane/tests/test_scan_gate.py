"""Regression tests of the lab image gate and of the findings / operational-failure distinction
(M1.2 review, R04).

* LabGateTest: lab-image-gate.json validation and the per-digest approval.
* ReconcileExitTest: reconcile exits 3 for uncovered findings and 1 for operational failures.
* ScanScriptTest: scan-images.sh end to end, with the real script and tool copied into a temporary
  repository tree and a fake Trivy, so that each failure can be injected. Needs bash (Git Bash on
  Windows); skipped without it.

Run: python3 -m unittest discover -s infra/admin-plane/tests -v
"""

import copy
import datetime as dt
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ADMIN_PLANE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ADMIN_PLANE))
import image_exceptions as ie  # noqa: E402

LAB = "registry.example/kind-node:v1.0@sha256:" + "c" * 64
LAB_OTHER_DIGEST = "registry.example/kind-node:v1.0@sha256:" + "d" * 64
LAB_NEW = "registry.example/other-node:v2.0@sha256:" + "e" * 64
COMPOSE = "registry.example/db:1.0@sha256:" + "a" * 64
RUNTIME = "registry.example/jre:25@sha256:" + "b" * 64
TODAY = dt.date(2026, 12, 8)
RECORD = "docs/security/kind-node-image.md"


def gate_document(image=LAB, approved_on="2026-12-08", review_by="2027-01-06", record=RECORD):
    return {
        "schema": 1,
        "policy": {"note": "test"},
        "images": [{
            "image": image,
            "gate": "report-only",
            "approved_by": "Project Owner",
            "approved_on": approved_on,
            "decision": "Report-only gate for the disposable synthetic lab image, this digest only.",
            "record": record,
            "review_by": review_by,
        }],
    }


class LabGateTest(unittest.TestCase):

    def errors(self, document, compose=(COMPOSE,), labs=(LAB,), today=TODAY):
        return ie.validate_lab_gate(document, list(compose), list(labs), today)

    def assertRejected(self, document, fragment, **kwargs):
        errors = self.errors(document, **kwargs)
        self.assertTrue(any(fragment in e for e in errors), f"expected '{fragment}' in {errors}")

    def test_the_repository_gate_approves_exactly_the_assessed_kind_digest(self):
        gate = ie.load_exceptions(ie.DEFAULT_LAB_GATE)
        labs = ie.lab_images()
        compose = ie.compose_images(ie.HERE / "compose.yaml")
        # From the day of the approval to the day before the review date, and not one day more.
        for today in (dt.date(2026, 12, 25), dt.date(2027, 3, 24)):
            self.assertEqual([], ie.validate_lab_gate(gate, compose, labs, today))
        self.assertTrue(any("reassessment was due on 2027-03-25" in e
                            for e in ie.validate_lab_gate(gate, compose, labs, dt.date(2027, 3, 25))))
        approved = ie.lab_gate(gate, labs[0])
        self.assertIsNotNone(approved)
        self.assertEqual(("Project Owner", "2026-12-25", "2027-03-25"),
                         (approved["approved_by"], approved["approved_on"], approved["review_by"]))
        # The same repository and tag with another digest has no approval.
        other = labs[0].split("@sha256:")[0] + "@sha256:" + "0" * 64
        self.assertIsNone(ie.lab_gate(gate, other))

    def test_valid_approval_applies_to_its_exact_digest_only(self):
        document = gate_document()
        self.assertEqual([], self.errors(document))
        self.assertIsNotNone(ie.lab_gate(document, LAB))
        self.assertIsNone(ie.lab_gate(document, LAB_OTHER_DIGEST))
        self.assertIsNone(ie.lab_gate(document, LAB_NEW))

    def test_an_approval_for_a_digest_no_longer_in_versions_env_applies_to_nothing(self):
        document = gate_document()
        self.assertEqual([], self.errors(document, labs=(LAB_OTHER_DIGEST,)))
        self.assertIsNone(ie.lab_gate(document, LAB_OTHER_DIGEST))

    def test_a_compose_image_can_never_be_report_only(self):
        self.assertRejected(gate_document(image=COMPOSE), "the Compose gate is never report-only",
                            labs=(LAB, COMPOSE))

    def test_approval_expires_on_its_review_date_and_is_never_renewed(self):
        self.assertEqual([], self.errors(gate_document(), today=dt.date(2027, 1, 5)))
        for today in (dt.date(2027, 1, 6), dt.date(2027, 3, 1)):
            self.assertRejected(gate_document(), "reassessment was due on 2027-01-06", today=today)

    def test_approval_lasts_at_most_90_days(self):
        self.assertRejected(gate_document(review_by="2027-03-09"), "exceeds the maximum of 90")

    def test_incomplete_or_loose_approvals_are_rejected(self):
        for field, value, fragment in (("image", "registry.example/kind-node:v1.0", "pinned by digest"),
                                       ("gate", "ignore", "must be 'report-only'"),
                                       ("approved_by", "tbd", "approving role"),
                                       ("decision", "ok", "decision text"),
                                       ("record", "docs/none.md", "does not exist"),
                                       ("approved_on", "2026-12-31", "in the future")):
            with self.subTest(field=field):
                document = gate_document()
                document["images"][0][field] = value
                self.assertRejected(document, fragment)
        document = gate_document()
        document["images"][0]["exceptions"] = []
        self.assertRejected(document, "unknown field 'exceptions'")
        document = gate_document()
        document["images"].append(copy.deepcopy(document["images"][0]))
        self.assertRejected(document, "duplicate approval")

    def test_command_line_exit_codes(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        compose = directory / "compose.yaml"
        compose.write_text(f"services:\n  db:\n    image: {COMPOSE}\n", encoding="utf-8")
        lab = ie.lab_images()[0]

        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = ie.main(["lab-gate", "--compose", str(compose), "--today", "2026-12-25", *args])
            return code, out.getvalue() + err.getvalue()

        def gate_file(document):
            path = directory / "gate.json"
            path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
            return str(path)

        self.assertEqual(0, run("--image", lab)[0])
        code, output = run("--image", lab, "--gate-file", gate_file({"schema": 1, "policy": {}, "images": []}))
        self.assertEqual((ie.EXIT_NOT_APPROVED, True), (code, "reassessment" in output))
        self.assertEqual(1, run("--image", COMPOSE)[0])
        self.assertEqual(1, run("--image", lab, "--gate-file", gate_file("{ not json"))[0])
        code, output = run("--image", lab, "--gate-file", gate_file(gate_document(lab, "2026-10-01", "2026-12-25")))
        self.assertEqual((1, True), (code, "reassessment was due" in output))


class ReconcileExitTest(unittest.TestCase):

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.compose = self.dir / "compose.yaml"
        self.compose.write_text(f"services:\n  db:\n    image: {COMPOSE}\n", encoding="utf-8")
        self.exceptions = self.dir / "exceptions.json"
        self.exceptions.write_text(json.dumps({"schema": 1, "policy": {}, "groups": []}), encoding="utf-8")

    def reconcile(self, report):
        path = self.dir / "report.json"
        path.write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            return ie.main(["reconcile", "--file", str(self.exceptions), "--compose", str(self.compose),
                            "--image", COMPOSE, "--report", str(path)])

    @staticmethod
    def report(artifact=COMPOSE, vulnerabilities=()):
        return {"SchemaVersion": 2, "ArtifactName": artifact,
                "Results": [{"Target": artifact + " (debian 13)", "Vulnerabilities": list(vulnerabilities)}]}

    def test_no_gated_finding_exits_0(self):
        self.assertEqual(0, self.reconcile(self.report()))

    def test_uncovered_finding_exits_3(self):
        finding = {"VulnerabilityID": "CVE-2026-1", "Severity": "HIGH", "FixedVersion": "2",
                   "PkgIdentifier": {"PURL": "pkg:deb/debian/x@1?distro=debian-13"}}
        self.assertEqual(ie.EXIT_FINDINGS, self.reconcile(self.report(vulnerabilities=[finding])))

    def test_operational_failures_exit_1(self):
        self.assertEqual(1, self.reconcile(self.report(artifact="registry.example/other:1@sha256:" + "f" * 64)))
        self.assertEqual(1, self.reconcile("{ not json"))
        self.assertEqual(1, self.reconcile({"SchemaVersion": 2}))
        self.assertEqual(1, self.reconcile({"SchemaVersion": 2, "ArtifactName": COMPOSE, "Results": {"x": 1}}))
        path = self.dir / "missing.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(1, ie.main(["reconcile", "--file", str(self.exceptions), "--compose", str(self.compose),
                                         "--image", COMPOSE, "--report", str(path)]))
            self.assertEqual(1, ie.main(["summary", "--report", str(path)]))


# --- scan-images.sh end to end with a fake Trivy ----------------------------------------------

FAKE_TRIVY = r'''
import datetime, json, os, sys

def name_of(image):
    return image.split("@")[0].rsplit(":", 1)[0].rsplit("/", 1)[-1]

def option(args, flag):
    return args[args.index(flag) + 1] if flag in args else None

fail = set(filter(None, os.environ.get("FAKE_FAIL", "").split(",")))
with_findings = set(filter(None, os.environ.get("FAKE_FINDINGS", "").split(",")))

def metadata(image, scan):
    name = name_of(image)
    if "nometadata:" + name in fail:
        return {}
    platform = os.environ.get("FAKE_PLATFORM", "linux/amd64")
    if scan == "gate" and "gateplatform:" + name in fail:
        platform = "linux/s390x"
    system, architecture = platform.split("/")
    if "badplatform:" + name in fail:
        architecture = {"unexpected": architecture}
    layer = "9" if scan == "gate" and "gatelayers:" + name in fail else "1"
    return {"Metadata": {"ImageID": "sha256:" + "5" * 64, "DiffIDs": ["sha256:" + layer * 64],
                         "RepoDigests": [image.split(":")[0] + "@" + image.split("@")[1]] if "@" in image else [],
                         "ImageConfig": {"os": system, "architecture": architecture}}}

args = sys.argv[1:]
command, target = args[0], args[-1]

# The database is a file beside this program: `clean` removes it and `--download-db-only` writes a new one.
database = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database.json")
if command == "clean":
    if "clean" in fail:
        sys.exit("FATAL fake clean failure")
    if os.path.exists(database):
        os.remove(database)
    sys.exit(0)
if "--download-db-only" in args:
    if "download" in fail:
        sys.exit("FATAL fake download failure")
    now = datetime.datetime.now(datetime.timezone.utc)
    updated = now - datetime.timedelta(hours=30 if "olddatabase" in fail else 6)
    # Nanoseconds and Z, as Trivy writes them.
    stamp = lambda moment: moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z"
    json.dump({"Version": 2, "UpdatedAt": stamp(updated), "NextUpdate": stamp(updated + datetime.timedelta(hours=24))},
              open(database, "w"))
    sys.exit(0)
if command == "--version":
    known = {"VulnerabilityDB": json.load(open(database))} if os.path.exists(database) and "nodate" not in fail else {}
    print(json.dumps({"Version": "0.0.0", **known}))
    sys.exit(0)
if command == "image" and ("--skip-db-update" not in args or not os.path.exists(database)):
    sys.exit("FATAL the scan would use another database than the one just downloaded")

if command == "convert":
    name = os.path.basename(target)[:-len(".json")]
    if "convert:" + name in fail:
        sys.exit("FATAL fake convert failure")
    if option(args, "--output"):
        open(option(args, "--output"), "w").write("table\n")
    else:
        print("table of " + name)
    sys.exit(0)

name = name_of(target)
if "--exit-code" in args:
    if "gate:" + name in fail:
        sys.exit("FATAL fake scanner failure in the gate scan")
    json.dump({"SchemaVersion": 2, "ArtifactName": target, **metadata(target, "gate"), "Results": []},
              open(option(args, "--output"), "w"))
    if name in with_findings and "CVE-2026-0001" not in open(option(args, "--ignorefile")).read():
        sys.exit(int(option(args, "--exit-code")))
    sys.exit(0)

if "full:" + name in fail:
    sys.exit("FATAL fake scanner failure in the full scan")
output = option(args, "--output")
if "badjson:" + name in fail:
    open(output, "w").write("{ truncated")
    sys.exit(0)
vulns = []
if name in with_findings:
    vulns.append({"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH", "PkgName": "fakepkg",
                  "InstalledVersion": "1.0", "FixedVersion": "1.1",
                  "PkgIdentifier": {"PURL": "pkg:deb/debian/fakepkg@1.0?distro=debian-13"}})
artifact = "registry.example/someone-else:1@sha256:" + "0" * 64 if "artifact:" + name in fail else target
json.dump({"SchemaVersion": 2, "ArtifactName": artifact, **metadata(target, "full"),
           "Results": [{"Target": target + " (debian 13)", "Vulnerabilities": vulns}]}, open(output, "w"))
'''


def find_bash():
    bash = shutil.which("bash")
    if not bash:
        return None
    if os.name == "nt" and "system32" in bash.lower():
        return None  # the WSL launcher, not Git Bash
    return bash


BASH = find_bash()


@unittest.skipUnless(BASH, "bash (Git Bash on Windows) is required")
class ScanScriptTest(unittest.TestCase):

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        plane = self.root / "infra" / "admin-plane"
        plane.mkdir(parents=True)
        (self.root / "infra" / "kubernetes-lab").mkdir()
        for name in ("scan-images.sh", "image_exceptions.py"):
            shutil.copy2(ADMIN_PLANE / name, plane / name)
        (plane / "compose.yaml").write_text(f"services:\n  db:\n    image: {COMPOSE}\n", encoding="utf-8")
        (plane / "image-exceptions.json").write_text(json.dumps({"schema": 1, "policy": {}, "groups": []}),
                                                      encoding="utf-8")
        (self.root / "docs").mkdir()
        (self.root / "docs" / "assessment.md").write_text("# assessment\n", encoding="utf-8")
        today = dt.datetime.now(dt.timezone.utc).date()
        self.approved_on = (today - dt.timedelta(days=1)).isoformat()
        self.review_by = (today + dt.timedelta(days=20)).isoformat()
        self.lab_images(LAB)
        self.gate(gate_document(LAB, self.approved_on, self.review_by, "docs/assessment.md"))

        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "fake_trivy.py").write_text(FAKE_TRIVY, encoding="utf-8")
        python = Path(sys.executable).as_posix()
        self.executable(bin_dir / "python3", f'#!/usr/bin/env bash\nexec "{python}" "$@"\n')
        self.trivy = bin_dir / "trivy"
        self.executable(self.trivy, f'#!/usr/bin/env bash\nexec "{python}" "{(bin_dir / "fake_trivy.py").as_posix()}" "$@"\n')
        self.path = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")

    @staticmethod
    def executable(path, text):
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def lab_images(self, *images):
        lines = "".join(f"NODE_{chr(65 + i)}_IMAGE={image}\n" for i, image in enumerate(images))
        (self.root / "infra" / "kubernetes-lab" / "versions.env").write_text(lines, encoding="utf-8")

    def gate(self, document):
        (self.root / "infra" / "admin-plane" / "lab-image-gate.json").write_text(json.dumps(document), encoding="utf-8")

    def scan(self, findings=(), fail=(), platform="linux/amd64"):
        env = dict(os.environ, PATH=self.path, FAKE_FINDINGS=",".join(findings), FAKE_FAIL=",".join(fail), FAKE_PLATFORM=platform)
        env.pop("IDV_EXCEPTIONS_MODE", None)
        script = (self.root / "infra" / "admin-plane" / "scan-images.sh").as_posix()
        result = subprocess.run([BASH, script, self.trivy.as_posix(), (self.root / "reports").as_posix()],
                                capture_output=True, text=True, env=env, timeout=300)
        return result.returncode, result.stdout + result.stderr

    def assertOperational(self, code, output):
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image scan operational failure::", output)
        self.assertNotIn("::warning title=Lab image findings", output)

    def test_annotation_titles_survive_github_parsing(self):
        # Workflow-command properties are comma-separated: a comma or colon would cut the title.
        script = (ADMIN_PLANE / "scan-images.sh").read_text(encoding="utf-8")
        titles = [line.split("title=", 1)[1].split("::", 1)[0] for line in script.splitlines() if "::warning title=" in line
                  or "::error title=" in line]
        self.assertGreaterEqual(len(titles), 5)
        for title in titles:
            self.assertNotRegex(title, "[,:]", title)

    def test_no_findings_passes(self):
        code, output = self.scan()
        self.assertEqual(0, code, output)
        self.assertIn("Scan result: 0 operational failure(s); 0 image(s) failing the gate on findings", output)

    def test_the_date_of_the_database_is_reported(self):
        code, output = self.scan()
        self.assertEqual(0, code, output)
        self.assertRegex(output, r"(?m)^Vulnerability database: \d{4}-\d\d-\d\d \d\d:\d\d UTC$")

    def test_without_a_current_database_nothing_is_scanned(self):
        for failure in ("clean", "download", "nodate", "olddatabase"):
            with self.subTest(failure):
                # The copy of an earlier run: it must not take the place of the one that is missing.
                shutil.rmtree(self.root / "reports", True)
                self.assertEqual(0, self.scan()[0])
                shutil.rmtree(self.root / "reports")
                code, output = self.scan(fail=[failure])
                self.assertOperational(code, output)
                self.assertIn("No image was scanned", output)
                self.assertEqual([], list((self.root / "reports").glob("*.gate.json")), output)

    def test_findings_of_the_approved_lab_digest_are_reported_not_failed(self):
        code, output = self.scan(findings=["kind-node"])
        self.assertEqual(0, code, output)
        self.assertIn("::warning title=Lab image findings (report-only for the approved digest)::" + LAB
                      + ": 1 CRITICAL or HIGH finding(s)", output)
        self.assertNotIn("::error", output)
        self.assertTrue((self.root / "reports" / "kind-node.json").is_file())
        self.assertTrue((self.root / "reports" / "kind-node.txt").is_file())

    def test_compose_findings_still_fail(self):
        code, output = self.scan(findings=["db", "kind-node"])
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image findings::" + COMPOSE + ": 1 CRITICAL or HIGH", output)
        self.assertIn("::warning title=Lab image findings", output)

    def test_operational_failures_of_a_report_only_lab_image_fail_the_scan(self):
        for step, what in (("full", "Trivy full scan"),
                           ("badjson", "report summary (validation of the JSON report)"),
                           ("convert", "table report generation"),
                           ("gate", "Trivy gate scan"),
                           ("artifact", "ignore-file generation"),
                           ("gateplatform", "check that both scans are of the same image and platform"),
                           ("gatelayers", "check that both scans are of the same image and platform"),
                           ("nometadata", "check that both scans are of the same image and platform"),
                           ("convert-gate", "gate table generation")):
            with self.subTest(step=step):
                failure = "convert:kind-node.gate" if step == "convert-gate" else f"{step}:kind-node"
                code, output = self.scan(findings=["kind-node"], fail=[failure])
                self.assertOperational(code, output)
                self.assertIn(f"{LAB}: {what} failed", output)
                with self.subTest("without findings"):
                    self.assertOperational(*self.scan(fail=[failure]))

    def test_operational_failures_of_a_compose_image_fail_the_scan(self):
        self.assertOperational(*self.scan(fail=["gate:db"]))

    def test_runtime_images_are_gated_like_compose_images(self):
        # M1.3: the read plane's runtime image (read-plane/images.env) is part of the inventory, so its
        # ignore file and reconciliation work, and its findings fail the gate (never report-only).
        (self.root / "infra" / "read-plane").mkdir()
        (self.root / "infra" / "read-plane" / "images.env").write_text(f"READ_PLANE_IMAGE={RUNTIME}\n", encoding="utf-8")
        code, output = self.scan()
        self.assertEqual(0, code, output)
        self.assertIn("Runtime images: 1", output)
        code, output = self.scan(findings=["jre"])
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image findings::" + RUNTIME + ": 1 CRITICAL or HIGH", output)

    def built_image(self, docker_exit=0):
        context = self.root / "infra" / "test-dc"
        context.mkdir(exist_ok=True)
        (context / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        (self.root / "infra" / "admin-plane" / "built-images.env").write_text(
            "TEST_DC_IMAGE=identivyr-test-dc:m1\nTEST_DC_CONTEXT=infra/test-dc\n", encoding="utf-8")
        self.executable(self.root / "bin" / "docker", f"#!/usr/bin/env bash\nexit {docker_exit}\n")

    def test_built_images_are_built_and_gated_without_exceptions(self):
        self.built_image()
        code, output = self.scan()
        self.assertEqual(0, code, output)
        self.assertIn("Built images: 1", output)
        code, output = self.scan(findings=["identivyr-test-dc"])
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image findings::identivyr-test-dc:m1: 1 CRITICAL or HIGH", output)

    def compose_service(self, image):
        with (self.root / "infra" / "admin-plane" / "compose.yaml").open("a", encoding="utf-8") as compose:
            compose.write(f"  built:\n    image: {image}\n")

    def test_a_compose_image_built_here_is_gated_without_exceptions(self):
        self.built_image()
        self.compose_service("identivyr-test-dc:m1")
        code, output = self.scan()
        self.assertEqual(0, code, output)
        self.assertIn("for 1 of 2 service(s); 1 service(s) use an image built here", output)
        self.assertEqual(1, output.count("::group::Full report: identivyr-test-dc:m1"), output)
        code, output = self.scan(findings=["identivyr-test-dc"])
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image findings::identivyr-test-dc:m1: 1 CRITICAL or HIGH", output)

    def test_a_compose_image_neither_pinned_nor_listed_is_refused(self):
        self.built_image()
        compose = self.root / "infra" / "admin-plane" / "compose.yaml"
        original = compose.read_text(encoding="utf-8")
        for image in ("identivyr-test-dc:m2", "identivyr-test-dc:m1x", "identivyr-other:m1", "postgres:18.7-alpine", "identivyr-test-dcxm1"):
            with self.subTest(image=image):
                compose.write_text(original, encoding="utf-8")
                self.compose_service(image)
                code, output = self.scan()
                self.assertEqual(1, code, output)
                self.assertIn("must be pinned by digest or listed in built-images.env (found 1 pinned and 0 built of 2)", output)

    def test_a_failed_build_is_operational(self):
        self.built_image(docker_exit=1)
        code, output = self.scan()
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image scan operational failure::identivyr-test-dc:m1: docker build", output)

    def test_another_digest_of_the_lab_image_requires_reassessment(self):
        self.lab_images(LAB_OTHER_DIGEST)
        code, output = self.scan(findings=["kind-node"])
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Lab image not approved for report-only::" + LAB_OTHER_DIGEST, output)
        self.assertIn("NOT approved for a report-only gate", output)
        self.assertIn("Unused report-only approval (no longer a lab image of versions.env; remove it): " + LAB, output)
        self.assertNotIn("::warning title=Lab image findings", output)

    def test_a_new_lab_image_requires_reassessment(self):
        self.lab_images(LAB, LAB_NEW)
        code, output = self.scan(findings=["kind-node", "other-node"])
        self.assertEqual(1, code, output)
        self.assertIn("::warning title=Lab image findings (report-only for the approved digest)::" + LAB, output)
        self.assertIn("::error title=Lab image not approved for report-only::" + LAB_NEW, output)

    def test_an_unapproved_lab_image_without_findings_passes_the_normal_gate(self):
        self.lab_images(LAB_OTHER_DIGEST)
        code, output = self.scan()
        self.assertEqual(0, code, output)

    def test_an_expired_approval_fails_operationally(self):
        today = dt.datetime.now(dt.timezone.utc).date()
        self.gate(gate_document(LAB, (today - dt.timedelta(days=30)).isoformat(), today.isoformat(), "docs/assessment.md"))
        code, output = self.scan()
        self.assertOperational(code, output)
        self.assertIn("reassessment was due", output)

    def accepted_exception(self, **fields):
        """An accepted exception for the Compose image's only finding."""
        today = dt.datetime.now(dt.timezone.utc).date()
        (self.root / "infra" / "admin-plane" / "image-exceptions.json").write_text(json.dumps({
            "schema": 1, "policy": {}, "groups": [{
                "image": COMPOSE, "classification": "unknown-reachability", "status": "accepted",
                "justification": "Accepted exception of a test: it is not a risk decision of any kind.",
                "evidence": "docs/assessment.md", "created": today.isoformat(),
                "expires": (today + dt.timedelta(days=10)).isoformat(),
                "approval": {"approved_by": "Test fixture", "approved_on": today.isoformat(), "record": "docs/assessment.md",
                             "decision": "Test register, not a risk decision; used only in this test run."},
                "findings": [{"id": "CVE-2026-0001", "purl": "pkg:deb/debian/fakepkg@1.0?distro=debian-13",
                              "location": COMPOSE + " (debian 13)"}], **fields}]}), encoding="utf-8")

    def test_a_platform_bound_exception_applies_on_its_platform(self):
        self.accepted_exception(platform="linux/amd64")
        code, output = self.scan(findings=["db"])
        self.assertEqual(0, code, output)
        self.assertIn(f"Reconciliation for {COMPOSE}: 1 suppressed by an exact exception, 0 not covered", output)

    def test_on_another_platform_its_finding_fails_the_gate_as_a_finding(self):
        self.accepted_exception(platform="linux/amd64")
        code, output = self.scan(findings=["db"], platform="linux/arm64")
        self.assertEqual(1, code, output)
        self.assertIn("::error title=Image findings::" + COMPOSE + ": 1 CRITICAL or HIGH", output)
        self.assertIn("Scan result: 0 operational failure(s); 1 image(s) failing the gate on findings", output)

    def test_on_another_platform_without_findings_the_scan_fails_operationally(self):
        self.accepted_exception(platform="linux/amd64")
        code, output = self.scan(platform="linux/arm64")
        self.assertOperational(code, output)
        self.assertIn("this platform was never assessed", output)

    def test_an_unidentified_platform_is_operational_and_nothing_is_suppressed(self):
        self.accepted_exception(platform="linux/amd64")
        for step in ("nometadata", "badplatform"):
            with self.subTest(step=step):
                code, output = self.scan(findings=["db"], fail=[f"{step}:db"])
                self.assertOperational(code, output)
                self.assertIn(f"{COMPOSE}: ignore-file generation failed", output)
                self.assertIn("Scan result: 1 operational failure(s); 0 image(s) failing the gate on findings", output)
                self.assertNotIn(f"Reconciliation for {COMPOSE}", output)
                self.assertFalse((self.root / "reports" / "db.trivyignore.yaml").exists())

    def test_an_exception_without_a_platform_applies_on_any_platform_as_before(self):
        self.accepted_exception()
        for platform in ("linux/amd64", "linux/arm64"):
            with self.subTest(platform=platform):
                code, output = self.scan(findings=["db"], platform=platform)
                self.assertEqual(0, code, output)

    def test_a_pending_proposal_fails_the_accepted_only_scan_before_any_scan(self):
        # The default mode, and main's: a proposed exception is not applied, and the scan does not go on
        # without it either. The failure is operational (a pending decision), not a finding.
        today = dt.datetime.now(dt.timezone.utc).date()
        (self.root / "infra" / "admin-plane" / "image-exceptions.json").write_text(json.dumps({
            "schema": 1, "policy": {}, "groups": [{
                "image": COMPOSE, "classification": "unknown-reachability", "status": "proposed",
                "justification": "Proposed exception of a test: no risk decision has been recorded.",
                "evidence": "docs/assessment.md", "created": today.isoformat(),
                "expires": (today + dt.timedelta(days=10)).isoformat(),
                "findings": [{"id": "CVE-2026-0001", "purl": "pkg:deb/debian/fakepkg@1.0?distro=debian-13",
                              "location": COMPOSE + " (debian 13)"}]}]}), encoding="utf-8")
        code, output = self.scan()
        self.assertOperational(code, output)
        self.assertIn("'proposed' exceptions are not applied here", output)
        self.assertIn("No image was scanned", output)

    def test_invalid_exceptions_fail_before_any_scan(self):
        (self.root / "infra" / "admin-plane" / "image-exceptions.json").write_text("{ not json", encoding="utf-8")
        code, output = self.scan(findings=["kind-node"])
        self.assertOperational(code, output)
        self.assertIn("No image was scanned", output)


if __name__ == "__main__":
    unittest.main()
