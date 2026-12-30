#!/usr/bin/env python3
"""Runs the project's checks on one exact Git tree, in parallel where that is safe, and resumes after an interruption.

    tools/validation/validate.py run                 every stage on HEAD
    tools/validation/validate.py run REF --stages backend,lab-kubernetes
    tools/validation/validate.py status [REF]        what has passed on that tree
    tools/validation/validate.py quick               only the Maven modules and stages touched by the working tree
    tools/validation/validate.py scan-secrets        the stage `secrets`: the history of the current directory
    tools/validation/validate.py compare A B         test identifiers run and skipped on two trees

`run` checks out REF into a directory of its own, one for each lab, so work can go on in the repository.
A stage that passed is not run again on the same tree with the same tools; a stage that failed, or was
interrupted, always is. `run` succeeds only when every requested stage has passed on that tree. It runs the
same commands as .github/workflows/ci.yml, with the same gates: it never retries, and never skips silently.

`quick` is for development. It is not a validation: it proves nothing about the modules it leaves out.

Standard library only, Python 3.11+. See docs/development-setup.md.
"""
import argparse
import concurrent.futures
import dataclasses
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import fcntl
except ImportError:
    sys.exit("The labs and the Maven wrapper are shell scripts: run it in WSL 2 (not tried yet) or in a cloud container.")

REPOSITORY = Path(os.environ.get("IDV_REPOSITORY", Path(__file__).resolve().parents[2]))
STATE = Path(os.environ.get("IDV_VALIDATION_DIR", Path.home() / ".cache" / "identivyr-validation"))
APPLICATIONS = ("core-app", "read-plane-app", "approval-authority-app", "executor-app", "access-verifier-app")
JARS = tuple(f"backend/apps/{a}/target" for a in APPLICATIONS)
LAB = "infra/admin-plane/admin-plane.sh"
# Their verdict depends on advisories published every day: a pass counts only on the day (UTC) it was started.
DAILY = ("images", "dependencies")
# Reads the history, which the tree does not identify: a pass counts only for the run that obtained it.
NEVER_REUSED = ("secrets",)
# Whatever a tool reads from the environment can change its verdict. Values are hashed: some name a proxy.
INPUTS = re.compile(r"(IDV|TRIVY|OSV|GITLEAKS|MAVEN|NPM_CONFIG|DOCKER|COMPOSE|KUBE|PYTHON|TESTCONTAINERS|JAVA|_JAVA|JDK_JAVA|NODE)_", re.I)
NOT_INPUTS = {"IDV_REPOSITORY", "IDV_VALIDATION_DIR"}
# The JIT stops at its first level: test JVMs live for a minute or two and never repay the second one.
TEST_JVM = "-XX:TieredStopAtLevel=1 -XX:+UseSerialGC"
# How the exit of a stage starts that was ended at its limit: it says that the time was not enough, not that a check failed.
TIMED_OUT = "timed out"


@dataclasses.dataclass(frozen=True)
class Stage:
    name: str
    commands: tuple            # each one a tuple of arguments, or a function of the checkout that returns one
    needs: tuple = ()
    alone: bool = False        # nothing else runs beside it
    lab: int = 0               # lab number: its own project, ports and checkout
    teardown: tuple = ()       # after a failure only: a lab that passes removes itself
    timeout: int = 1800
    variables: tuple = ()      # environment variables of the stage, as in ci.yml
    every: bool = False        # its commands do not depend on each other: all are run, also after one failed
    leaves: tuple = ()         # files that ci.yml uploads, and fails without


def maven(*args):
    return ("./mvnw", "-B", "-ntp", *args)


def backend(checkout, forks):
    if forks == 0:  # exactly the command of ci.yml, to compare with
        return "backend", maven("verify")
    return ("backend", maven("verify", f"-DforkCount={forks}", "-DreuseForks=true", "-Dfailsafe.runOrder=balanced",
                             f"-DargLine={TEST_JVM}"))


def lab(number, name, *targets, timeout=1800):
    teardown = tuple((f"infra/{target}", "teardown") for target in targets)
    return Stage(f"lab-{name}", ((".", (LAB, "lifecycle" if name == "admin" else f"{name}-lifecycle")),), ("jars",),
                 lab=number, teardown=(*teardown, (LAB, "teardown")), timeout=timeout)


def stages(forks):
    osv = ("osv-scanner", "scan", "source", *os.environ.get("IDV_OSV_FLAGS", "").split(),
           "-L", "backend/target/identivyr-backend-build.cdx.json", "-L", "frontend/package-lock.json")
    return (
        # Alone: some tests bound a wait at 30 s, and fail when the machine is busy with something else.
        # An hour: on a slow machine these tests alone need the 30 minutes that are enough for the others.
        Stage("backend", (lambda c: backend(c, forks),), alone=True, timeout=3600,
              leaves=("backend/target/identivyr-backend.cdx.json", "backend/target/identivyr-backend-build.cdx.json")),
        Stage("jars", (("backend", maven("-pl", ",".join(f"apps/{a}" for a in APPLICATIONS), "-am", "package", "-DskipTests")),)),
        lab(1, "admin"),
        lab(2, "kubernetes", "kubernetes-lab/kubernetes-lab.sh"),
        lab(3, "postgresql", "postgresql-lab/postgresql-lab.sh"),
        lab(4, "active-directory", "active-directory-lab/ad-lab.sh"),
        lab(5, "identity", "active-directory-lab/ad-lab.sh"),
        lab(6, "keycloak", "enterprise-keycloak-lab/keycloak-lab.sh", "active-directory-lab/ad-lab.sh", timeout=3600),
        # Most of its time it waits: rule G09 wants five quiet minutes before it judges.
        lab(7, "midpoint", "midpoint-lab/midpoint_lab.py", timeout=3600),
        Stage("boundaries", ((".", ("backend/scripts/verify-boundary-enforcement.sh",)),)),
        Stage("frontend", tuple(("frontend", ("npm", *a)) for a in (
            ("ci",), ("run", "check:typescript-policy"), ("run", "build"), ("test",), ("run", "sbom"))),
              leaves=("frontend/dist/sbom/identivyr-frontend.cdx.json",)),
        Stage("generator", ((".", (sys.executable, "-m", "unittest", "discover", "-s", "tools/synthetic-org/tests")),)),
        Stage("runner", ((".", (sys.executable, "-m", "unittest", "discover", "-s", "tools/validation/tests")),
                         (".", (sys.executable, "-m", "unittest", "discover", "-s", "infra/m2-validation/tests")),
                         ("infra/remediation-gate", (sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."))), every=True),
        Stage("secrets", ((".", (sys.executable, str(Path(__file__).resolve()), "scan-secrets")),)),
        Stage("dependencies", ((".", osv),), ("backend",)),
        Stage("images", (lambda c: (".", ("infra/admin-plane/scan-images.sh", shutil.which("trivy") or "trivy",
                                          str(c.parent / "results" / "image-scan"))),
                         (".", (sys.executable, "-m", "unittest", "discover", "-s", "infra/admin-plane/tests"))),
              # As in ci.yml, a finding in an image does not hide what these tests find.
              every=True,
              # Without TRIVY_BIN the live tests of the gate skip themselves.
              variables=(("TRIVY_BIN", shutil.which("trivy") or "trivy"), ("TRIVY_DISABLE_VEX_NOTICE", "true"))),
    )


def git(*args, cwd=None):
    return subprocess.run(["git", "-C", str(cwd or REPOSITORY), *args], check=True, capture_output=True, text=True).stdout.strip()


def tree_of(ref):
    return git("rev-parse", "--verify", f"{ref}^{{tree}}")


def today():
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def toolchain(commit):
    """Everything but the tree that a result depends on. A pass with another tool, option, exceptions mode or
    prebuilt image, or by another version of this program, is not a pass with these."""
    facts = {"runner": digest(Path(__file__).read_text(encoding="utf-8")), "python": sys.version}
    facts.update({f"environment {n}": digest(v) for n, v in os.environ.items() if INPUTS.match(n) and n not in NOT_INPUTS})
    facts["exceptions"] = os.environ.get("IDV_EXCEPTIONS_MODE", "")
    java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java") if os.environ.get("JAVA_HOME") else "java"
    for name, command in {
            "java": (java, "-version"), "node": ("node", "--version"), "npm": ("npm", "--version"),
            "docker": ("docker", "version", "--format", "{{.Server.Version}}"), "compose": ("docker", "compose", "version"),
            "trivy": ("trivy", "--version"), "gitleaks": ("gitleaks", "version"), "osv-scanner": ("osv-scanner", "--version"),
            "kind": (os.environ.get("IDV_KIND", "kind"), "version"),
            "kubectl": (os.environ.get("IDV_KUBECTL", "kubectl"), "version", "--client")}.items():
        try:
            result = subprocess.run(command, capture_output=True, text=True)
            text = re.sub(r"(?m)^Picked up .*\n?", "", result.stdout + result.stderr).strip()
            # Trivy adds the age of its database, which DAILY covers.
            facts[name] = text.splitlines()[0] if name == "trivy" and text else text
        except OSError:
            facts[name] = "missing"
    if os.environ.get("IDV_LAB_PREBUILT_IMAGES") == "1":
        for image in re.findall(r"(?m)^[A-Z0-9_]+_IMAGE=(\S+)", built_images(commit)):
            result = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image], capture_output=True, text=True)
            facts[f"image {image}"] = result.stdout.strip() or "missing"
    return facts


def built_images(commit):
    result = subprocess.run(["git", "-C", str(REPOSITORY), "show", f"{commit}:infra/admin-plane/built-images.env"],
                            capture_output=True, text=True)
    return result.stdout


def python_tests(commands, log):
    """(run, skipped) over the unittest commands of a stage, and why they are no evidence, or None."""
    counts = [(int(ran), int((re.search(r"skipped=(\d+)", detail) or [0, 0])[1]))
              for ran, detail in re.findall(r"(?m)^Ran (\d+) tests? in .*\n\n(?:OK|NO TESTS RAN|FAILED)(.*)$", log)]
    problem = None
    if len(counts) < sum("unittest" in arguments for arguments in commands):
        problem = "a test command reported no result"
    elif any(ran <= skipped for ran, skipped in counts):
        problem = "no test ran"
    return [sum(c) for c in zip(*counts)], problem


# ci.yml runs this command too. The first is what Gitleaks reads by itself. `git log -p` shows nothing of a merge commit, so what was
# written only while a conflict was resolved is read by the second: the merge beside the one that git would make alone.
SECRET_SCANS = (("every commit", "--full-history --all"), ("what only a merge commit adds", "--all --merges --remerge-diff"))


def command_scan_secrets(_):
    octopus = git("rev-list", "--all", "HEAD", "--min-parents=3", cwd=".").split()
    if octopus:
        sys.exit(f"A merge of more than two branches cannot be scanned: {', '.join(octopus)}. Read it by hand, or merge one branch at a time.")
    for name, options in SECRET_SCANS:
        print(f"Secrets, {name}:", flush=True)
        scan = subprocess.run(["gitleaks", "git", "--no-banner", "--no-color", "--config", ".gitleaks.toml", "--redact", "--verbose",
                               "--exit-code", "1", f"--log-opts={options}", "."], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(scan.stdout, flush=True)
        if scan.returncode:
            sys.exit(f"Gitleaks ended with {scan.returncode}.")
        problem = secret_scan_problem(scan.stdout, needs_commits=options == SECRET_SCANS[0][1])
        if problem:
            sys.exit(f"Not a scan of the history: {problem}.")
    return 0


def secret_scan_problem(output, needs_commits):
    """Gitleaks 8.30.1 ends with 0 and `no leaks found` also when git fails, and then only its output says so."""
    if re.search(r"(?m)^\S+ (ERR|FTL|PNC) ", output):
        return "Gitleaks reports an error"
    scanned = re.search(r"(?m) (\d+) commits scanned\.", output)
    if not scanned:
        return "Gitleaks does not say how many commits it read"
    # Merges that add nothing of their own are not counted: there may be none.
    return "no commit was read" if needs_commits and scanned[1] == "0" else None


def database_date(log):
    """The date that scan-images.sh prints. Older trees do not print it, and may have used a copy a day old."""
    found = re.search(r"(?m)^Vulnerability database: (.+)$", log)
    return found[1] if found else "of unknown date"


def backend_problem(tests):
    if "failed" in tests.values():
        return "reports disagree with Maven"
    return None if "passed" in tests.values() else "no test ran"


def test_results(checkout):
    """Identifier -> passed, failed or skipped, from every Surefire and Failsafe report of the checkout."""
    results = {}
    for report in sorted(checkout.glob("backend/**/target/*-reports/TEST-*.xml")):
        for case in ET.parse(report).getroot().iter("testcase"):
            status = "passed"
            if case.find("skipped") is not None:
                status = "skipped"
            elif case.find("failure") is not None or case.find("error") is not None:
                status = "failed"
            identifier = f"{case.get('classname')}#{case.get('name')}"
            number = 2
            while identifier in results:
                identifier, number = f"{case.get('classname')}#{case.get('name')} ({number})", number + 1
            results[identifier] = status
    return results


class Run:
    def __init__(self, tree, commit, options):
        self.tree, self.commit = tree, commit
        self.directory = STATE / tree[:16]
        self.results = self.directory / "results"
        self.results.mkdir(parents=True, exist_ok=True)
        self.tools = toolchain(commit)
        self.key = hashlib.sha256(json.dumps(self.tools, sort_keys=True).encode()).hexdigest()[:12]
        self.options = options
        self.processes = set()
        self.lock = threading.Lock()
        self.checkouts = threading.Lock()
        self.stopping = False
        self.executed = set()

    def record(self, stage):
        try:
            record = json.loads((self.results / f"{stage}.json").read_text())
        except (OSError, ValueError):
            return None
        return record if record["tree"] == self.tree and record["tools"] == self.key else None

    def passed(self, stage):
        record = self.record(stage)
        if record and stage == "backend" and getattr(self.options, "forks", None) == 0 and record["forks"] != 0:
            return False  # asked for the command of ci.yml, recorded with another
        if record and stage in DAILY and record["day"] != today():
            return False
        if stage in NEVER_REUSED and stage not in self.executed:
            return False
        return bool(record and record["passed"])

    def checkout(self, name):
        path = self.directory / name
        with self.checkouts:  # git worktree add is not safe beside itself
            if not (path / ".git").exists():
                shutil.rmtree(path, ignore_errors=True)
                git("worktree", "prune")
                git("worktree", "add", "--quiet", "--force", "--detach", str(path), self.commit)
            elif git("rev-parse", "HEAD", cwd=path) != self.commit:
                # Another commit with the same tree: no file changes, but the history that is scanned does.
                git("checkout", "--quiet", "--detach", self.commit, cwd=path)
        # The tests may only see the tree they are recorded for.
        if git("status", "--porcelain", cwd=path) or tree_of_checkout(path) != self.tree:
            raise RuntimeError(f"{path} is not a clean checkout of {self.tree}")
        return path

    def environment(self, stage):
        environment = {**os.environ, **dict(stage.variables)}
        if stage.lab:
            port = 20000 + 100 * stage.lab
            environment.update(IDV_LAB_PROJECT=f"identivyr-v{stage.lab}", IDV_LAB_KEYCLOAK_PORT=str(port + 80),
                               IDV_LAB_PLATFORM_DB_PORT=str(port + 32), IDV_LAB_APPROVAL_DB_PORT=str(port + 33),
                               IDV_LAB_EXECUTOR_DB_PORT=str(port + 34),
                               IDV_LAB_CORE_PORT=str(port + 8), IDV_LAB_INGEST_PORT=str(port + 43),
                               IDV_LAB_MIDPOINT_PORT=str(port + 90))
        return environment

    def call(self, command, cwd, environment, log, timeout, marker=None):
        if "/" in command[0] and not Path(command[0]).is_absolute():
            command = (str(cwd / command[0]), *command[1:])
        log.write(f"\n$ {' '.join(command)}\n")
        log.flush()
        # A session of its own, so that whatever the command leaves behind can be ended with it.
        process = subprocess.Popen(command, cwd=cwd, env=environment, stdout=log, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, start_new_session=True)
        with self.lock:
            self.processes.add(process)
        if marker:
            note(marker, process=process.pid, started=start_time(process.pid))
        try:
            return process.wait(timeout)
        except subprocess.TimeoutExpired:
            log.write(f"\nTIMEOUT after {timeout} s\n")
            return f"{TIMED_OUT} after {timeout} s"
        finally:
            end_session(process)
            with self.lock:
                self.processes.discard(process)

    def execute(self, stage):
        if stage.lab:
            # From nothing, as in CI: secrets or a PKI left half made by a failed lab would fail this one too.
            remove_checkout(self.directory / stage.name)
        checkout = self.checkout(stage.name if stage.lab else "main")
        log_path = self.results / f"{stage.name}.log"
        record_path = self.results / f"{stage.name}.json"
        record_path.unlink(missing_ok=True)  # an interrupted stage leaves no result
        environment = self.environment(stage)
        started, day, executed = time.time(), today(), []
        marker = STATE / "running" / f"{stage.name}.json"
        marker.parent.mkdir(parents=True, exist_ok=True)
        # Written before anything starts and deleted when nothing is left: what recover() works from.
        note(marker, stage=stage.name, checkout=str(checkout), process=None)
        with open(log_path, "w", encoding="utf-8") as log:
            if stage.lab:
                for target in JARS:
                    shutil.copytree(self.directory / "main" / target, checkout / target, dirs_exist_ok=True,
                                    ignore=lambda d, names: [n for n in names if not n.endswith(".jar")])
            if stage.name == "backend":
                self.prepare_backend(checkout)
            for name in stage.leaves:
                (checkout / name).unlink(missing_ok=True)  # of an earlier run
            status = 0
            for command in stage.commands:
                if self.stopping:
                    break
                directory, arguments = command(checkout) if callable(command) else command
                executed.append(arguments)
                result = self.call(arguments, checkout / directory, environment, log, stage.timeout, marker)
                if result and (not status or str(status).startswith(TIMED_OUT)):
                    status = result  # a check that failed says more than one that had no time
                if status and not stage.every:
                    break
            missing = [name for name in stage.leaves if not (checkout / name).is_file()]
            if missing and not status:
                status = f"did not write {', '.join(missing)}"
                log.write(f"\nThe stage {status}\n")
            if status and stage.teardown:
                log.write(f"\nThe stage failed (exit {status}); its lab is removed.\n")
                capture_containers(environment["IDV_LAB_PROJECT"], log)
                for command in stage.teardown:
                    self.call(command, checkout, environment, log, 300, marker)
        record = {"stage": stage.name, "tree": self.tree, "commit": self.commit, "tools": self.key, "toolchain": self.tools,
                  "passed": status == 0, "exit": status, "seconds": round(time.time() - started, 1), "finished": int(time.time()), "day": day}
        # Python's own count: a test that skips itself for a missing tool must be seen.
        counts, problem = python_tests(executed, log_path.read_text(encoding="utf-8", errors="replace"))
        if counts:
            record["python"] = counts
        if stage.name == "images":
            record["database"] = database_date(log_path.read_text(encoding="utf-8", errors="replace"))
        if stage.name == "backend":
            tests = test_results(checkout)
            record.update(tests=tests, forks=self.options.forks)
            self.keep_durations(checkout)
            problem = backend_problem(tests)
        if status == 0 and problem:
            record.update(passed=False, exit=problem)
        if self.stopping:
            return None
        marker.unlink()
        temporary = record_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(record, indent=1))
        temporary.replace(record_path)
        self.executed.add(stage.name)
        return record

    # Failsafe's `balanced` order starts the longest classes first, from the durations it recorded last time.
    def prepare_backend(self, checkout):
        for report in checkout.glob("backend/**/target/*-reports"):
            shutil.rmtree(report)
        for saved in (STATE / "durations").glob(".surefire-*"):
            shutil.copy(saved, checkout / "backend/apps/core-app" / saved.name)

    def keep_durations(self, checkout):
        (STATE / "durations").mkdir(exist_ok=True)
        for saved in checkout.glob("backend/apps/core-app/.surefire-*"):
            shutil.copy(saved, STATE / "durations" / saved.name)
        for saved in checkout.glob("backend/**/.surefire-*"):
            saved.unlink()  # keeps the checkout clean

    def stop(self):
        self.stopping = True
        with self.lock:
            for process in self.processes:
                end_session(process)


def stop_when_interrupted(run):
    def interrupted(*_):
        # A second signal would wait, in this same thread and for ever, for the lock that the first one holds.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        run.stop()
        print("\nInterrupted. The same command continues from here; its labs are removed first.", flush=True)
        os._exit(130)

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)


def tree_of_checkout(path):
    return git("rev-parse", "HEAD^{tree}", cwd=path)


def note(path, **facts):
    """Adds facts to a small JSON file, which is never seen half written."""
    try:
        facts = {**json.loads(path.read_text()), **facts} if "stage" not in facts else facts
    except (OSError, ValueError):
        pass
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(facts))
    temporary.replace(path)


def process_status(pid):
    """(session, start time) of a process, or None. A process id is reused; with its start time it is not."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return None if fields[0] == "Z" else (int(fields[3]), int(fields[19]))
    except (OSError, IndexError):
        return None


def start_time(pid):
    status = process_status(pid)
    return status and status[1]


def session_members(leader, started):
    """The processes still in the session of a command of ours. If its id is now another process's, none are."""
    now = process_status(leader)
    if now and now[1] != started:
        return []
    pids = [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()]
    return [p for p in pids if (process_status(p) or (None,))[0] == leader]


def recover(run, all_stages):
    """Ends what a killed or interrupted run left: its processes, then its labs, whatever tree they were for.
    Refuses to go on if something survives: it would hold a port or change a checkout under the new run."""
    for marker in sorted((STATE / "running").glob("*.json")):
        left = json.loads(marker.read_text())
        print(f"Cleaning up after an interrupted run: {left['stage']}", flush=True)
        if left.get("process"):
            for sig in (signal.SIGTERM, signal.SIGKILL):
                for pid in session_members(left["process"], left["started"]):
                    try:
                        os.kill(pid, sig)
                    except ProcessLookupError:
                        pass
                for _ in range(50):
                    if not session_members(left["process"], left["started"]):
                        break
                    time.sleep(0.1)
            if session_members(left["process"], left["started"]):
                sys.exit(f"Processes of the interrupted {left['stage']} do not end: {session_members(left['process'], left['started'])}")
        stage = next((s for s in all_stages if s.name == left["stage"]), None)
        checkout = Path(left["checkout"])
        if stage and stage.lab and checkout.exists():
            environment = run.environment(stage)
            log_path = run.results / f"{stage.name}.cleanup.log"
            with open(log_path, "w", encoding="utf-8") as log:
                for command in stage.teardown:
                    run.call(command, checkout, environment, log, 300)
            project = environment["IDV_LAB_PROJECT"]
            if lab_containers(project):
                sys.exit(f"The interrupted {stage.name} could not be removed ({', '.join(lab_containers(project))}): see {log_path}")
        # Ignored files may be half written (a PKI, compiled classes, node_modules), and git does not see them.
        remove_checkout(checkout)
        marker.unlink()


def remove_checkout(path):
    if STATE not in path.parents:
        sys.exit(f"{path} is not a checkout of this program: not removed")
    if path.exists():
        shutil.rmtree(path)  # an error stops the run: half a checkout is what this is meant to prevent


def end_session(process):
    """Ends every process of the command's session: a lab that failed may have left a core on its port."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        for _ in range(20):
            process.poll()
            time.sleep(0.05)
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                return


def lab_containers(project):
    return subprocess.run(["docker", "ps", "-a", "--filter", f"name=^{project}-", "--format", "{{.Names}}"],
                          capture_output=True, text=True).stdout.split()


def capture_containers(project, log):
    """The last lines of the lab's containers, which the teardown is about to remove (never their configuration)."""
    for name in lab_containers(project):
        log.write(f"\n--- {name}\n")
        log.flush()
        subprocess.run(["docker", "logs", "--tail", "60", name], stdout=log, stderr=subprocess.STDOUT)


def schedule(run, wanted, all_stages, parallel):
    """Runs the stages that have not passed. A stage marked alone runs with nothing beside it."""
    by_name = {s.name: s for s in all_stages}
    pending = [s for s in all_stages if s.name in wanted and not run.passed(s.name)]
    for stage in list(pending):
        for need in stage.needs:
            # The jars and the SBOM are files in the main checkout: a recorded pass is enough only while they exist.
            if by_name[need] not in pending and not (run.passed(need) and artefacts_exist(run, need)):
                pending.insert(0, by_name[need])
    done, failed, running = set(), set(), {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
        while pending or running:
            for stage in list(pending):
                if any(n in failed for n in stage.needs):
                    print(f"  not run   {stage.name}: needs {', '.join(stage.needs)}", flush=True)
                    failed.add(stage.name)
                    pending.remove(stage)
                    continue
                waits = any(p.name in stage.needs for p in pending) or any(s.name in stage.needs for s in running.values())
                exclusive = any(s.alone for s in running.values()) or (stage.alone and running)
                # `main` is one checkout and one Maven build directory: its Maven stages take turns.
                conflict = {stage.name, *(s.name for s in running.values())} >= {"jars", "backend"}
                if waits or exclusive or conflict or len(running) >= parallel:
                    continue
                print(f"  started   {stage.name}", flush=True)
                running[pool.submit(run.execute, stage)] = stage
                pending.remove(stage)
            if not running:
                continue
            for future in concurrent.futures.wait(running, return_when=concurrent.futures.FIRST_COMPLETED).done:
                stage = running.pop(future)
                try:
                    record = future.result()
                except Exception as error:  # an error of this program fails the stage, never passes it
                    print(f"  error     {stage.name}: {error}", flush=True)
                    record = None
                if record and record["passed"]:
                    done.add(stage.name)
                    print(f"  passed    {stage.name} ({record['seconds']:.0f} s)", flush=True)
                else:
                    failed.add(stage.name)
                    result = outcome(record) if record else "FAILED"
                    limit = f" after {stage.timeout} s" if result == "TIMED OUT" else ""
                    print(f"  {result:<9} {stage.name}{limit}: {run.results / (stage.name + '.log')}", flush=True)
    return not failed


def outcome(record):
    """What the table and the list call a stage that has a result. Only `passed` counts as a pass."""
    if record["passed"]:
        return "passed"
    # A test that failed before the limit is a failure, whatever ended the stage.
    failed = "failed" in (record.get("tests") or {}).values()
    return "TIMED OUT" if str(record["exit"]).startswith(TIMED_OUT) and not failed else "FAILED"


def artefacts_exist(run, stage):
    patterns = {"jars": [f"{t}/*-exec.jar" for t in JARS], "backend": ["backend/target/identivyr-backend-build.cdx.json"]}
    return all(any((run.directory / "main").glob(p)) for p in patterns[stage])


def summary(run, all_stages):
    print(f"\nTree {run.tree} (commit {run.commit[:12]})\n\n| Stage | Result | Time | Detail |\n| --- | --- | --- | --- |")
    for stage in all_stages:
        record = run.record(stage.name)
        if not record:
            print(f"| {stage.name} | not run | | |")
            continue
        if record["passed"] and stage.name in DAILY and record["day"] != today():
            print(f"| {stage.name} | expired | | passed on {record['day']}: valid on that day only |")
            continue
        if record["passed"] and stage.name in NEVER_REUSED and stage.name not in run.executed:
            print(f"| {stage.name} | not run | | passed on {record['day']}: every run scans the history again |")
            continue
        detail = ""
        if record.get("tests"):
            values = list(record["tests"].values())
            detail = f"{len(values)} tests, {values.count('skipped')} skipped, {values.count('failed')} failed" \
                     + (", as in ci.yml" if record["forks"] == 0 else f", {record['forks']} JVMs")
        elif record.get("python"):
            detail = "{} tests, {} skipped".format(*record["python"])
        if record.get("database"):
            detail += f"{', ' if detail else ''}vulnerability database {record['database']}"
        print(f"| {stage.name} | {outcome(record)} | {record['seconds']:.0f} s | {detail} |")


def command_run(options):
    if os.geteuid() == 0:
        sys.exit("Run it as an ordinary user: for root no file is read-only, and a test of the HR connector rightly fails.\n"
                 "In a cloud container use tools/validation/cloud.sh.")
    STATE.mkdir(parents=True, exist_ok=True)
    # One run at a time: the labs' ports and projects are the same for every tree. The system frees the lock of a
    # killed run, and the processes it started do not inherit it.
    lock = open(STATE / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("Another run is in progress in this directory.")
    commit = git("rev-parse", "--verify", f"{options.ref}^{{commit}}")
    if options.ref == "HEAD" and git("status", "--porcelain"):
        print("note: uncommitted changes are not part of what is validated")
    run = Run(tree_of(commit), commit, options)
    all_stages = stages(options.forks)
    names = [s.name for s in all_stages]
    wanted = options.stages.split(",") if options.stages else names
    unknown = [w for w in wanted if w not in names]
    if unknown:
        sys.exit(f"unknown stages: {', '.join(unknown)} (known: {', '.join(names)})")
    kept = [w for w in wanted if run.passed(w)]
    if kept:
        print(f"Already passed on this tree: {', '.join(kept)}")

    stop_when_interrupted(run)
    recover(run, all_stages)
    started = time.time()
    ok = schedule(run, wanted, all_stages, options.parallel)
    summary(run, all_stages)
    print(f"\nWall time of this run: {time.time() - started:.0f} s")
    ok = ok and all(run.passed(w) for w in wanted)
    missing = [n for n in names if not run.passed(n)]
    print("COMPLETE: every stage has passed on this tree." if not missing
          else f"NOT COMPLETE: {', '.join(missing)} not passed on this tree.")
    return 0 if ok else 1


def command_status(options):
    commit = git("rev-parse", "--verify", f"{options.ref}^{{commit}}")
    run = Run(tree_of(commit), commit, options)
    summary(run, stages(0))
    return 0


def command_compare(options):
    sets = []
    for ref in (options.a, options.b):
        path = STATE / tree_of(ref)[:16] / "results" / "backend.json"
        if not path.exists():
            sys.exit(f"no backend result for {ref}: run it first")
        sets.append(json.loads(path.read_text())["tests"])
    a, b = sets
    differences = [f"- {t} ({a[t]})" for t in sorted(a.keys() - b.keys())] + [f"+ {t} ({b[t]})" for t in sorted(b.keys() - a.keys())] \
        + [f"~ {t}: {a[t]} -> {b[t]}" for t in sorted(a.keys() & b.keys()) if a[t] != b[t]]
    for name, tests in zip((options.a, options.b), sets):
        print(f"{name}: {len(tests)} tests, {list(tests.values()).count('skipped')} skipped")
    print("\n".join(differences) if differences else "Same tests, same results.")
    return 1 if differences else 0


def affected(paths):
    """Maven modules and other stages for a set of changed paths. An unknown path selects everything."""
    modules, chosen = set(), set()
    for path in paths:
        module = re.match(r"backend/((?:modules|apps|platform)/[^/]+|architecture-tests)/", path)
        if module:
            modules.add(module[1])
        elif path.startswith("backend/"):
            modules.add("*")
        elif path.startswith("infra/"):
            chosen.add("infra")
            if path.startswith("infra/admin-plane/"):
                modules.add("*")
        elif path.startswith("frontend/"):
            chosen.add("frontend")
        elif path.startswith("tools/synthetic-org/"):
            chosen.add("generator")
            modules.add("apps/read-plane-app")  # its tests export real data sets
        elif path.startswith("tools/validation/"):
            chosen.add("runner")
        elif not path.startswith(("docs/", "tools/", "README.md")):
            modules.add("*")
            chosen.update(("frontend", "generator"))
    return modules, chosen


def command_quick(options):
    base = git("merge-base", options.base, "HEAD")
    changed = set(git("diff", "--name-only", base).splitlines()) | set(git("ls-files", "--others", "--exclude-standard").splitlines())
    modules, chosen = affected(changed)
    print(f"{len(changed)} files differ from {options.base}: modules {sorted(modules) or 'none'}, also {sorted(chosen) or 'nothing'}")
    print("QUICK CHECK, not a validation: run `validate.py run` on the final commit. Labs and scans are not included.")
    commands = []
    if modules:
        # -amd: the modules that depend on a changed one are tested too.
        selection = [] if "*" in modules else ["-pl", ",".join(sorted(modules)), "-am", "-amd"]
        directory, arguments = backend(REPOSITORY, options.forks)
        # No duration file is left in the working tree: the order is a fixed one.
        arguments = tuple(a.replace("runOrder=balanced", "runOrder=reversealphabetical") for a in arguments)
        commands.append((directory, (*arguments, *selection, *options.maven)))
    if "frontend" in chosen:
        commands += [("frontend", ("npm", "run", "build")), ("frontend", ("npm", "test"))]
    if "generator" in chosen:
        commands.append((".", (sys.executable, "-m", "unittest", "discover", "-s", "tools/synthetic-org/tests")))
    if "infra" in chosen:
        commands.append((".", (sys.executable, "-m", "unittest", "discover", "-s", "infra/admin-plane/tests")))
    if "runner" in chosen:
        commands.append((".", (sys.executable, "-m", "unittest", "discover", "-s", "tools/validation/tests")))
    for directory, arguments in commands:
        print("$", " ".join(arguments), flush=True)
        if arguments[0].startswith("./"):
            arguments = (str(REPOSITORY / directory / arguments[0]), *arguments[1:])
        status = subprocess.run(arguments, cwd=REPOSITORY / directory).returncode
        if status:
            return status
    return 0


def main():
    cpus = os.cpu_count() or 2
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("ref", nargs="?", default="HEAD")
    run.add_argument("--stages", help="comma-separated; default: all")
    run.add_argument("--forks", type=int, default=min(4, max(1, cpus)), help="JVMs for the backend's tests; 0: exactly as ci.yml runs them")
    run.add_argument("--parallel", type=int, default=max(1, min(4, cpus - 1)), help="stages that run side by side")
    run.set_defaults(function=command_run)
    status = commands.add_parser("status")
    status.add_argument("ref", nargs="?", default="HEAD")
    status.set_defaults(function=command_status)
    commands.add_parser("scan-secrets", help="the stage `secrets`, in the current directory").set_defaults(function=command_scan_secrets)
    compare = commands.add_parser("compare")
    compare.add_argument("a")
    compare.add_argument("b")
    compare.set_defaults(function=command_compare)
    quick = commands.add_parser("quick")
    quick.add_argument("--base", default="origin/main")
    quick.add_argument("--forks", type=int, default=min(4, max(1, cpus)))
    quick.add_argument("maven", nargs="*", help="more Maven arguments, after --")
    quick.set_defaults(function=command_quick)
    options = parser.parse_args()
    # As on main, and always the same: exceptions that are only proposed need IDV_EXCEPTIONS_MODE=review.
    os.environ.setdefault("IDV_EXCEPTIONS_MODE", "accepted-only")
    sys.exit(options.function(options))


if __name__ == "__main__":
    main()
