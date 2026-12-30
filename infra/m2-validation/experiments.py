#!/usr/bin/env python3
"""IDENTIVYR VR-016: one command for the measurements of v1.0, their raw results and the report. Laboratory only.

  experiments.py list                                              the measurements, and what is left out and why
  experiments.py run OUT [--scale full|reduced] [--only NAME,...]  one after the other, then the report; again: only what is missing
  experiments.py report OUT                                        results.json and report.md, from the raw results alone

Each takes --set v1.0 (the default) or --set scale: one operation after the other at Small, Medium and Large (docs/architecture.md, Large sources).

Every measurement has a script of its own, which this command starts and does not replace. OUT/NAME/N is its attempt number N: run.json says
on which code, machine and versions, with which seed and parameters, when, and how it ended; raw/ and log.txt are what it left, each file with
its SHA-256. Nothing is ever deleted there: a failed attempt stays, and the report counts it.

The exit code is 0 only if every measurement of the list succeeded, at one scale, on one commit without changes, with unchanged files. So it
is not 0 after --only. A reduced run shows that everything works; its numbers are not those of the measurements.

Needs Docker and JAVA_HOME (JDK 25). One run at a time on a machine, and nothing else beside it. Laboratories are placed as their own scripts
say (IDV_LAB_*). What else would change a measurement in the environment (IDV_M2_*, IDV_PG_*, IDV_AD_*) is removed.
"""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import json
import math
import os
import pathlib
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
FORMAT = "identivyr-experiments/1"
SEED = 20261223
HOURS = 3600
# How the laboratories are placed on a machine. They change no measurement, and are recorded.
LABORATORY = ("IDV_LAB_INGEST_BIND", "IDV_LAB_PREBUILT_IMAGES", "IDV_LAB_PROJECT")
# In the repository, because the tests look for its root from where they run, and ignored by git.
WORK = REPOSITORY / ".lab-data"


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


m2 = module("m2_report")


# --- What is measured ------------------------------------------------------------------------------------------------------------------------

class Measure:
    """command(parameters, raw, work) gives the argument list; read(raw) gives the tables of the report, from what was left in raw."""

    def __init__(self, name, title, command, read, full, reduced, seed=None, environment=None, limit=6 * HOURS):
        self.name, self.title, self.command, self.read, self.seed, self.limit = name, title, command, read, seed, limit
        self.environment = environment or (lambda parameters: {})
        self.parameters = {"full": full, "reduced": reduced}


def table(title, head, rows):
    return {"title": title, "head": list(head), "rows": [list(r) for r in rows]}


def campaign(name, title, arguments, full, reduced, read=None, seed=SEED):
    """One call of campaign.sh. Its parameters are the environment variables that it documents."""
    return Measure(name, title, lambda p, raw, work: [str(HERE / "campaign.sh"), arguments[0], str(raw), *arguments[1:]], read or read_campaign, full, reduced, seed,
                   lambda p: {"IDV_M2_SEED": str(seed), **p})


def faults(domain, title, only):
    """The control of the campaigns: is a fault put in on purpose noticed? The size of its own small campaigns is fixed in faults.py."""
    return Measure(f"m2-faults-{domain}", title, lambda p, raw, work: [sys.executable, "-I", str(HERE / "faults.py"), "run", domain, str(raw), "--only", p["only"]],
                   read_faults, {"only": ""}, {"only": only}, 3)


def java(name, title, test, heap, properties, reduced, read, seed=None, own=False):
    """A measurement that is written as a test class of the core. It writes into target/ of its working directory. own: its source is in load/."""
    def command(p, raw, work):
        return [sys.executable, "-I", str(HERE / "experiments.py"), "java", test, *(["--own"] if own else []), "--work", str(work), "--raw", str(raw), "--",
                f"-Xmx{heap}", *(f"-D{k}={v}" for k, v in p.items() if k != "heap")]
    return Measure(name, title, command, read, {"heap": heap, **properties}, {"heap": heap, **properties, **reduced}, seed)


def read_campaign(raw):
    rows, unknown = [], []
    for r in results_of(raw):
        n, answers = sum(r["answers"].values()), r["answers"]
        rows.append((r["target"], r["asked"], r["not_requests"], r["refused"], *(answers[o] for o in m2.OUTCOMES), m2.wrong(r), r["digests"]["questions"][:16], r["digests"]["answers"][:16]))
        unknown += [(r["target"], reason, sum(places.values()), m2.share(answers["UNKNOWN"], n)) for reason, places in sorted(r["unknown"].items())]
    out = [table("Questions and answers", ("Target", "Asked", "No request", "Refused", *m2.OUTCOMES, "Wrong", "Digest of the questions", "Digest of the answers"), rows)] if rows else []
    if unknown:
        out.append(table("UNKNOWN by reason", ("Target", "Reason", "Times", "UNKNOWN, share of all answers of the target"), unknown))
    return out + read_faults(raw)


def results_of(raw):
    """The results of campaign.sh in the common format, each one checked again."""
    found = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(raw.glob("*.json")) if not p.name.startswith(("raw-", "controls-"))]
    return [m2.check(r) for r in found if r.get("format") == m2.FORMAT]


def controls_of(raw):
    return [c for p in sorted(raw.glob("controls-*.json")) for c in json.loads(p.read_text(encoding="utf-8"))]


def read_faults(raw):
    rows = [(c["part"], c["fault"], c["wrong"], "yes" if c["detected"] else "no", "yes" if c["expected"] else "no") for c in controls_of(raw)]
    return [table("Faults put in on purpose", ("Part", "Fault", "Wrong answers", "Noticed", "Expected"), rows)] if rows else []


def read_forward_kubernetes(raw):
    out = []
    for p in sorted(raw.glob("forward-kubernetes-*.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        out += [table(f"kube-apiserver {r['server']}, beside the direct evaluator", ("Answers", "Number"), sorted(r["beside the direct evaluator"].items())),
                table(f"kube-apiserver {r['server']}, beside the server", ("Source", "Answer, and what the server does", "Number"),
                      [(source, what, n) for source, counts in r["beside the server"].items() for what, n in counts.items()]),
                table(f"kube-apiserver {r['server']}, in all", ("What", "Number"), [("samples", r["samples"]), ("real requests", r["real requests"]), ("wrong", len(r["wrong"])),
                                                                               ("deviations from ADR-055 B6", len(r["deviations from B6"]))])]
    return out


def read_forward_postgresql(raw):
    lines = [line.partition("\t")[::2] for line in (raw / "forward-postgresql.tsv").read_text(encoding="utf-8").splitlines()]
    return [table("Beside the direct evaluator and the servers", ("What", "Value"), [(k, int(v) if v.isdigit() else v) for k, v in lines
                                                                                   if k.startswith(("API: ", "questions", "samples", "servers", "WRONG", "digest"))])]


def read_beside_direct(raw):
    """The campaign of Kubernetes with every sample through the whole way: here it matters what the API answers beside the direct evaluator."""
    r = json.loads(next(raw.glob("raw-kubernetes-*.json")).read_text(encoding="utf-8"))
    return [table(f"kube-apiserver {r['server']}, beside the direct evaluator", ("Answers", "Number"), [*sorted(r["end_to_end"]["answers_of_the_api"].items()), ("findings", r["findings"])])]


def read_latency(raw):
    rows = []
    for r in json.loads((raw / "access-latency.json").read_text(encoding="utf-8")):
        for what in ("httpSeconds", "loadSeconds", "evaluationSeconds", "heapPeakMiB"):
            rows.append((r["size"], r["objects"], r["relationships"], r["questions"], what, r[what]["p50"], r[what]["p95"], r[what]["max"]))
    return [table("One question at a time", ("Size", "Objects", "Relationships", "Questions", "Quantity", "Median", "95%", "Most"), rows)]


def read_load(raw):
    left = json.loads((raw / "sustained-load.json").read_text(encoding="utf-8"))
    times, counts = [], []
    for c in left["cases"]:
        times += [(c["case"], what, t["n"], t["p50"], t["p95"], t["max"]) for what, t in c.get("times", {}).items()]
        counts += [(c["case"], what, n) for what, n in [*c.get("counts", {}).items(), *((k, v) for k, v in c.items() if k not in ("case", "times", "counts"))]]
    return [table("Times in seconds", ("Case", "What", "Number", "Median", "95%", "Most"), times), table("Counts", ("Case", "What", "Value"), counts),
            table("Wrong", ("What",), [(w,) for w in left["wrong"]])]


def read_markdown(raw):
    """The tables that the older measurements write themselves, as they are, each under the last heading before it."""
    out = []
    for p in sorted(raw.glob("*.md")):
        heading, rows, said = p.stem, [], []
        for line in [*p.read_text(encoding="utf-8").splitlines(), ""]:
            if line.startswith("|"):
                rows.append([c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))])
                continue
            if len(rows) > 2:
                out.append(table(heading, rows[0], rows[2:]))
            rows = []
            if line.startswith("#"):
                heading = line.lstrip("# ").strip()
            elif line.strip():
                said.append((line.strip(),))
        if said and out:
            out.append(table(f"{p.name}, what it says beside its tables", ("Text",), said))
    return out


def measures():
    pg = "PostgreSQL 16, 17, 18 and 19"
    direct = {"IDV_M2_K8S_SAMPLES": "1000", "IDV_M2_K8S_EVERY": "50"}, {"IDV_M2_K8S_SAMPLES": "50", "IDV_M2_K8S_EVERY": "50"}
    steps = {"IDV_M2_K8S_POTENTIAL": "200"}, {"IDV_M2_K8S_POTENTIAL": "10"}
    clusters = {"IDV_M2_PG_SAMPLES": "50", "IDV_M2_PG_PUBLISHED": "15"}, {"IDV_M2_PG_SAMPLES": "2", "IDV_M2_PG_PUBLISHED": "1"}
    roles = {"IDV_M2_PG_POTENTIAL": "25"}, {"IDV_M2_PG_POTENTIAL": "2"}
    out = []
    # Gate 5 of M2-13 asks for the same campaign twice.
    for again, said in (("", ""), ("-again", ", the same again")):
        out += [campaign(f"m2-kubernetes-1.37{again}", f"Kubernetes 1.37.0, direct access{said}", ("kubernetes", "v1.37.0"), *direct),
                campaign(f"m2-kubernetes-potential-1.37{again}", f"Kubernetes 1.37.0, one more step{said}", ("kubernetes-potential", "v1.37.0"), *steps),
                campaign(f"m2-postgresql{again}", f"{pg}, privileges{said}", ("postgresql",), *clusters),
                campaign(f"m2-postgresql-potential{again}", f"{pg}, one more step{said}", ("postgresql-potential",), *roles),
                campaign(f"m2-postgresql-rows{again}", f"{pg}, rows{said}", ("postgresql-rows",), *clusters),
                campaign(f"m2-active-directory{again}", f"Active Directory on Samba, not Windows{said}", ("active-directory",),
                         {"IDV_M2_AD_GENERATED": "120 120", "IDV_M2_AD_FAULTS": "no" if again else "yes"}, {"IDV_M2_AD_GENERATED": "20 20", "IDV_M2_AD_FAULTS": "no"})]
    out += [campaign("m2-kubernetes-1.36", "Kubernetes 1.36.8, direct access", ("kubernetes", "v1.36.8"), *direct),
            campaign("m2-kubernetes-potential-1.36", "Kubernetes 1.36.8, one more step", ("kubernetes-potential", "v1.36.8"), *steps),
            faults("kubernetes", "Faults: Kubernetes, direct access", "names ignored"), faults("kubernetes-potential", "Faults: Kubernetes, one more step", "managing pods"),
            faults("postgresql", "Faults: PostgreSQL, privileges", "public-ignored"), faults("postgresql-potential", "Faults: PostgreSQL, one more step", "ADMIN is not needed"),
            faults("postgresql-rows", "Faults: PostgreSQL, rows", "FORCE")]
    # Not named m2-: m2_report.py does not count these, and their thresholds are none of its gates.
    seen = {"IDV_M2_K8S_FORWARD": "100"}, {"IDV_M2_K8S_FORWARD": "5"}
    out += [campaign("forward-kubernetes-beside-direct", "Kubernetes 1.37.0, the answers of the API beside the direct evaluator", ("kubernetes", "v1.37.0"),
                     {"IDV_M2_K8S_SAMPLES": "60", "IDV_M2_K8S_EVERY": "1"}, {"IDV_M2_K8S_SAMPLES": "3", "IDV_M2_K8S_EVERY": "1"}, read_beside_direct),
            campaign("forward-kubernetes-1.37", "Kubernetes 1.37.0, the additional step in the answers of the API", ("kubernetes-forward", "v1.37.0"), *seen, read_forward_kubernetes),
            campaign("forward-kubernetes-1.36", "Kubernetes 1.36.8, the additional step in the answers of the API", ("kubernetes-forward", "v1.36.8"), *seen, read_forward_kubernetes, SEED + 1),
            campaign("forward-postgresql", f"{pg}, the additional step in the answers of the API", ("postgresql-forward",), {"IDV_M2_PG_FORWARD": "20"}, {"IDV_M2_PG_FORWARD": "2"},
                     read_forward_postgresql),
            faults("kubernetes-forward", "Faults: Kubernetes, the answers of the API", "only the direct"),
            faults("postgresql-forward", "Faults: PostgreSQL, the answers of the API", "only the direct")]
    sizes, small = "small,medium", "small"
    out += [java("access-latency", "One question about access over HTTP (GT1)", "AccessLatencyIT", "512m", {"identivyr.access.latency": "40"}, {"identivyr.access.latency": "5"},
                 read_latency, SEED)]
    for name, title, test, key, full, reduced in (
            ("projection", "Reading the projection", "ProjectionPerformanceIT", "identivyr.projection.performance", sizes, small),
            ("publication", "One publication", "PublicationPerformanceIT", "identivyr.publication.performance", "medium:one,medium:sliced", "small:one,small:sliced"),
            ("identity", "Evaluation of the identities", "IdentityPerformanceIT", "identivyr.identity.performance", sizes, small),
            ("forward", "One question about access, without HTTP", "ForwardPerformanceIT", "identivyr.forward.performance", sizes, small),
            ("inverse", "One question about who has an access", "InversePerformanceIT", "identivyr.inverse.performance", sizes, small)):
        out.append(java(f"{name}-performance", title, test, "3420m", {key: full}, {key: reduced}, read_markdown))
    for sources, publishers in ((4, 1), (4, 2), (8, 1)):
        out.append(java(f"sustained-load-{sources}-sources-{publishers}-publisher{'s' * (publishers > 1)}",
                        f"{sources} Medium sources deliver together while people ask, {publishers} publisher{'s' * (publishers > 1)}", "SustainedLoadIT", "512m",
                        {"identivyr.load.sources": str(sources), "identivyr.load.workers": str(publishers), "identivyr.load.short": "false" if (sources, publishers) == (4, 1) else "true",
                         "identivyr.load.seconds": "40,60,150"},
                        {"identivyr.load.sources": "2" if sources == 8 else "1", "identivyr.load.short": "true", "identivyr.load.seconds": "20,0,0"}, read_load, 7, own=True))
    return out


def publications(log):
    """Seconds from the receipt of a run to its publication, by the operation that delivered it, from the core's own log. What the database gives (closed_at) is of
    before the commit, and a commit at Large takes minutes. A run may be published after the client gave up, while the next operation goes on."""
    out, began = {}, []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if m := re.fullmatch(r"SCALE (.*) (20\d\d-\S+)", line):
            began.append((moment(m[2]), m[1]))
        elif (m := re.search(r"PUBLISHED by attempt \d+ in \d+ ms, (\d+) ms after its receipt", line)) and (at := re.search(r'"@timestamp":"([^"]+)"', line)):
            received = moment(at[1]) - int(m[1]) / 1000
            # The core says it an instant after it took the time.
            if name := next((n for start, n in reversed(began) if start <= received + 0.001), None):
                out.setdefault(name, []).append(int(m[1]) / 1000)
    return out


def moment(text):
    """Java writes nanoseconds."""
    return datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")).timestamp()


def nearest(values):
    """Median, 95% and most, by nearest rank."""
    v = sorted(values)
    return [v[math.ceil(q * len(v)) - 1] for q in (0.5, 0.95, 1)]


def read_scale(raw):
    """What finished, what was refused and by which limit. A threshold that is not reached is a result, and it is said."""
    left = json.loads((raw / "scale.json").read_text(encoding="utf-8"))
    if left["wrong"]:
        raise ValueError(f"wrong: {left['wrong'][:3]}")
    if not all(o["outcomes"] for o in left["operations"]):
        raise ValueError("an operation without an outcome")
    if not left["operations"]:
        return []
    size = f"{left['namespaces']} x {left['accounts']} accounts, {left['employees'] + left['users']} people and users"
    ended, times, memory = [], [], []
    published = publications(raw.parent / "log.txt")
    for o in left["operations"]:
        # The field of the measurement is the time until closed_at. The threshold is for the whole publication.
        if "publication" in o["times"]:
            o["times"]["publication without its commit"] = o["times"].pop("publication")
        if mine := published.get(o["operation"]):
            p50, p95, most = nearest(mine)
            o["times"]["publication"] = {"n": len(mine), "p50": p50, "p95": p95, "max": most}
        name, threshold = o["operation"], next((t for start, t in THRESHOLDS if o["operation"].startswith(start)), None)
        refused = {k: v for k, v in o["outcomes"].items() if k.startswith(("refused", "no answer", "not published"))}
        ended += [(name, k, v) for k, v in o["outcomes"].items()]
        for what, t in o["times"].items():
            reached = "-"
            if threshold and what == threshold[0]:
                reached = f"{'yes' if t['p95'] <= threshold[1] and not refused else 'NO'}: {threshold[1]} s"
            times.append((name, what, t["n"], t["p50"], t["p95"], t["max"], reached))
        if threshold and threshold[0] not in o["times"]:
            times.append((name, threshold[0], 0, "-", "-", "-", f"NO: none finished, {threshold[1]} s"))
        memory.append((name, o["heapPeakMiB"], o["heapMostAfterCollectionMiB"], o["databaseMemoryMiB"]))
    whole = [("Resident memory of the core and the client, most, MiB", left["residentMostMiB"]), ("Limit of the heap, MiB", left["maxHeapMiB"]), ("Database at the end, MiB", left["databaseMiB"]),
             *((f"The database logged: {k}", v) for k, v in left["databaseErrors"].items())]
    return [table(f"{size}: how each operation ended", ("Operation", "Outcome", "Times"), ended),
            table(f"{size}: seconds", ("Operation", "What", "Number", "Median", "95%", "Most", "95% within the threshold"), times),
            table(f"{size}: memory in MiB", ("Operation", "Heap in use, most", "Heap after a collection, most", "PostgreSQL without the cache of files, most"), memory), table(f"{size}: in all", ("What", "Value"), whole)]


# Written elsewhere before: NFR-004, the limit of one evaluation of the identities, and how long the read plane waits for a publication.
THRESHOLDS = (("access:", ("one question", 2)), ("correlation", ("one evaluation", 30)), ("cluster:", ("publication", 600)), ("employees:", ("publication", 600)), ("directory:", ("publication", 600)))


REDUCED = {"namespaces": 4, "accounts": 52, "employees": 500, "later": 1, "reads": 1, "identities": 2, "forward": 2, "inverse": 2}


def scale():
    """The protocol of docs/architecture.md, Large sources. Not of v1.0: these change neither the number nor the outcome of measures()."""
    def one(name, title, **p):
        return java(name, title, "ScaleIT", "512m", {f"identivyr.scale.{k}": str(v).lower() for k, v in p.items()},
                    {f"identivyr.scale.{k}": str(min(p[k], most)) for k, most in REDUCED.items() if k in p}, read_scale, 20261224, own=True)
    sizes = (("small", 4, 52, 500, 10, 3), ("medium", 20, 102, 5000, 10, 3), ("large", 40, 510, 50000, 6, 1))
    out = [one(f"scale-{size}{again}", f"{size.capitalize()}, every operation{said}", namespaces=n, accounts=a, employees=e, later=later, reads=reads, identities=20, forward=40, inverse=20,
               wide=size == "large") for again, said in (("", ""), ("-again", ", the same again")) for size, n, a, e, later, reads in sizes]
    out += [one(f"scale-forward-{n}", f"One forward question about {n} namespaces of 102 accounts", namespaces=n, accounts=102, forward=40) for n in (26, 25)]
    out += [one(f"scale-inverse-{n}", f"One inverse question about {n} namespaces of 102 accounts", namespaces=n, accounts=102, inverse=20) for n in (10, 9, 8)]
    # Four employees and six users in ten.
    return out + [one(f"scale-identities-{n}", f"Correlation of {n:,} employees and users", namespaces=1, accounts=2, employees=n * 2 // 5, identities=20) for n in (100000, 75000, 50000, 25000)]


SETS = {"v1.0": measures, "scale": scale}


EXCLUDED = (
    ("tools/e01/measure-baseline.sh (E-01)", "its protocol is about the reference computer; on another machine its numbers are not that result"),
    ("infra/remediation-gate (SG-2)", "a security gate: it passes or does not, and measures nothing"),
    ("infra/kubernetes-lab/volume.py", "needs a cluster: Kind, or the API server of apiserver-lab.sh"),
    ("IdentityInventoryContractIT", "needs a dataset that the laboratory of the admin plane exports; checks a contract"),
    ("ProjectionPlanIT, AsynchronousCompletionUpgradeIT, PublicationCostUpgradeIT", "tests; their optional timings leave no result, only a line in the log"),
    ("Latency of two commits, alternating (results/forward.json)", "compares two commits; every result here is of one"),
    ("Projection at Large", "v1.0 declares limits up to Medium"),
    ("tools/mutation", "asks whether the unit tests notice a fault, and measures no result of the product"),
)


# --- One attempt -----------------------------------------------------------------------------------------------------------------------------

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def said(*command):
    try:
        r = subprocess.run(command, capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip() if r.returncode == 0 else "not available"
    except (OSError, subprocess.TimeoutExpired):
        return "not available"


def code(repository=REPOSITORY):
    """The commit, and the exact content of the working tree, files that nobody added included: two changed trees are not the same code."""
    git = lambda *a, **k: subprocess.run(["git", "-C", str(repository), *a], check=True, capture_output=True, text=True, **k).stdout.strip()
    with tempfile.TemporaryDirectory() as d:
        env = {**os.environ, "GIT_INDEX_FILE": str(pathlib.Path(d) / "index")}
        git("read-tree", "HEAD", env=env)
        git("add", "-A", env=env)
        tree = git("write-tree", env=env)
    return {"commit": git("rev-parse", "HEAD"), "tree": tree, "modified": tree != git("rev-parse", "HEAD^{tree}")}


def machine():
    info = pathlib.Path("/proc/cpuinfo")
    model = re.search(r"model name\s*:\s*(.*)", info.read_text()) if info.exists() else None
    return {"system": f"{platform.system()} {platform.release()} {platform.machine()}", "processor": model.group(1) if model else platform.processor() or "unknown",
            "processors": os.cpu_count(), "memoryMiB": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") >> 20}


def versions():
    java_home = os.environ.get("JAVA_HOME")
    java_said = said(str(pathlib.Path(java_home) / "bin/java") if java_home else "java", "-version").splitlines()
    return {"java": next((line for line in java_said if " version " in line), "not available"), "docker": said("docker", "version", "--format", "{{.Server.Version}}"),
            "python": platform.python_version(), "java options of the environment": java_options() or "none"}


def java_options():
    """Only the options for the virtual machine: what else stands in these variables may be a proxy with its password."""
    return " ".join(o for name in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS") for o in os.environ.get(name, "").split() if o.startswith("-X"))


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def files_of(attempt):
    return {p.relative_to(attempt).as_posix(): digest(p) for p in sorted(attempt.rglob("*")) if p.is_file() and p.name not in ("run.json", "run.json.part")}


def save(attempt, record):
    """Whole or not at all."""
    part = attempt / "run.json.part"
    part.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8", newline="\n")
    part.replace(attempt / "run.json")


def environment(measure, parameters):
    kept = {k: v for k, v in os.environ.items() if not k.startswith(("IDV_M2_", "IDV_PG_", "IDV_AD_"))}
    return {**kept, **measure.environment(parameters)}


def end(process):
    """Everything that the measurement started, and not only its first process: they still write. Scripts get the time to clean up."""
    for sign, wait in ((signal.SIGTERM, 120), (signal.SIGKILL, 10)):
        try:
            os.killpg(process.pid, sign)
            until = time.monotonic() + wait
            while time.monotonic() < until:
                process.poll()
                os.killpg(process.pid, 0)
                time.sleep(0.1)
        except ProcessLookupError:
            break
    process.wait()


def attempt(measure, scale, out, source, about, lock):
    """The measurement keeps the lock too: if this program is killed, it goes on alone, and no other may start beside it.

    Runs one measurement once and returns whether it succeeded. Until its end the record says "running": what is killed stays visible.
    """
    directory = out / measure.name / str(len(attempts(out, measure.name)) + 1)
    raw = directory / "raw"
    raw.mkdir(parents=True)
    parameters = measure.parameters[scale]
    record = {"format": FORMAT, "measure": measure.name, "scale": scale, "parameters": parameters, "seed": measure.seed, "code": source, **about,
              "laboratory": {k: v for k, v in sorted(os.environ.items()) if k in LABORATORY}, "load": os.getloadavg()[0],
              "started": now(), "ended": None, "exit": None, "status": "running", "why": "", "files": {}}
    interrupted = False
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="measure-", dir=WORK) as work, (directory / "log.txt").open("wb") as log:
        command = measure.command(parameters, raw, pathlib.Path(work))
        shown = {str(raw): "RAW", work: "WORK", str(REPOSITORY): "."}
        record["command"] = [next((c.replace(k, v) for k, v in shown.items() if c.startswith(k)), "python3" if c == sys.executable else c) for c in command]
        save(directory, record)
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, cwd=REPOSITORY, env=environment(measure, parameters), start_new_session=True,
                                   pass_fds=[lock.fileno()])
        try:
            process.wait(measure.limit)
        except subprocess.TimeoutExpired:
            end(process)
            record["why"] = f"stopped after {measure.limit} s"
        except KeyboardInterrupt:
            end(process)
            interrupted, record["why"] = True, "interrupted by a person or a signal"
    record.update(ended=now(), exit=process.returncode, files=files_of(directory))
    if not record["why"]:
        record["why"] = f"exit code {process.returncode}" if process.returncode else "" if code() == source else "the code changed during the measurement"
    if not record["why"]:
        record["why"] = tables(measure, raw)[1]
    record["status"] = "interrupted" if interrupted else "failed" if record["why"] else "succeeded"
    save(directory, record)
    if interrupted:
        raise KeyboardInterrupt
    return record["status"] == "succeeded"


def tables(measure, raw):
    """(tables, why there are none)"""
    try:
        found = measure.read(raw)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, m2.Refused) as e:
        return [], f"no readable result: {type(e).__name__}: {e}"
    return (found, "") if any(t["rows"] for t in found) else ([], "no result")


# --- What there is ---------------------------------------------------------------------------------------------------------------------------

def attempts(out, name):
    return sorted((p for p in (out / name).glob("*") if p.is_dir() and p.name.isdigit()), key=lambda p: int(p.name))


def state(out, measure):
    """(status, why, record, tables) of the last attempt. Only one that succeeded, with the files that it left, has tables."""
    done = attempts(out, measure.name)
    if not done:
        return "not run", "", None, []
    try:
        record = json.loads((done[-1] / "run.json").read_text(encoding="utf-8"))
        if record["format"] != FORMAT or record["measure"] != measure.name:
            raise ValueError("the record of something else")
    except (OSError, ValueError, KeyError, TypeError) as e:
        return "altered", f"no readable record: {e}", None, []
    if record["status"] == "running":
        return "interrupted", "it has no end: still running, or killed", record, []
    found = files_of(done[-1])
    if changed := sorted(f for f in found.keys() | record["files"].keys() if found.get(f) != record["files"].get(f)):
        return "altered", f"not as the measurement left it: {', '.join(changed[:5])}", record, []
    if record["status"] != "succeeded":
        return record["status"], record["why"], record, []
    made, why = tables(measure, done[-1] / "raw")
    return ("altered", why, record, []) if why else ("succeeded", "", record, made)


def run(out, scale, names, listed):
    chosen = [m for m in listed if not names or m.name in names]
    if unknown := set(names) - {m.name for m in listed}:
        raise SystemExit(f"unknown: {', '.join(sorted(unknown))}. See: experiments.py list")
    if heap := re.findall(r"-Xm[sx]\S*|-XX:\S*(?:HeapSize|RAMPercentage|RAMFraction)\S*", java_options()):
        raise SystemExit(f"the environment sets the heap of every Java program ({' '.join(heap)}): it would replace the declared one")
    out.mkdir(parents=True, exist_ok=True)
    with (pathlib.Path(tempfile.gettempdir()) / "identivyr-experiments.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit("another run is measuring on this machine") from None
        about = {"machine": machine(), "versions": versions()}
        for i, m in enumerate(chosen, 1):
            source, (status, _, record, _) = code(), state(out, m)
            same = {"code": source, "scale": scale, "parameters": m.parameters[scale], **about}
            if status == "succeeded" and all(record[k] == v for k, v in same.items()):
                print(f"{i}/{len(chosen)} {m.name}: there already", flush=True)
                continue
            print(f"{i}/{len(chosen)} {m.name}: started {now()}", flush=True)
            began = time.monotonic()
            ok = attempt(m, scale, out, source, about, lock)
            print(f"{i}/{len(chosen)} {m.name}: {'succeeded' if ok else 'FAILED: ' + state(out, m)[1]}, {time.monotonic() - began:.0f} s", flush=True)
    return report(out, listed)


# --- The report ------------------------------------------------------------------------------------------------------------------------------

def gates(out, states):
    """(those of M2-13 as they are, those that have to be met), by m2_report.py, on the campaigns that succeeded."""
    results, repeats, controls = [], [], []
    for m, (status, _, _, _) in states:
        if status == "succeeded" and m.name.startswith("m2-"):
            raw = attempts(out, m.name)[-1] / "raw"
            (repeats if m.name.endswith("-again") else results).extend(results_of(raw))
            controls += controls_of(raw)
    if not results:
        return [], []
    shown = m2.gates(results, controls, repeats)
    if all(r["scale"] == "full" for _, (status, _, r, _) in states if status == "succeeded"):
        return shown, shown
    # A small run cannot reach the thresholds, nor try all faults. Everything else it has to meet as well.
    thresholds, m2.DECIDED_AT_LEAST = m2.DECIDED_AT_LEAST, {}
    try:
        binding = m2.gates(results, controls, repeats)
    finally:
        m2.DECIDED_AT_LEAST = thresholds
    return shown, [(g, ok, why) for g, ok, why in binding if not (g.startswith("2.") and (why == "not tried" or why.startswith("0 of 0")) and "not as expected" not in why)]


def report(out, listed):
    states = [(m, state(out, m)) for m in listed]
    problems = [f"{m.name}: {status}{': ' + why if why else ''}" for m, (status, why, _, _) in states if status != "succeeded"]
    records = [r for _, (status, _, r, _) in states if status == "succeeded"]
    codes = sorted({(r["code"]["commit"], r["code"]["tree"], r["code"]["modified"]) for r in records})
    if len(codes) > 1:
        problems.append("the results are from different code and must not be compared: " + ", ".join(f"{c[:12]}{' modified, tree ' + t[:12] if changed else ''}" for c, t, changed in codes))
    if any(changed for _, _, changed in codes):
        problems.append("measured on a tree with changes that are in no commit")
    scales = sorted({r["scale"] for r in records})
    if len(scales) > 1:
        problems.append("the results are of different scales")
    if len({json.dumps([r["machine"], r["versions"]], sort_keys=True) for r in records}) > 1:
        problems.append("the results are from different machines or versions")
    # What was measured before the parameters in this program changed is another measurement.
    problems += [f"{m.name}: its parameters are no longer those of the list" for m, (status, _, r, _) in states if status == "succeeded" and r["parameters"] != m.parameters.get(r["scale"])]
    met, binding = gates(out, states)
    problems += [f"gate not met: {g} ({why})" for g, ok, why in binding if not ok]
    # No time of its own: the same files give the same report.
    left = [{"measure": m.name, "title": m.title, "status": status, "why": why, "attempts": len(attempts(out, m.name)), "record": record, "tables": made}
            for m, (status, why, record, made) in states]
    whole = {"format": FORMAT, "scale": scales, "complete": not problems, "problems": problems, "gates": [{"gate": g, "met": ok, "evidence": why} for g, ok, why in met],
             "measures": left, "excluded": [{"what": what, "why": why} for what, why in EXCLUDED]}
    (out / "results.json").write_text(json.dumps(whole, indent=1) + "\n", encoding="utf-8", newline="\n")
    (out / "report.md").write_text(markdown(whole), encoding="utf-8", newline="\n")
    print(f"{out / 'report.md'}: {'complete' if not problems else 'NOT COMPLETE'}")
    for p in problems:
        print("!!  " + p)
    return 1 if problems else 0


def cell(value):
    text = f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def rows(head, lines):
    return ["| " + " | ".join(map(cell, head)) + " |", "| " + " | ".join("---" for _ in head) + " |", *("| " + " | ".join(map(cell, line)) + " |" for line in lines), ""]


def markdown(whole):
    good = [m for m in whole["measures"] if m["status"] == "succeeded"]
    out = ["# Results of the measurements", "", "Written by `experiments.py report` from the raw results. Do not edit.", ""]
    if whole["problems"]:
        out += [f"**NOT COMPLETE: {len(good)} of {len(whole['measures'])} measurements are there and valid.**", "", *(f"- {cell(p)}" for p in whole["problems"]), ""]
    else:
        out += [f"Complete: {len(good)} measurements, one commit, one machine.", ""]
    if "reduced" in whole["scale"]:
        out += ["**Reduced scale. It shows that every measurement can be made. These numbers are not the results of v1.0.**", ""]
    out += ["## Measurements", ""]
    out += rows(("Measurement", "What", "Status", "Attempts", "Scale", "Commit", "Changed tree", "Started", "Ended"),
                [(f"`{m['measure']}`", m["title"], m["status"] if m["status"] == "succeeded" else f"**{m['status']}**", m["attempts"],
                  *((r["scale"], f"`{r['code']['commit'][:12]}`", "yes" if r["code"]["modified"] else "no", r["started"], r["ended"] or "-") if (r := m["record"]) else ("-",) * 5))
                 for m in whole["measures"]])
    if whole["gates"]:
        out += ["## Gates of M2-13", "", *rows(("Gate", "Met", "Evidence"), [(g["gate"], "yes" if g["met"] else "**no**", g["evidence"]) for g in whole["gates"]])]
        if "reduced" in whole["scale"]:
            out += ["At the reduced scale the thresholds cannot be reached, and only some of the faults are tried. A wrong answer, a fault that is tried and not noticed, or other answers to the same seed make it fail too.", ""]
    for m in good:
        r = m["record"]
        out += [f"## {m['title']}" + (", reduced" if r["scale"] == "reduced" else ""), "", *rows(("Condition", "Value"), [
            ("Measurement", f"`{m['measure']}`, attempt {m['attempts']}"), ("Commit", f"`{r['code']['commit']}`" + (f", modified, tree `{r['code']['tree']}`" if r["code"]["modified"] else "")),
            ("Parameters", ", ".join(f"`{k}={v}`" for k, v in r["parameters"].items())), ("Seed", "none, or fixed in the program" if r["seed"] is None else str(r["seed"])),
            ("Machine", f"{r['machine']['processor']}, {r['machine']['processors']} processors, {r['machine']['memoryMiB']} MiB, {r['machine']['system']}"),
            ("Load of the machine before", f"{r['load']:.2f}"), ("Versions", ", ".join(f"{k}: {v}" for k, v in r["versions"].items())),
            ("Laboratory", ", ".join(f"`{k}={v}`" for k, v in r["laboratory"].items()) or "as the scripts place it"), ("Command", f"`{' '.join(r['command'])}`"),
            ("Time", f"{r['started']} to {r['ended']}")])]
        for t in m["tables"]:
            if t["rows"]:
                out += [f"### {t['title']}", "", *rows(t["head"], t["rows"])]
        out += ["### Files", "", *rows(("File", "SHA-256"), [(f"`{f}`", f"`{d}`") for f, d in r["files"].items()])]
    out += ["## Left out", "", *rows(("What", "Why"), [(e["what"], e["why"]) for e in whole["excluded"]])]
    return "\n".join(out).rstrip("\n") + "\n"


# --- A test class as a measurement -----------------------------------------------------------------------------------------------------------

def run_java(test, own, work, raw, options):
    """Compiles as campaign.sh does and runs the class outside Maven, in a directory of its own: what is left there is of this attempt."""
    backend, core = REPOSITORY / "backend", REPOSITORY / "backend/apps/core-app/target"
    home = pathlib.Path(os.environ["JAVA_HOME"]) / "bin"
    subprocess.run(["./mvnw", "-q", "-DskipTests", "-pl", "apps/core-app,apps/read-plane-app", "-am", "test-compile", "dependency:build-classpath", "-Dmdep.outputFile=target/classpath.txt",
                    "-Dmdep.includeScope=test"], cwd=backend, check=True)
    # Without the comparison of the answers with the description of the API: it is for the tests, and its time would be measured too.
    shutil.copytree(core / "test-classes", work / "tests", ignore=lambda d, names: {"spring.factories"} & set(names))
    path = [str(work / "tests"), str(core / "classes"), *(core / "classpath.txt").read_text().strip().split(os.pathsep)]
    engine = pathlib.Path(next(p for p in path if "junit-platform-engine" in p))
    launcher = engine.parents[2] / "junit-platform-launcher" / engine.parent.name / f"junit-platform-launcher-{engine.parent.name}.jar"
    if not launcher.exists():
        subprocess.run(["./mvnw", "-q", "dependency:get", f"-Dartifact=org.junit.platform:junit-platform-launcher:{engine.parent.name}", "-Dtransitive=false"], cwd=backend, check=True)
    path.append(str(launcher))
    for d in ("classes", "target", "tmp"):
        (work / d).mkdir()
    sources = [HERE / "load/RunMeasure.java", *(sorted((HERE / "load").glob(f"{test}*.java")) if own else [])]
    subprocess.run([str(home / "javac"), "-proc:none", "-parameters", "-cp", os.pathsep.join(path), "-d", str(work / "classes"), *map(str, sources)], check=True)
    r = subprocess.run([str(home / "java"), *options, f"-Djava.io.tmpdir={work / 'tmp'}", "-cp", os.pathsep.join([*path, str(work / "classes")]), "RunMeasure",
                        f"io.identivyr.app.core.projection.{test}"], cwd=work)
    # Keys and passwords of the test are in tmp, which is not kept.
    shutil.copytree(work / "target", raw, dirs_exist_ok=True)
    return r.returncode


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="command", required=True)
    l = s.add_parser("list")
    r = s.add_parser("run")
    r.add_argument("out", type=pathlib.Path)
    r.add_argument("--scale", choices=("full", "reduced"), default="full")
    r.add_argument("--only", default="")
    t = s.add_parser("report")
    t.add_argument("out", type=pathlib.Path)
    for command in (l, r, t):
        command.add_argument("--set", choices=SETS, default="v1.0")
    j = s.add_parser("java")  # used by run
    j.add_argument("test")
    j.add_argument("--own", action="store_true")
    j.add_argument("--work", type=pathlib.Path, required=True)
    j.add_argument("--raw", type=pathlib.Path, required=True)
    j.add_argument("options", nargs="*")
    a = p.parse_args()
    if a.command == "java":
        return run_java(a.test, a.own, a.work, a.raw, a.options)
    listed = SETS[a.set]()
    if a.command == "list":
        for m in listed:
            print(f"{m.name}\n    {m.title}\n    full: {m.parameters['full']}\n    reduced: {m.parameters['reduced']}")
        print("\nLeft out:")
        for what, why in EXCLUDED:
            print(f"{what}\n    {why}")
        return 0
    out = a.out.resolve()
    if a.command == "report":
        if not out.is_dir():
            raise SystemExit(f"{out} is no directory")
        return report(out, listed)
    if out.is_relative_to(REPOSITORY) and subprocess.run(["git", "-C", str(REPOSITORY), "check-ignore", "-q", str(out)]).returncode:
        raise SystemExit("OUT is in the working tree and not ignored: the results would change the code that is measured")
    signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
    try:
        return run(out, a.scale, [n for n in a.only.split(",") if n], listed)
    except KeyboardInterrupt:
        report(out, listed)
        return 130


if __name__ == "__main__":
    sys.exit(main())
