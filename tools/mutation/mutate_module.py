#!/usr/bin/env python3
"""Mutation runner for one backend module: applies one deliberate fault at a time.

  mutate_module.py MODULE LIST [--workers N] [--only TEXT]

MODULE is a directory under backend/modules or backend (apps/core-app), already built by Maven (target/test-classes
present and up to date). FAULTS may also name a file of src/main/resources, such as a migration. Tests that start a
container need what they need in the build; every fault then has its own. Two files of one name are told apart by the end
of the path (connector-package/Shape.java).
LIST defines FAULTS = [(name, file, old text, new text, expected)] with expected 'killed' or 'survives', FAST and SLOW:
the test classes; SLOW run only when FAST do not see the fault, and may be empty. The sources are never changed: each fault is compiled
into its own temporary directory. JAVA_HOME must be JDK 25. The first build of the class path needs Maven.
Exit status 0 only if the unchanged code passes and every fault has the expected result.
"""

import argparse
import concurrent.futures
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2] / "backend"
CONSOLE = "org.junit.platform:junit-platform-console-standalone:6.1.3"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("module")
    parser.add_argument("list", type=Path)
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    listed = runpy.run_path(str(args.list))
    module = next(d for d in (BACKEND / "modules" / args.module, BACKEND / args.module) if (d / "pom.xml").is_file())
    resources = module / "src/main/resources"
    sources = module / "src/main/java"
    faults = [f for f in listed["FAULTS"] if args.only in f[0]]
    named = {f[1] for f in faults}
    everything = [*sources.rglob("*.java"), *(p for p in resources.rglob("*") if p.is_file())]
    found = {n: [p for p in everything if p.as_posix().endswith("/" + n)] for n in named}
    for name, paths in found.items():
        if len(paths) != 1:
            print(f"{len(paths)} files are called {name}")
            return 1
    texts = {n: (p, p.read_text(encoding="utf-8")) for n, (p,) in found.items()}
    files = [p for p in everything if p.suffix == ".java"]
    if len({f[0] for f in faults}) != len(faults) or len({f[1:4] for f in faults}) != len(faults):
        print("the list has duplicates")
        return 1
    bad = [(name, texts[file][1].count(old)) for name, file, old, _, _ in faults if texts[file][1].count(old) != 1]
    for name, count in bad:
        print(f"NOT APPLICABLE ({count} occurrences): {name}")
    if bad:
        return 1

    work = Path(tempfile.mkdtemp(prefix="mutate-"))
    java = Path(os.environ["JAVA_HOME"]) / "bin"
    subprocess.run(["mvn", "-B", "-q", "dependency:copy", f"-Dartifact={CONSOLE}", f"-DoutputDirectory={work}"],
                   cwd=BACKEND, check=True)
    subprocess.run(["mvn", "-B", "-q", "compile", "dependency:build-classpath", f"-Dmdep.outputFile={work}/cp-${{project.artifactId}}",
                    "-pl", module.relative_to(BACKEND).as_posix(), "-am"], cwd=BACKEND, check=True)
    classpath = (work / f"cp-{module.name}").read_text(encoding="utf-8").strip()
    console = next(work.glob("junit-platform-console-standalone-*.jar"))

    def tests(classes: Path, names: list[str]) -> bool:
        cp = os.pathsep.join([str(classes), str(module / "target/test-classes"), classpath])
        r = subprocess.run([str(java / "java"), "-XX:TieredStopAtLevel=1", f"-Dtests.class.path={cp}", "-jar", str(console), "execute", "--class-path", cp,
                            "--details=none", "--disable-banner", "--fail-fast", *[f"--select-class={n}" for n in names]],
                           cwd=module, capture_output=True, text=True)
        if r.returncode not in (0, 1):
            raise RuntimeError(r.stdout + r.stderr)
        return r.returncode == 0

    def run(fault) -> str:
        name, file, old, new, _ = fault
        directory = Path(tempfile.mkdtemp(dir=work))
        try:
            classes = directory / "classes"
            if resources.is_dir():
                shutil.copytree(resources, classes)
            path = texts[file][0] if file else None
            compile_these = [str(p) for p in files if p != path]
            if file:
                changed = directory / path.name if path.suffix == ".java" else classes / path.relative_to(resources)
                changed.write_text(texts[file][1].replace(old, new), encoding="utf-8")
                compile_these += [str(changed)] if path.suffix == ".java" else []
            compiled = subprocess.run([str(java / "javac"), "-nowarn", "-proc:none", "-parameters", "-d", str(classes), "-cp", classpath, *compile_these],
                                      capture_output=True, text=True)
            if compiled.returncode:
                print(compiled.stderr[:600])
                return "compile"
            if not tests(classes, listed["FAST"]):
                return "killed"
            return "survives" if not listed["SLOW"] or tests(classes, listed["SLOW"]) else "killed"
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    try:
        if run(("unchanged code", "", "", "", "survives")) != "survives":
            print("the unchanged code does not pass")
            return 1
        def one(fault) -> str:
            result = run(fault)
            print(("ok " if result == fault[4] else "!! ") + result.ljust(9), fault[0], flush=True)
            return result

        with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
            results = list(pool.map(one, faults))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{results.count('killed')} detected, {results.count('survives')} not detected, of {len(faults)}")
    return 0 if all(r == f[4] for f, r in zip(faults, results)) else 1


if __name__ == "__main__":
    sys.exit(main())
