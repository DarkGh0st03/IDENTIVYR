"""Mutation runner: applies one deliberate fault at a time to a copy of the backend and runs the given tests.

usage: python mutate.py [--check] WORKTREE LIST WORKERS MAVEN-ARGUMENTS...
       python mutate.py WORKTREE LIST WORKERS --direct MODULE PACKAGE

LIST defines M = [(name, file under backend/, old text, new text, expected)], expected 'killed' or 'survives'.
A page of docs that tests read is ../docs/NAME.md, and a description of an API ../docs/reference/openapi/NAME.
--check only verifies that every old text occurs exactly once; nothing is built.
--direct is about ten times faster for the unit tests of one module: javac on that module alone, then every *Test class of the
package in one process that ends at the first failure (RunTests.java). It takes the class path from the module's last Maven test
run, so run that first; the other modules are used as built there, and a fault in another module is refused.
WORKTREE is never changed: each worker has its own copy in a new temporary directory. JAVA_HOME must be JDK 25.
Exit code 0 only if the unchanged code passes and every fault has the expected result.
"""
import concurrent.futures, os, pathlib, queue, runpy, shutil, subprocess, sys, tempfile, xml.etree.ElementTree

check = sys.argv[1:2] == ['--check']
argv = sys.argv[2:] if check else sys.argv[1:]
root = pathlib.Path(argv[0]).resolve()
faults = runpy.run_path(argv[1])['M']
assert len({f[1:4] for f in faults}) == len(faults) == len({f[0] for f in faults}), 'the list has duplicates'


def read(path):
    return path.read_bytes().decode('utf-8')


bad = [(n, read(root / 'backend' / f).count(a)) for n, f, a, _, _ in faults if read(root / 'backend' / f).count(a) != 1]
for name, count in bad:
    print(f'NOT APPLICABLE ({count} occurrences): {name}')
print(f'{len(faults) - len(bad)} of {len(faults)} faults apply')
if check or bad:
    sys.exit(1 if bad else 0)

workers, maven = int(argv[2]), argv[3:]
JAVA = os.environ['JAVA_HOME'] + '/bin/'
base = pathlib.Path(tempfile.mkdtemp(prefix='mutate-'))
copies = queue.Queue()
for i in range(workers):
    d = base / f'w{i}'
    shutil.copytree(root / 'backend', d / 'backend', ignore=shutil.ignore_patterns('target'))
    for part in ('admin-plane', 'postgresql-image'):  # the tests build their database from both
        shutil.copytree(root / 'infra' / part, d / 'infra' / part, ignore=shutil.ignore_patterns('.secrets'))
    (d / 'docs/reference').mkdir(parents=True)
    for page in (root / 'docs').glob('*.md'):
        shutil.copy(page, d / 'docs')
    shutil.copytree(root / 'docs/reference/openapi', d / 'docs/reference/openapi')
    copies.put(d)


def direct_setup(module, package):
    """The class path of the last test run of Maven, the launcher of the same version, and the compiled RunTests."""
    if any(not f[1].startswith(module + '/src/main/java/') for f in faults):
        sys.exit('--direct: a fault is outside ' + module)
    report = next((root / 'backend' / module / 'target/surefire-reports').glob('TEST-*.xml'))
    path = xml.etree.ElementTree.parse(report).find("properties/property[@name='surefire.test.class.path']").get('value')
    entries = [e for e in path.split(os.pathsep) if e and (root / 'backend' / module / 'target') not in pathlib.Path(e).parents]
    engine = pathlib.Path(next(e for e in entries if 'junit-platform-engine' in e))
    version = engine.parent.name
    entries.append(str(engine.parents[2] / 'junit-platform-launcher' / version / f'junit-platform-launcher-{version}.jar'))
    tool = base / 'tool'
    subprocess.run([JAVA + 'javac', '-proc:none', '-cp', os.pathsep.join(entries), '-d', str(tool), str(pathlib.Path(__file__).with_name('RunTests.java'))], check=True)
    return module, package, os.pathsep.join([*entries, str(tool)])


def run_direct(d):
    module, package, path = direct
    source, out = d / 'backend' / module / 'src', d / 'classes'
    shutil.rmtree(out, ignore_errors=True)
    (d / 'backend' / module / 'target').mkdir(exist_ok=True)  # tests write their reports there
    files = [str(f) for part in ('main', 'test') for f in (source / part / 'java').rglob('*.java')]
    r = subprocess.run([JAVA + 'javac', '-proc:none', '-nowarn', '-parameters', '-cp', path, '-d', str(out), *files], capture_output=True, text=True)
    if r.returncode:
        return 'compile', r.stderr
    resources = os.pathsep.join(str(source / part / 'resources') for part in ('main', 'test'))
    r = subprocess.run([JAVA + 'java', '-XX:TieredStopAtLevel=1', '-cp', os.pathsep.join([str(out), resources, path]), 'RunTests', package],
                       cwd=d / 'backend' / module, capture_output=True, text=True)
    return {0: 'survives', 1: 'killed'}.get(r.returncode, 'error'), r.stdout + r.stderr


def run(d):
    if direct:
        return run_direct(d)
    wrapper = [str(d / 'backend/mvnw.cmd')] if os.name == 'nt' else ['sh', str(d / 'backend/mvnw')]
    r = subprocess.run(wrapper + ['-q', *maven, '-Dsurefire.failIfNoSpecifiedTests=false',
                                  '-Dfailsafe.failIfNoSpecifiedTests=false'],
                       cwd=d / 'backend', capture_output=True, text=True, encoding='utf-8', errors='replace')
    out = r.stdout + r.stderr
    if 'COMPILATION ERROR' in out:
        return 'compile', out
    if 'There are test failures' in out or 'Failures: ' in out or 'Errors: ' in out:
        return 'killed', out
    return ('error' if r.returncode else 'survives'), out


def one(fault):
    name, file, old, new, expected = fault
    d = copies.get()
    try:
        path = d / 'backend' / file
        original = path.read_bytes()
        path.write_bytes(original.decode('utf-8').replace(old, new).encode('utf-8'))
        result, out = run(d)
        path.write_bytes(original)
        if result != expected:
            (base / (''.join(c if c.isalnum() else '_' for c in name) + '.log')).write_text(out, encoding='utf-8')
        print(('ok  ' if result == expected else '!!  ') + result.ljust(10), name, flush=True)
        return result, expected
    finally:
        copies.put(d)


direct = direct_setup(*maven[1:]) if maven[0] == '--direct' else None
d = copies.get()
result, out = run(d)
copies.put(d)
print('unchanged code:', 'passes' if result == 'survives' else result, flush=True)
if result != 'survives':
    print(out[-3000:])
    sys.exit(1)
with concurrent.futures.ThreadPoolExecutor(workers) as pool:
    results = list(pool.map(one, faults))
print(sum(r == 'killed' for r, _ in results), 'detected of', len(results))
if all(r == e for r, e in results):
    shutil.rmtree(base, ignore_errors=True)
else:
    print('logs of the unexpected results:', base)
    sys.exit(1)
