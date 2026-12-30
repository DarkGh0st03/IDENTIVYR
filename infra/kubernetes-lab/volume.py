#!/usr/bin/env python3
"""End-to-end discovery at volume with the real Kubernetes connector (R-1, ADR-047).

  python -I volume.py --profile small|medium|large [--runs 3] [--jars DIR] [--project identivyr-volume] [--out report.json]
                    [--api-server DIRECTORY] [--heap 512m] [--read-plane-heap 1g]

Laboratory only. It uses the disposable cluster of kubernetes-lab.sh (already bootstrapped, IDV_KIND and IDV_KUBECTL set), a
platform database of its own Compose project, the real core and the real read plane as separate processes. It writes a
generated RBAC configuration to the cluster, then discovers it: a first time, and again after about 1% of it was changed.
After every run the stored state is compared with what the cluster itself returns. --jars takes the two executables from
another backend directory, to measure an earlier release the same way.

--api-server uses the laboratory that apiserver-lab.sh started in DIRECTORY, where Kind cannot run: a real etcd and a real API
server, with TLS, RBAC and tokens that the server issues to the same discovery identity, and no node. IDV_KUBECTL is then the
kubectl of that laboratory. --heap and
--read-plane-heap limit the Java memory of the core and of the read plane.

A profile is reached in both numbers: Small has at least 1,250 objects and 5,000 relationships, Medium at least 12,500 and
50,000, Large has 275,440 and 499,800. A Kubernetes object gives about two relationships, so the objects are more than the profile asks for.

The times are of one workstation and are not service levels. Nothing here is a credential: the token, the certificates and the
passwords stay in the files the lab scripts wrote.
"""
import argparse, collections, ctypes, http.client, json, os, pathlib, re, shutil, subprocess, sys, tempfile, threading, time
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ADMIN = ROOT / "infra" / "admin-plane"
SECRETS = ADMIN / ".secrets"
PROFILES = {"small": (4, 52), "medium": (20, 102), "large": (40, 510)}  # namespaces, bindings of ten ServiceAccounts in each
SOURCE, INSTANCE, CORE_PORT, INGEST_PORT, DB_PORT = "k8s-lab", "k8s-lab-1", 18080, 18443, 15432
RBAC = "rbac.authorization.k8s.io"
CLUSTER_OBJECTS = "k8s.cluster-role, k8s.cluster-role-binding, k8s.policy-rule, k8s.binding-subject"
NAMESPACE_OBJECTS = "k8s.namespace, k8s.service-account, k8s.role, k8s.role-binding, k8s.policy-rule, k8s.binding-subject"
CLUSTER_LINKS = "k8s.has-rule, k8s.has-subject, k8s.binds-role, k8s.subject-service-account"
KUBECTL = os.environ["IDV_KUBECTL"]
BASH = shutil.which("bash") if os.name != "nt" else os.environ.get("IDV_BASH", r"C:\Program Files\Git\bin\bash.exe")
KUBECONFIG = [str(HERE / ".secrets" / "admin" / "kubeconfig"), "--context", "kind-identivyr"]
HEAP, READ_PLANE_HEAP = [], []  # options of the two Java processes


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def lab(script, *args, env=None):
    r = subprocess.run([BASH, str(script).replace("\\", "/"), *args], capture_output=True, text=True, env={**os.environ, **(env or {})})
    if r.returncode:
        raise SystemExit(f"{script} {args}: {r.stdout[-600:]}{r.stderr[-600:]}")


class Cluster:
    def __init__(self):
        self.proxy = subprocess.Popen([KUBECTL, "--kubeconfig", *KUBECONFIG, "proxy", "--address=127.0.0.1", "--port=0"],
                                      stdout=subprocess.PIPE, text=True)
        port = int(self.proxy.stdout.readline().rsplit(":", 1)[1])
        self.http = http.client.HTTPConnection("127.0.0.1", port, timeout=60)

    def call(self, method, path, body=None, ok=(200, 201)):
        self.http.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
        r = self.http.getresponse()
        data = r.read()
        if r.status not in ok:
            raise RuntimeError(f"{method} {path}: {r.status} {data[:200]!r}")
        return json.loads(data)


def account(ns, i):
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": f"sa-{i}", "namespace": ns}}


def role(ns, i, verb="get"):
    return {"apiVersion": f"{RBAC}/v1", "kind": "Role", "metadata": {"name": f"role-{i}", "namespace": ns},
            "rules": [{"verbs": [verb, "list"], "apiGroups": [""], "resources": ["pods"]},
                      {"verbs": ["get"], "apiGroups": ["apps"], "resources": ["deployments"], "resourceNames": [f"app-{i}"]}]}


def binding(ns, i, accounts, roles):
    return {"apiVersion": f"{RBAC}/v1", "kind": "RoleBinding", "metadata": {"name": f"binding-{i}", "namespace": ns},
            "roleRef": {"apiGroup": RBAC, "kind": "Role", "name": f"role-{i % roles}"},
            "subjects": [{"kind": "ServiceAccount", "namespace": ns, "name": f"sa-{(i * 7 + j) % accounts}"} for j in range(10)]}


def populate(c, profile):
    count, bindings = PROFILES[profile]
    accounts, roles = bindings, bindings // 2
    names = [f"vol-{n:02}" for n in range(count)]
    for ns in names:
        c.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns, "labels": {"idv-volume": profile}}}, ok=(201, 409))
        for path, items in ((f"/api/v1/namespaces/{ns}/serviceaccounts", [account(ns, i) for i in range(accounts)]),
                            (f"/apis/{RBAC}/v1/namespaces/{ns}/roles", [role(ns, i) for i in range(roles)]),
                            (f"/apis/{RBAC}/v1/namespaces/{ns}/rolebindings", [binding(ns, i, accounts, roles) for i in range(bindings)])):
            for o in items:
                c.call("POST", path, o, ok=(201, 409))
    return names


def change(c, names, n):
    """About 1%: in every namespace a changed role, a deleted binding, a new binding and a new ServiceAccount."""
    for ns in names:
        r = c.call("GET", f"/apis/{RBAC}/v1/namespaces/{ns}/roles/role-{n}")
        r["rules"][0]["verbs"] = ["watch", "list"]
        c.call("PUT", f"/apis/{RBAC}/v1/namespaces/{ns}/roles/role-{n}", r)
        c.call("DELETE", f"/apis/{RBAC}/v1/namespaces/{ns}/rolebindings/binding-{n}", ok=(200, 404))
        c.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", account(ns, 1000 + n), ok=(201, 409))
        b = binding(ns, 1000 + n, 40, 10)
        b["subjects"][0]["name"] = f"sa-{1000 + n}"
        c.call("POST", f"/apis/{RBAC}/v1/namespaces/{ns}/rolebindings", b, ok=(201, 409))


def expected(c, names):
    """What a complete discovery has to have stored, from the cluster's own answers and without any code of the product."""
    objects, links = set(), collections.Counter()
    uid = lambda o: o["metadata"]["uid"]
    get = lambda path: c.call("GET", path)["items"]
    cluster_roles = {o["metadata"]["name"]: o for o in get(f"/apis/{RBAC}/v1/clusterroles")}
    spaces = {ns: c.call("GET", f"/api/v1/namespaces/{ns}") for ns in names}
    accounts = {ns: {o["metadata"]["name"]: o for o in get(f"/api/v1/namespaces/{ns}/serviceaccounts")} for ns in names}

    def rules(kind, o):
        objects.add((kind, uid(o)))
        distinct = {json.dumps({k: sorted(set(v)) for k, v in r.items() if v}, sort_keys=True) for r in o.get("rules") or []}
        links["k8s.has-rule"] += len(distinct)

    def bound(kind, o, roles):
        objects.add((kind, uid(o)))
        subjects = {(s["kind"], s.get("namespace"), s["name"]) for s in o.get("subjects") or []}
        links["k8s.has-subject"] += len(subjects)
        links["k8s.binds-role"] += o["roleRef"]["name"] in (roles if o["roleRef"]["kind"] == "Role" else cluster_roles)
        links["k8s.subject-service-account"] += sum(1 for k, ns, n in subjects if k == "ServiceAccount" and n in accounts.get(ns, ()))

    for o in cluster_roles.values():
        rules("k8s.cluster-role", o)
    for o in get(f"/apis/{RBAC}/v1/clusterrolebindings"):
        bound("k8s.cluster-role-binding", o, {})
    for ns in names:
        objects.add(("k8s.namespace", uid(spaces[ns])))
        roles = {o["metadata"]["name"]: o for o in get(f"/apis/{RBAC}/v1/namespaces/{ns}/roles")}
        bindings = get(f"/apis/{RBAC}/v1/namespaces/{ns}/rolebindings")
        for o in accounts[ns].values():
            objects.add(("k8s.service-account", uid(o)))
        for o in roles.values():
            rules("k8s.role", o)
        for o in bindings:
            bound("k8s.role-binding", o, roles)
        links["k8s.in-namespace"] += len(accounts[ns]) + len(roles) + len(bindings)
    return objects, links


class Usage(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in (
        "peak", "now", "a", "b", "c", "d", "e", "f")]


def process_usage(p):
    """CPU seconds and peak memory of a process of ours; on Windows also after it ended."""
    if os.name != "nt":
        try:
            peak = re.search(r"VmHWM:\s+(\d+)", pathlib.Path(f"/proc/{p.pid}/status").read_text())
            times = pathlib.Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
            return dict(cpu_s=round((int(times[11]) + int(times[12])) / os.sysconf("SC_CLK_TCK"), 1), peak_mb=round(int(peak[1]) / 1024))
        except (OSError, TypeError):
            return None  # it ended
    times = [wintypes.FILETIME() for _ in range(4)]
    h = wintypes.HANDLE(int(p._handle))
    ctypes.windll.kernel32.GetProcessTimes(h, *[ctypes.byref(t) for t in times])
    u = Usage()
    u.cb = ctypes.sizeof(u)
    ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(u), u.cb)
    return dict(cpu_s=round(sum((t.dwHighDateTime << 32 | t.dwLowDateTime) / 1e7 for t in times[2:]), 1), peak_mb=round(u.peak / 2**20))


class Sampler(threading.Thread):
    """Highest and mean CPU and memory of the database container."""

    def __init__(self, container):
        super().__init__(daemon=True)
        self.container, self.cpu, self.memory, self.on = container, [], [], True

    def run(self):
        while self.on:
            r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", self.container], capture_output=True, text=True)
            m = re.match(r"([\d.]+)% ([\d.]+)([MG])iB", r.stdout)
            if m:
                self.cpu.append(float(m[1]))
                self.memory.append(float(m[2]) * (1024 if m[3] == "G" else 1))

    def end(self):
        self.on = False
        self.join(10)
        return dict(cpu_max_percent=max(self.cpu, default=None), cpu_mean_percent=round(sum(self.cpu) / max(1, len(self.cpu))),
                    memory_max_mb=max(self.memory, default=None), samples=len(self.cpu))


class Platform:
    def __init__(self, project, jars, work):
        self.project, self.work = project, work
        self.jar = lambda app: str(next((jars / "apps" / app / "target").glob(f"{app}-*-exec.jar")))
        self.compose = ["docker", "compose", "--project-name", project, "--project-directory", str(ADMIN), "-f", str(ADMIN / "compose.yaml")]
        self.core = None

    def sql(self, text):
        r = subprocess.run([*self.compose, "exec", "-T", "-u", "postgres", "platform-db", "psql", "--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-qtA",
                            "-d", "identivyr", "-c", text], capture_output=True, text=True, encoding="utf-8")
        if r.returncode:
            raise RuntimeError(r.stderr[-400:])
        return r.stdout.strip()

    def up(self):
        subprocess.run([*self.compose, "up", "--detach", "--wait", "--wait-timeout", "180", "platform-db"], check=True, capture_output=True)
        subprocess.run(["java", "-jar", self.jar("core-app"), "migrate"], check=True, capture_output=True, env={
            **os.environ, "IDENTIVYR_PLATFORM_DB_URL": f"jdbc:postgresql://127.0.0.1:{DB_PORT}/identivyr", "IDENTIVYR_MIGRATION_SECRETS_DIR": str(SECRETS / "core-migration")})
        self.container = subprocess.run([*self.compose, "ps", "-q", "platform-db"], capture_output=True, text=True).stdout.strip()

    def start_core(self, policy):
        config = self.work / "core-ingest.yml"
        config.write_text(policy, encoding="utf-8", newline="\n")
        pki = SECRETS / "service-pki"
        self.log = self.work / "core.log"
        self.access = self.work / "access"
        self.core = subprocess.Popen(
            ["java", *HEAP, "-jar", self.jar("core-app"), "--spring.config.additional-location=file:" + config.as_posix(), "--server.tomcat.accesslog.enabled=true",
             "--server.tomcat.accesslog.directory=" + self.access.as_posix(), "--server.tomcat.accesslog.pattern=%m %U %s %D", "--server.tomcat.accesslog.buffered=false"],
            stdout=self.log.open("w"), stderr=subprocess.STDOUT, env={
                **os.environ, "IDENTIVYR_CORE_SECRETS_DIR": str(SECRETS / "core-runtime"), "IDENTIVYR_CORE_PORT": str(CORE_PORT),
                "IDENTIVYR_VIEWED_OBJECT_KEYS_FILE": str(SECRETS / "core-viewed-objects/viewed_object_keys"),
                "IDENTIVYR_PLATFORM_DB_PORT": str(DB_PORT), "IDENTIVYR_INGEST_ENABLED": "true", "IDENTIVYR_INGEST_PORT": str(INGEST_PORT),
                "IDENTIVYR_INGEST_ADDRESS": "127.0.0.1", "IDENTIVYR_INGEST_LAB_NETWORK_BIND": "false",
                "IDENTIVYR_INGEST_KEYSTORE": str(pki / "core.p12"), "IDENTIVYR_INGEST_TRUSTSTORE": str(pki / "core-truststore.p12")})
        for _ in range(90):
            try:
                c = http.client.HTTPConnection("127.0.0.1", CORE_PORT, timeout=2)
                c.request("GET", "/actuator/health/readiness")
                if c.getresponse().status == 200:
                    return
            except OSError:
                pass
            if self.core.poll() is not None:
                break
            time.sleep(1)
        raise RuntimeError("the core did not become ready: " + self.log.read_text(errors="replace")[-1500:])

    def requests(self):
        lines = [x.split() for f in sorted(self.access.glob("*")) for x in f.read_text().splitlines()] if self.access.exists() else []
        return [x for x in lines if len(x) == 4 and "observation-runs" in x[1]]

    def stop_core(self):
        if self.core and self.core.poll() is None:
            self.core.kill()
            self.core.wait()

    def down(self):
        self.stop_core()
        subprocess.run([*self.compose, "down", "--volumes"], capture_output=True)


COUNTERS = """select json_build_object('commits', d.xact_commit, 'inserted', d.tup_inserted, 'updated', d.tup_updated, 'blocks_read', d.blks_read,
 'temp_bytes', d.temp_bytes, 'wal_bytes', w.wal_bytes) from pg_stat_database d, pg_stat_wal w where d.datname = 'identivyr'"""


def discover(pf, c, names, properties, wait):
    settings = dict(x.split("=", 1) for x in (pf.work / "connector.properties").read_text().split("\n") if x)
    pki = SECRETS / "service-pki"
    config = pf.work / "read-plane.properties"
    config.write_text("\n".join([
        f"connector.instance={INSTANCE}", "connector.type=kubernetes", f"connector.source={SOURCE}", *(f"connector.setting.{k}={v}" for k, v in settings.items()),
        "connector.setting.page-size=500", f"core.endpoint=https://127.0.0.1:{INGEST_PORT}", "core.identity=spiffe://identivyr.lab/core",
        f"tls.keystore={(pki / 'read-plane.p12').as_posix()}", f"tls.truststore={(pki / 'read-plane-truststore.p12').as_posix()}", "delivery.batch-size=500",
        *properties]) + "\n", encoding="utf-8")
    before, seen, start = json.loads(pf.sql(COUNTERS)), len(pf.requests()), time.time()
    sampler = Sampler(pf.container)
    sampler.start()
    p = subprocess.Popen(["java", *READ_PLANE_HEAP, "-jar", pf.jar("read-plane-app"), "discover"], stdout=(pf.work / "read-plane.log").open("w"), stderr=subprocess.STDOUT, env={
        **os.environ, "IDENTIVYR_READ_PLANE_CONFIG": str(config), "IDENTIVYR_READ_PLANE_SECRETS_DIR": str(SECRETS / "read-plane")})
    status, reads, usage = "", [], None
    while p.poll() is None:  # reading the state while the core works must stay possible and quick
        t = time.time()
        now = pf.sql(f"select status from identivyr.observation_run where source_system = '{SOURCE}' order by received_at desc limit 1")
        reads.append(time.time() - t)
        usage = process_usage(p) or usage
        if now != status:
            say(f"    {time.time() - start:6.1f} s  {now}")
            status = now
        time.sleep(1)
    out, seconds = (pf.work / "read-plane.log").read_text(errors="replace"), time.time() - start
    if wait:
        time.sleep(wait)  # an earlier release may still be publishing what its client gave up on
    after = json.loads(pf.sql(COUNTERS))
    calls = pf.requests()[seen:]
    completions = [x for x in calls if x[1].endswith("/completion")]
    row = json.loads(pf.sql(f"select row_to_json(r) from identivyr.observation_run r where source_system = '{SOURCE}' order by received_at desc limit 1"))
    published = [x for x in pf.log.read_text(errors="replace").splitlines() if row["run_id"] in x]
    m = re.search(r"by attempt (\d+) in (\d+) ms, (\d+) ms after", "\n".join(published))
    objects, links = expected(c, names)
    owned = "'k8s.namespace','k8s.service-account','k8s.role','k8s.role-binding','k8s.cluster-role','k8s.cluster-role-binding'"
    stored = {tuple(x.split("|")) for x in pf.sql(f"select object_type, native_id from identivyr.source_object where source_system = '{SOURCE}' "
                                                  f"and presence = 'OBSERVED' and object_type in ({owned})").splitlines()}
    # A join of two lists is FUZZY and is never retired, so only the links this run saw are compared.
    stored_links = {k: int(v) for k, v in (x.split("|") for x in pf.sql(f"select relationship_type, count(*) from identivyr.source_relationship where "
                    f"source_system = '{SOURCE}' and last_run_id = '{row['run_id']}' group by 1").splitlines())}
    printed = re.search(r"(\d+) batch\(es\), (\d+) object\(s\), (\d+) relationship", out)
    first = next((round(float(x[3]) / 1000) for x in completions), None)  # %D is in microseconds
    result = dict(
        exit=p.returncode, status=row["status"], close_reason=row["close_reason"], seconds=round(seconds, 1),
        batches=int(printed[1]) if printed else None, objects=int(printed[2]) if printed else None, relationships=int(printed[3]) if printed else None,
        receipt_ms=first, completion_requests=len(completions), completion_statuses=dict(collections.Counter(x[2] for x in completions)),
        attempt=int(m[1]) if m else None, publication_ms=int(m[2]) if m else None, receipt_to_published_ms=int(m[3]) if m else None,
        queue_ms=int(m[3]) - int(m[2]) if m else None, state_read_max_ms=round(1000 * max(reads, default=0)), read_plane=process_usage(p) or usage, core=process_usage(pf.core),
        database={**sampler.end(), **{k: after[k] - before[k] for k in before}},
        correct=dict(objects=stored == objects, expected_objects=len(objects), missing=len(objects - stored), unexpected=len(stored - objects),
                     objects_by_type=dict(collections.Counter(k for k, _ in stored)), links=stored_links == dict(+links), stored_links=stored_links),
        output=[x for x in out.splitlines() if "coverage" not in x][-3:])
    say(json.dumps({k: v for k, v in result.items() if k not in ("output",)}))
    return result


def discovery_identity(names):
    """The same objects and rights as kubernetes-lab.sh identity, for a server that is not a Kind cluster."""
    r = subprocess.run([BASH, str(HERE / "kubernetes-lab.sh"), "discovery-rbac", ",".join(names)], capture_output=True, text=True, check=True)
    subprocess.run([KUBECTL, "--kubeconfig", *KUBECONFIG, "apply", "-f", "-"], input=r.stdout, text=True, check=True, capture_output=True)


def discovery_token(directory, work, names, uid):
    """As kubernetes-lab.sh token: ten minutes, issued by the server, readable by this user only."""
    token = subprocess.run([KUBECTL, "--kubeconfig", *KUBECONFIG, "create", "token", "identivyr-discovery", "-n", "identivyr-system", "--duration", "10m"],
                           capture_output=True, text=True, check=True).stdout
    file = SECRETS / "read-plane" / "kubernetes_token"
    file.unlink(missing_ok=True)
    with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(token)
    server = json.loads((directory / "admin.conf").read_text())["clusters"][0]["cluster"]["server"]
    (work / "connector.properties").write_text(f"api-server={server}\nca-file={directory / 'pki' / 'ca.crt'}\nnamespaces={','.join(names)}\ncluster-uid={uid}\n")


def main():
    global KUBECONFIG, HEAP, READ_PLANE_HEAP
    a = argparse.ArgumentParser()
    a.add_argument("--profile", choices=PROFILES, required=True)
    a.add_argument("--runs", type=int, default=3)
    a.add_argument("--jars", type=pathlib.Path, default=ROOT / "backend")
    a.add_argument("--project", default="identivyr-volume")
    a.add_argument("--wait-after", type=int, default=0)
    a.add_argument("--set", action="append", default=[], help="one more line of the read plane's configuration")
    a.add_argument("--out", type=pathlib.Path)
    a.add_argument("--api-server", type=pathlib.Path, help="the directory of a running apiserver-lab.sh")
    a.add_argument("--heap", help="of the core, for example 512m")
    a.add_argument("--read-plane-heap")
    a = a.parse_args()
    if not re.fullmatch(r"identivyr-volume[a-z0-9-]*", a.project):
        raise SystemExit("this script creates and deletes only projects named identivyr-volume*")
    if a.api_server:
        a.api_server = a.api_server.resolve()
        KUBECONFIG = [str(a.api_server / "admin.conf")]
    if a.heap:
        HEAP = ["-Xmx" + a.heap]
    if a.read_plane_heap:
        READ_PLANE_HEAP = ["-Xmx" + a.read_plane_heap]
    env = {"IDV_LAB_PROJECT": a.project}
    work = ROOT / ".lab-data" / a.project / "kubernetes"
    (work / "evaluation").mkdir(parents=True, exist_ok=True)
    lab(ADMIN / "admin-plane.sh", "bootstrap", env=env)
    lab(ADMIN / "admin-plane.sh", "service-pki", env=env)
    c = Cluster()
    pf = Platform(a.project, a.jars.resolve(), work)
    results = []
    try:
        t = time.time()
        names = populate(c, a.profile)
        say(f"{a.profile}: {len(names)} namespaces written in {time.time() - t:.0f} s")
        (work / "evaluation" / "evaluation.json").write_text(json.dumps({"namespaces": names}))
        uid = c.call("GET", "/api/v1/namespaces/kube-system")["metadata"]["uid"]
        if a.api_server:
            discovery_identity(names)
        else:
            lab(HERE / "kubernetes-lab.sh", "identity", env=env)
        partitions = ", ".join(f'"namespace:{n}"' for n in names)
        pf.up()
        pf.start_core(f"""identivyr:
  observation-ingest:
    clients:
      - identity: "spiffe://identivyr.lab/read-plane/default"
        connector-instances:
          - id: {INSTANCE}
            source: {SOURCE}
            connector-type: kubernetes
            modes: [FULL]
            grants:
              - partitions: [cluster]
                object-types: [{CLUSTER_OBJECTS}]
                relationship-types: [{CLUSTER_LINKS}]
              - partitions: [{partitions}]
                object-types: [{NAMESPACE_OBJECTS}]
                relationship-types: [k8s.in-namespace, {CLUSTER_LINKS}]
            consistency: [POINT_IN_TIME]
            capabilities: [FULL_DISCOVERY, PAGINATION, POINT_IN_TIME_READ]
            source-identity: "{uid}"
""")
        for n in range(a.runs):
            if n:
                change(c, names, int(time.time()) % 7 + 10 * n)
            if a.api_server:
                discovery_token(a.api_server, work, names, uid)
            else:
                lab(HERE / "kubernetes-lab.sh", "token", env=env)
            say(f"  discovery {n + 1}")
            results.append(discover(pf, c, names, a.set, a.wait_after))
        warnings = [re.sub(r"^\S+\s+", "", x)[:200] for x in pf.log.read_text(errors="replace").splitlines() if " WARN " in x or " ERROR " in x]
    finally:
        c.proxy.terminate()
        pf.down()
    if a.out:
        a.out.write_text(json.dumps(dict(profile=a.profile, runs=results, core_warnings=warnings[:20]), indent=1) + "\n", encoding="utf-8", newline="\n")
    ok = all(r["exit"] == 0 and r["status"] == "PUBLISHED" and r["correct"]["objects"] and r["correct"]["links"] for r in results)
    say("all runs published and correct" if ok else "NOT all runs published and correct")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
