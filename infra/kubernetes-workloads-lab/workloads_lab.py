#!/usr/bin/env python3
"""The workloads of a cluster with the real core, read plane and platform database: upgrade, rights, volume, secrets.

  python -I workloads_lab.py --kubeconfig FILE --ca FILE --old BACKEND [--profile small|medium] [--recreations 5] [--out FILE]
Environment: KUBECTL; IDV_LAB_PREBUILT_IMAGES as for admin-plane.sh.

Laboratory only: a new API server of ../kubernetes-lab/apiserver-lab.sh, a platform database of its own Compose project
(identivyr-volume-workloads, deleted at the end) and the packaged executables of this repository and, with --old, of the release
before it. The RBAC objects are those of ../kubernetes-lab/volume.py; the roles of the discovery identity are printed by kubernetes-lab.sh.

  upgrade   the old core and read plane; the new core with the old read plane; both new and the setting off: the same observations
  volume    the setting on: time, rows and disk of each collection; pods made again by their controllers and by one that is not read
  rights    each of the seven rights removed alone, then all: what the report still says, and that the rest is as whole as before
  large     pods of 100 KB: a page over 8 MiB is refused and said, smaller pages are read, with 256 MiB of heap
  secrets   recognisable values in every free field, looked for in the whole database, in both logs and in the report
  limit     more entries than the old core takes: it has to refuse, and the new one has to accept; then back to the old release
Exit code 1 if anything is not as expected.
"""
import argparse
import collections
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
LAB = HERE.parent / "kubernetes-lab"
os.environ["IDV_KUBECTL"] = os.environ.get("KUBECTL", "kubectl")
spec = importlib.util.spec_from_file_location("volume", LAB / "volume.py")
volume = importlib.util.module_from_spec(spec)
spec.loader.exec_module(volume)
say = volume.say
PROJECT = "identivyr-volume-workloads"
PLANTED = "PlantedSecret"
TYPES = ["k8s.workload", "k8s.workload-reference", "k8s.runs-as", "k8s.cites"]
PATHS = {"deployments": "/apis/apps/v1", "statefulsets": "/apis/apps/v1", "daemonsets": "/apis/apps/v1", "replicasets": "/apis/apps/v1",
         "jobs": "/apis/batch/v1", "cronjobs": "/apis/batch/v1", "pods": "/api/v1"}
checks = []


def check(what, ok, detail=""):
    checks.append([what, bool(ok), str(detail)[:400]])
    say(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else detail}")


class Cluster(volume.Cluster):
    def __init__(self, kubeconfig):
        import http.client
        self.proxy = subprocess.Popen([os.environ["IDV_KUBECTL"], "--kubeconfig", kubeconfig, "proxy", "--address=127.0.0.1", "--port=0"], stdout=subprocess.PIPE, text=True)
        self.http = http.client.HTTPConnection("127.0.0.1", int(self.proxy.stdout.readline().rsplit(":", 1)[1]), timeout=60)


# --- The workloads ------------------------------------------------------------------------------------------------

def pod_spec(account, i, restart="Always"):
    """Three citations, and a planted value wherever a specification takes free text."""
    planted = lambda where: f"{PLANTED}-{where}"
    return {"serviceAccountName": account, "restartPolicy": restart, "nodeSelector": {"note": planted("selector")}, "schedulerName": planted("scheduler").lower(),
            "containers": [{
                "name": "app", "image": "registry.invalid/" + planted("image").lower(), "command": [planted("command")], "args": [planted("argument")],
                "workingDir": "/" + planted("directory"),
                "env": [{"name": planted("variable"), "value": planted("value")},
                        {"name": "DB", "valueFrom": {"secretKeyRef": {"name": f"db-{i % 7}", "key": planted("key")}}}],
                "envFrom": [{"prefix": planted("prefix"), "configMapRef": {"name": f"settings-{i % 5}"}}],
                "volumeMounts": [{"name": "tls", "mountPath": "/" + planted("mount"), "subPath": planted("subpath")}],
                "livenessProbe": {"httpGet": {"path": "/" + planted("probe"), "port": 80, "httpHeaders": [{"name": "Authorization", "value": planted("header")}]}},
                "lifecycle": {"preStop": {"exec": {"command": [planted("hook")]}}}}],
            "volumes": [{"name": "tls", "secret": {"secretName": f"tls-{i % 9}", "items": [{"key": planted("item"), "path": planted("path")}]}},
                        {"name": "host", "hostPath": {"path": "/" + planted("host-path")}}]}


def item(kind, group, name, spec, owner=None):
    meta = {"name": name, "annotations": {"note": f"{PLANTED}-annotation"}, "labels": {"note": f"{PLANTED}-label", "app": name}}
    if owner:
        meta["ownerReferences"] = [{"apiVersion": owner["apiVersion"], "kind": owner["kind"], "name": owner["metadata"]["name"], "uid": owner["metadata"]["uid"], "controller": True}]
    return {"apiVersion": f"{group}/v1" if group else "v1", "kind": kind, "metadata": meta, "spec": spec}


def write(c, ns, collection, o):
    made = c.call("POST", f"{PATHS[collection]}/namespaces/{ns}/{collection}?fieldValidation=Ignore", o)
    return {**made, "apiVersion": o["apiVersion"], "kind": o["kind"]}


def pods(c, ns, owner, spec, generation):
    for n in range(3):
        write(c, ns, "pods", item("Pod", "", f"{owner['metadata']['name']}-{generation}-{n}", spec, owner))


KINDS = ["Deployment"] * 6 + ["StatefulSet", "DaemonSet", "Job", "CronJob"]


def workloads(c, names, each):
    """`each` workloads in every namespace, three pods for each of them; returns what makes the pods, to make them again."""
    makers = []
    for ns in names:
        for i in range(each):
            kind, name = KINDS[i % 10], f"work-{i}"
            spec = pod_spec(f"sa-{i % 40}", i, "Never" if kind in ("Job", "CronJob") else "Always")
            body = {"template": {"metadata": {"labels": {"app": name}, "annotations": {"note": f"{PLANTED}-template"}}, "spec": spec}}
            if kind not in ("Job", "CronJob"):
                body["selector"] = {"matchLabels": {"app": name}}
            if kind == "StatefulSet":
                body["serviceName"] = "s"
            if kind == "CronJob":
                up = write(c, ns, "cronjobs", item(kind, "batch", name, {"schedule": "0 0 1 1 *", "jobTemplate": {"spec": body}}))
                up = write(c, ns, "jobs", item("Job", "batch", name + "-1", body, up))
            else:
                up = write(c, ns, kind.lower() + "s", item(kind, "batch" if kind == "Job" else "apps", name, body))
                if kind == "Deployment":
                    up = write(c, ns, "replicasets", item("ReplicaSet", "apps", name + "-1", body, up))
            makers.append((ns, up, spec))
            pods(c, ns, up, spec, 0)
    return makers


def again(c, makers, generation):
    """What a night of restarts does: every pod has another name and UID."""
    for ns, up, spec in makers:
        for n in range(3):
            c.call("DELETE", f"/api/v1/namespaces/{ns}/pods/{up['metadata']['name']}-{generation - 1}-{n}?gracePeriodSeconds=0")
        pods(c, ns, up, spec, generation)


# --- The product --------------------------------------------------------------------------------------------------

class Product:
    def __init__(self, a, c, names, uid):
        self.c, self.names, self.uid, self.kubeconfig, self.ca = c, names, uid, a.kubeconfig, a.ca
        self.new, self.old = volume.ROOT / "backend", pathlib.Path(a.old).resolve()
        self.work = volume.ROOT / ".lab-data" / PROJECT / "kubernetes"
        self.pf = volume.Platform(PROJECT, self.new, self.work)
        self.logs = []

    def jars(self, backend):
        self.pf.jar = lambda app: str(next((backend / "apps" / app / "target").glob(f"{app}-*-exec.jar")))

    def kubectl(self, *args, stdin=None):
        r = subprocess.run([os.environ["IDV_KUBECTL"], "--kubeconfig", self.kubeconfig, *args], input=stdin, capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(f"kubectl {args[:3]}: {r.stderr[:600]}")
        return r.stdout

    def rbac(self, which, names=None):
        printed = subprocess.run(["bash", str(LAB / "kubernetes-lab.sh"), which, ",".join(names or self.names)], capture_output=True, text=True, check=True).stdout
        self.kubectl("apply", "-f", "-", stdin=printed)

    def core(self, backend, workloads, names=None):
        if self.pf.core:
            self.pf.stop_core()
        self.jars(backend)
        partitions = ", ".join(f'"namespace:{n}"' for n in names or self.names)
        objects = volume.NAMESPACE_OBJECTS + (", k8s.workload, k8s.workload-reference" if workloads else "")
        links = volume.CLUSTER_LINKS + (", k8s.runs-as, k8s.cites" if workloads else "")
        log = self.work / f"core-{len(self.logs)}.log"
        if self.logs:
            self.pf.log.rename(self.logs[-1])
        self.logs.append(log)
        self.pf.start_core(f"""identivyr:
  observation-ingest:
    clients:
      - identity: "spiffe://identivyr.lab/read-plane/default"
        connector-instances:
          - id: {volume.INSTANCE}
            source: {volume.SOURCE}
            connector-type: kubernetes
            modes: [FULL]
            grants:
              - partitions: [cluster]
                object-types: [{volume.CLUSTER_OBJECTS}]
                relationship-types: [{volume.CLUSTER_LINKS}]
              - partitions: [{partitions}]
                object-types: [{objects}]
                relationship-types: [k8s.in-namespace, {links}]
            consistency: [POINT_IN_TIME]
            capabilities: [FULL_DISCOVERY, PAGINATION, POINT_IN_TIME_READ]
            source-identity: "{self.uid}"
""")

    def discover(self, backend, setting, names=None, heap=512, page=500):
        """One collection: the exit code, what it printed, and the newest run of the store."""
        token = volume.SECRETS / "read-plane" / "kubernetes_token"
        token.touch(mode=0o600)
        token.write_text(self.kubectl("create", "token", "identivyr-discovery", "-n", "identivyr-system", "--duration=1h").strip())
        self.jars(backend)
        pki = volume.SECRETS / "service-pki"
        server = json.loads(self.kubectl("config", "view", "-o", "json"))["clusters"][0]["cluster"]["server"]
        config = self.work / "read-plane.properties"
        config.write_text("\n".join([
            f"connector.instance={volume.INSTANCE}", "connector.type=kubernetes", f"connector.source={volume.SOURCE}", f"connector.setting.api-server={server}",
            f"connector.setting.ca-file={self.ca}", f"connector.setting.namespaces={','.join(names or self.names)}", f"connector.setting.cluster-uid={self.uid}",
            f"connector.setting.page-size={page}", *([f"connector.setting.workloads={setting}"] if setting else []),
            f"core.endpoint=https://127.0.0.1:{volume.INGEST_PORT}", "core.identity=spiffe://identivyr.lab/core",
            f"tls.keystore={pki / 'read-plane.p12'}", f"tls.truststore={pki / 'read-plane-truststore.p12'}", "delivery.batch-size=500"]) + "\n")
        size = int(self.pf.sql("select pg_database_size('identivyr')"))
        before = self.pf.sql("select coalesce((select run_id::text from identivyr.observation_run order by received_at desc limit 1), '')")
        start = time.time()
        r = subprocess.run(["java", f"-Xmx{heap}m", "-jar", self.pf.jar("read-plane-app"), "discover"], capture_output=True, text=True,
                           env={**os.environ, "IDENTIVYR_READ_PLANE_CONFIG": str(config), "IDENTIVYR_READ_PLANE_SECRETS_DIR": str(volume.SECRETS / "read-plane")})
        seconds = time.time() - start
        with (self.work / "read-plane-all.log").open("a") as f:
            f.write(r.stdout + r.stderr)
        run = self.pf.sql("select coalesce((select run_id::text from identivyr.observation_run order by received_at desc limit 1), '')")
        out = dict(exit=r.returncode, output=(r.stdout + r.stderr), seconds=round(seconds, 1), run=run if run != before else None,
                   grown_mb=round((int(self.pf.sql("select pg_database_size('identivyr')")) - size) / 2**20, 1))
        if out["run"]:
            out["status"] = self.pf.sql(f"select status from identivyr.observation_run where run_id = '{run}'")
            out["rows"] = {k: int(v) for k, v in (x.split("|") for x in self.pf.sql(
                f"select object_type, count(*) from identivyr.object_observation where run_id = '{run}' group by 1 union all "
                f"select relationship_type, count(*) from identivyr.relationship_observation where run_id = '{run}' group by 1").splitlines())}
        return out

    def content(self, run, without_workloads=False):
        """What one run holds, without the times and the identifiers of the run itself."""
        of = "('" + "', '".join(TYPES) + "')"
        only = lambda column: f"and {column} not in {of}" if without_workloads else ""
        objects = self.pf.sql(f"select md5(string_agg(concat_ws('|', partition, object_type, native_id, encode(facts_digest, 'hex'), facts::text, uncertainties::text), "
                              f"E'\\n' order by object_type collate \"C\", native_id collate \"C\")) from identivyr.object_observation where run_id = '{run}' {only('object_type')}")
        links = self.pf.sql(f"select md5(string_agg(concat_ws('|', partition, relationship_type, from_native_id, to_native_id, uncertainties::text), "
                            f"E'\\n' order by relationship_type collate \"C\", from_native_id collate \"C\", to_native_id collate \"C\")) "
                            f"from identivyr.relationship_observation where run_id = '{run}' {only('relationship_type')}")
        coverage = self.pf.sql(f"select md5(string_agg(concat_ws('|', partition, observed_type, status, observed, rejected, consistency), E'\\n' "
                               f"order by partition collate \"C\", observed_type collate \"C\")) from identivyr.observation_coverage where run_id = '{run}' {only('observed_type')}")
        return objects, links, coverage

    def versions(self):
        return self.pf.sql("select count(*), max(version) from identivyr.source_object_version v join identivyr.source_object o using (object_id) "
                           "where o.object_type not in ('" + "', '".join(TYPES) + "')")

    def coverage(self, run):
        return {tuple(x.split("|")[:2]): x.split("|")[2] for x in self.pf.sql(
            f"select partition, observed_type, status from identivyr.observation_coverage where run_id = '{run}'").splitlines()}

    def problems(self, run):
        return self.pf.sql(f"select error_class, code, occurrences from identivyr.observation_problem where run_id = '{run}' order by ordinal").splitlines()

    def projection(self, backend):
        """The older command of the core that reads the whole state, or what it said when it could not."""
        self.jars(backend)
        file = self.work / "projection-report"
        file.unlink(missing_ok=True)
        r = subprocess.run(["java", "-jar", self.pf.jar("core-app"), "projection-report", "--spring.config.additional-location=file:" + str(self.work / "core-ingest.yml")],
                           capture_output=True, text=True, env={**os.environ, "IDENTIVYR_CORE_SECRETS_DIR": str(volume.SECRETS / "core-runtime"),
                                                                "IDENTIVYR_PLATFORM_DB_PORT": str(volume.DB_PORT), "IDENTIVYR_PROJECTION_REPORT": str(file)})
        return dict(exit=r.returncode, written=file.exists() and file.stat().st_size, output=(r.stdout + r.stderr)[-700:])

    def report(self, form="json"):
        file = self.work / "workloads-report"
        file.unlink(missing_ok=True)
        start = time.time()
        self.jars(self.new)
        r = subprocess.run(["java", "-Xmx512m", "-jar", self.pf.jar("core-app"), "workloads-report", f"--identivyr.workloads-report.format={form}",
                            "--spring.config.additional-location=file:" + str(self.work / "core-ingest.yml")], capture_output=True, text=True, env={
                                **os.environ, "IDENTIVYR_CORE_SECRETS_DIR": str(volume.SECRETS / "core-runtime"), "IDENTIVYR_PLATFORM_DB_PORT": str(volume.DB_PORT),
                                "IDENTIVYR_WORKLOADS_REPORT": str(file)})
        with (self.work / "read-plane-all.log").open("a") as f:
            f.write(r.stdout + r.stderr)
        text = file.read_text() if file.exists() else ""
        return dict(exit=r.returncode, seconds=round(time.time() - start, 1), text=text, output=(r.stdout + r.stderr)[-1500:])


# --- The steps ----------------------------------------------------------------------------------------------------

def upgrade(p):
    p.core(p.old, False)
    first = p.discover(p.old, None)
    check("old core, old read plane: published", first.get("status") == "PUBLISHED", first)
    versions = p.versions()
    want = p.content(first["run"])
    costs = {}
    p.core(p.new, False)
    for what, backend, setting in (("new core, old read plane", p.old, None), ("both new, the setting missing", p.new, None), ("both new, the setting false", p.new, "false")):
        r = p.discover(backend, setting)
        check(f"{what}: published", r.get("status") == "PUBLISHED", r)
        costs[what] = {k: r.get(k) for k in ("seconds", "grown_mb")}
        costs[what]["rows"] = sum(r["rows"].values())
        check(f"{what}: the same observations and coverage", p.content(r["run"]) == want)
        check(f"{what}: no new version of any object", p.versions() == versions, (versions, p.versions()))
    refused = p.discover(p.new, "true")
    check("the setting on before the core grants the types: refused, nothing published", refused["exit"] != 0 and refused.get("status") != "PUBLISHED", refused["output"][-600:])
    say(json.dumps(costs))
    return dict(content=want, versions=versions, costs=costs, refused=refused["output"][-600:])


def volumes(p, makers, before, recreations):
    p.core(p.new, True)
    runs = []

    def one(label):
        r = p.discover(p.new, "true")
        runs.append(dict(label=label, **{k: r.get(k) for k in ("seconds", "status", "grown_mb", "rows")}))
        say(json.dumps(runs[-1]))
        check(f"{label}: published", r.get("status") == "PUBLISHED", r["output"][-800:])
        check(f"{label}: every entry complete", set(p.coverage(r["run"]).values()) == {"COMPLETE"}, p.problems(r["run"]))
        return r
    r = one("first with workloads")
    check("the rest is as without workloads", p.content(r["run"], True) == before["content"] and p.versions() == before["versions"])
    workloads_seen = r["rows"]["k8s.workload"]
    check("one row for each workload, none for its pods", workloads_seen == len(makers), workloads_seen)
    check("three citations for each workload", r["rows"]["k8s.cites"] == 3 * len(makers), r["rows"])
    count = lambda: int(p.pf.sql("select count(*) from identivyr.source_object where object_type in ('k8s.workload', 'k8s.workload-reference')"))
    known = count()
    for n in range(1, recreations + 1):
        again(p.c, makers, n)
        one(f"all the pods made again, {n}")
    check("pods made again leave no object behind", count() == known, (known, count()))
    foreign = {"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout", "metadata": {"name": "rollout", "uid": "00000000-0000-4000-8000-000000000001"}}
    growth = []
    for n in range(3):
        for ns in p.names:
            if n:
                for k in range(3):
                    p.c.call("DELETE", f"/api/v1/namespaces/{ns}/pods/rollout-{n - 1}-{k}?gracePeriodSeconds=0")
            pods(p.c, ns, foreign, pod_spec("sa-1", 1), n)
        one(f"three pods in each namespace of a controller that is not read, {n}")
        growth.append(count() - known)
    check("pods of a controller that is not read are kept one by one, as declared", growth[0] > 0 and growth[2] > growth[1] > growth[0], growth)
    for ns in p.names:
        for k in range(3):
            p.c.call("DELETE", f"/api/v1/namespaces/{ns}/pods/rollout-2-{k}?gracePeriodSeconds=0")
    one("without them")
    report, text = p.report(), p.report("text")
    check("workloads-report: exit 0", report["exit"] == 0 and text["exit"] == 0, report["output"])
    rows = sum(len(a["workloads"]) for a in json.loads(report["text"])["service_accounts"])
    check("the report lists every workload", rows == len(makers), rows)
    return dict(runs=runs, growth=growth, report=dict(seconds=report["seconds"], mb=round(len(report["text"]) / 2**20, 1)))


def rights(p, before):
    """The role that is changed is observed too: the rest is compared with a collection made right after, with the setting off."""
    role = "/apis/rbac.authorization.k8s.io/v1/clusterroles/identivyr-discovery-workloads"
    whole = p.c.call("GET", role)["rules"]
    result = {}
    for removed in [*PATHS, "all"]:
        o = p.c.call("GET", role)
        o["rules"] = [] if removed == "all" else [x for x in ({**r, "resources": [y for y in r["resources"] if y != removed]} for r in whole) if x["resources"]]
        p.c.call("PUT", role, o)
        time.sleep(1)
        r = p.discover(p.new, "true")
        coverage = p.coverage(r["run"]) if r["run"] else {}
        of_workloads = collections.Counter(v for (_, t), v in coverage.items() if t in TYPES)
        rest = {v for (_, t), v in coverage.items() if t not in TYPES}
        result[removed] = dict(exit=r["exit"], status=r.get("status"), workloads=dict(of_workloads), problems=p.problems(r["run"]) if r["run"] else r["output"][-300:])
        say(f"  without {removed}: {json.dumps(result[removed])}")
        check(f"without {removed}: published, the rest complete", r.get("status") == "PUBLISHED" and rest == {"COMPLETE"}, r["output"][-500:])
        check(f"without {removed}: no workload entry is complete", "COMPLETE" not in of_workloads and of_workloads, of_workloads)
        report = p.report()
        said = collections.Counter(a["conclusion"] for a in json.loads(report["text"])["service_accounts"])
        result[removed]["conclusions"] = dict(said)
        check(f"without {removed}: the report never says that nothing was observed", "none-observed" not in said and "only-not-running" not in said, said)
        check(f"without {removed}: the rest as with the setting off", p.content(r["run"], True) == p.content(p.discover(p.new, "false")["run"]))
    o = p.c.call("GET", role)
    o["rules"] = whole
    p.c.call("PUT", role, o)
    time.sleep(1)
    r = p.discover(p.new, "true")
    check("with the rights back: complete", set(p.coverage(r["run"]).values()) == {"COMPLETE"}, p.problems(r["run"]))
    off = p.discover(p.new, "false")
    check("the setting off again: published, the rest the same", off.get("status") == "PUBLISHED" and p.content(off["run"]) == before["content"], off["output"][-500:])
    report = json.loads(p.report()["text"])
    said = collections.Counter(a["conclusion"] for a in report["service_accounts"])
    result["off again"] = dict(conclusions=dict(said), namespaces=report["sources"][0]["namespaces"][:1], first=report["service_accounts"][0])
    check("the setting off again: the report never says that nothing was observed", "none-observed" not in said and "only-not-running" not in said, said)
    return result


def secrets(p):
    """The control first: a value that has to be found in each of the places, or a search that finds nothing proves nothing."""
    dump = p.work / "dump.sql"
    with dump.open("w") as f:
        subprocess.run([*p.pf.compose, "exec", "-T", "-u", "postgres", "platform-db", "pg_dump", "-d", "identivyr"], stdout=f, check=True)
    p.pf.stop_core()
    cluster = p.kubectl("get", ",".join(PATHS), "-n", p.names[0], "-o", "json")
    fields = sorted(set(re.findall(PLANTED + "-([a-z-]+)", cluster, re.I)))
    check("control: the cluster holds the planted values", len(fields) >= 20, fields)
    result = {"fields": fields}
    last_run = p.pf.sql("select run_id from identivyr.observation_run order by received_at desc limit 1")
    logs = [x for x in [*p.logs[:-1], p.pf.log] if x.exists()]
    for what, files, control in (("database", [dump], "settings-1"), ("logs of the core", logs, last_run),
                                 ("output of the read plane and of the reports", [p.work / "read-plane-all.log"], last_run)):
        text = "\n".join(f.read_text(errors="replace") for f in files)
        check(f"control: the {what} can be searched", control in text)
        found = sorted({text[max(0, m.start() - 40):m.end() + 20] for m in re.finditer(PLANTED, text, re.I)})[:5]
        check(f"no planted value in the {what}", not found, found)
        result[what] = dict(bytes=len(text), found=len(found))
    dump.unlink()
    return result


def large(p):
    """Pods of 100 KB: a page may have 8 MiB. With a page that is too large the pods are not read and that is said; with smaller ones they are."""
    p.core(p.new, True)
    ns = p.names[-1]
    for n in range(200):
        spec = pod_spec("sa-1", 1)
        spec["containers"][0]["env"].append({"name": "LARGE", "value": f"{PLANTED}-large" + "x" * 100_000})
        write(p.c, ns, "pods", item("Pod", "", f"large-{n}", spec))
    result = {}
    for page, complete in ((500, False), (100, False), (50, True)):
        r = p.discover(p.new, "true", heap=256, page=page)
        mine = {v for (partition, t), v in p.coverage(r["run"]).items() if partition == f"namespace:{ns}" and t in TYPES}
        others = {v for (partition, t), v in p.coverage(r["run"]).items() if partition != f"namespace:{ns}" or t not in TYPES}
        result[page] = dict(seconds=r["seconds"], entries=sorted(mine), problems=p.problems(r["run"]))
        say(f"  pages of {page}: {json.dumps(result[page])}")
        check(f"200 pods of 100 KB, pages of {page}, 256 MiB of heap: {'complete' if complete else 'said to be partial, the rest complete'}",
              r.get("status") == "PUBLISHED" and others == {"COMPLETE"} and mine == ({"COMPLETE"} if complete else {"PARTIAL"}), result[page])
    for n in range(200):
        p.c.call("DELETE", f"/api/v1/namespaces/{ns}/pods/large-{n}?gracePeriodSeconds=0")
    return result


def limit(p):
    """The 40 namespaces that a connector takes give, with workloads, 8 + 40 * 15 = 608 entries; the old core takes 512."""
    names = p.names + [f"vol-more-{n:02}" for n in range(40 - len(p.names))]
    for ns in names[len(p.names):]:
        p.c.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns}}, ok=(201, 409))
    p.rbac("discovery-rbac", names)
    p.rbac("workloads-rbac", names)
    result = {}
    p.core(p.old, True, names)
    r = p.discover(p.new, "true", names)
    result["old core log"] = [x[:600] for x in p.pf.log.read_text().splitlines() if " 512" in x or "exceeds" in x][-3:]
    result["old core"] = dict(exit=r["exit"], published=r.get("status") == "PUBLISHED", output=r["output"][-900:])
    say("  old core: " + r["output"][-900:])
    check("a core at 512 refuses 608 entries, and says why", r["exit"] != 0 and r.get("status") != "PUBLISHED" and "512 entries" in r["output"] + p.pf.log.read_text(), r["output"][-600:])
    p.core(p.new, True, names)
    r = p.discover(p.new, "true", names)
    entries = len(p.coverage(r["run"])) if r["run"] else 0
    result["new core"] = dict(seconds=r["seconds"], entries=entries)
    check("the new core takes them", r.get("status") == "PUBLISHED" and entries == 608, r["output"][-600:])
    p.c.call("POST", "/api/v1/namespaces", {"metadata": {"name": "vol-too-many"}}, ok=(201, 409))
    r = p.discover(p.new, "true", names + ["vol-too-many"])
    result["41 namespaces"] = r["output"][-500:]
    check("41 namespaces are refused before anything is read", r["exit"] != 0 and r["run"] is None and "setting.invalid-namespaces" in r["output"], r["output"][-500:])
    # Back to the old core: what it does with a collection larger than it takes, and after one with the setting off.
    p.core(p.old, False)
    result["old core on a larger collection"] = p.projection(p.old)
    say("  " + json.dumps(result["old core on a larger collection"]))
    r = p.discover(p.old, None)
    check("back to the old core and read plane: published", r.get("status") == "PUBLISHED", r["output"][-600:])
    result["old core after it"] = p.projection(p.old)
    check("back to the old core: the state can be read", result["old core after it"]["exit"] == 0, result["old core after it"])
    return result


def main():
    parser = argparse.ArgumentParser()
    for name in ("kubeconfig", "ca", "old"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--profile", choices=volume.PROFILES, default="small")
    parser.add_argument("--each", type=int, default=102, help="workloads in each namespace")
    parser.add_argument("--recreations", type=int, default=2)
    parser.add_argument("--steps", default="volume,rights,large,limit,secrets", help="after the upgrade, in this order")
    parser.add_argument("--out", type=pathlib.Path)
    a = parser.parse_args()
    a.kubeconfig, a.ca = os.path.abspath(a.kubeconfig), os.path.abspath(a.ca)
    env = {"IDV_LAB_PROJECT": PROJECT}
    c = Cluster(a.kubeconfig)
    result, p = {}, None
    try:
        if any(n["metadata"]["name"].startswith("vol-") for n in c.call("GET", "/api/v1/namespaces")["items"]):
            raise SystemExit("this laboratory starts on a new API server")
        volume.lab(volume.ADMIN / "admin-plane.sh", "bootstrap", env=env)
        volume.lab(volume.ADMIN / "admin-plane.sh", "service-pki", env=env)
        t = time.time()
        names = volume.populate(c, a.profile)
        time.sleep(3)
        makers = workloads(c, names, a.each)
        say(f"{len(names)} namespaces, {len(makers)} workloads, {3 * len(makers)} pods written in {time.time() - t:.0f} s")
        p = Product(a, c, names, c.call("GET", "/api/v1/namespaces/kube-system")["metadata"]["uid"])
        p.work.mkdir(parents=True, exist_ok=True)
        (p.work / "read-plane-all.log").unlink(missing_ok=True)
        p.rbac("discovery-rbac")
        p.rbac("workloads-rbac")  # from the start: the grants of the laboratory are RBAC objects too, and are observed
        p.pf.up()
        result["upgrade"] = before = upgrade(p)
        steps = {"volume": lambda: volumes(p, makers, before, a.recreations), "rights": lambda: rights(p, before), "large": lambda: large(p), "limit": lambda: limit(p), "secrets": lambda: secrets(p)}
        for step in a.steps.split(","):
            result[step] = steps[step]()
    finally:
        c.proxy.terminate()
        if p:
            p.pf.down()
        (volume.SECRETS / "read-plane" / "kubernetes_token").unlink(missing_ok=True)
        result["checks"] = checks
        if a.out:
            a.out.write_text(json.dumps(result, indent=1) + "\n")
    failed = [x for x in checks if not x[1]]
    say(f"{len(checks) - len(failed)} of {len(checks)} checks passed")
    return bool(failed) or not checks


if __name__ == "__main__":
    sys.exit(main())
