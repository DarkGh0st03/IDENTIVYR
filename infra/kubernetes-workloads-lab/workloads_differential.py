"""Generated workloads on a disposable API server: what the connector, the core and workloads-report say, compared both ways with
what this script works out by itself from `kubectl get -o json`.

NOT product code. Laboratory only: it refuses a kubeconfig whose server is not on the loopback address. The oracle shares no code
with the product and reads a pod specification in another way: it walks the whole tree and takes every field that names an object.
First of all it asks the server for its schema: a field that names a secret, a config map or a claim and is not in KNOWN stops the run,
so that a new version of Kubernetes cannot add one unseen.

For each sample: objects of every kind, with every way to cite, right and wrong controllers, revisions and finished pods; a discovery with
the identity that has only `list`; its publication in the real store, over the history of the earlier samples; the report. Compared:
  - which workloads are listed, and every field of each of them;
  - every citation, with its ways;
  - for each account its conclusion and what it depends on;
  - the token of each template, with the volumes that the server itself puts in a pod made from it (a dry run on the server);
  - no planted value anywhere in what the connector gave or the core wrote.

  python -I workloads_differential.py --kubeconfig FILE --ca FILE --classpath CP --java JAVA [--samples 40] [--seed 1] [--out FILE]
Environment: KUBECTL. Exit code 1 if anything differs.
"""
import argparse
import collections
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import tempfile

KUBECTL = os.environ.get("KUBECTL", "kubectl")
NAMESPACES = ["wl-a", "wl-b"]
HOME = "wl-home"
PLANTED = "PlantedValue"
KINDS = {"Deployment": "apps", "StatefulSet": "apps", "DaemonSet": "apps", "ReplicaSet": "apps", "Job": "batch", "CronJob": "batch", "Pod": ""}
RESOURCES = "deployments.apps,statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch,cronjobs.batch,pods"
PAIRS = {("Pod", "ReplicaSet"), ("Pod", "StatefulSet"), ("Pod", "DaemonSet"), ("Pod", "Job"), ("ReplicaSet", "Deployment"), ("Job", "CronJob")}
KNOWN = {
    "containers.env.valueFrom.secretKeyRef": ("Secret", "env"), "containers.env.valueFrom.configMapKeyRef": ("ConfigMap", "env"),
    "containers.envFrom.secretRef": ("Secret", "env-from"), "containers.envFrom.configMapRef": ("ConfigMap", "env-from"),
    "imagePullSecrets": ("Secret", "image-pull"), "volumes.secret": ("Secret", "volume"), "volumes.configMap": ("ConfigMap", "volume"),
    "volumes.persistentVolumeClaim": ("PersistentVolumeClaim", "volume"),
    "volumes.projected.sources.secret": ("Secret", "projected-volume"), "volumes.projected.sources.configMap": ("ConfigMap", "projected-volume"),
    "volumes.azureFile": ("Secret", "volume-credential"), "volumes.csi.nodePublishSecretRef": ("Secret", "volume-credential"),
    **{f"volumes.{d}.secretRef": ("Secret", "volume-credential") for d in ("cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos")}}
NAMING = re.compile(r"\.(Secret|ConfigMap|LocalObjectReference|PersistentVolumeClaimVolume|AzureFileVolume)[A-Za-z]*$")


def kubectl(*args, stdin=None, check=True):
    done = subprocess.run([KUBECTL, "--kubeconfig", CONFIG, *args], input=stdin, capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"kubectl {' '.join(args[:4])}: {done.stderr[:1500]}")
    return done.stdout


def items(kind):
    return [o for ns in NAMESPACES for o in json.loads(kubectl("get", kind, "-n", ns, "-o", "json"))["items"]]


# --- The schema of the server -------------------------------------------------------------------------------------

def naming_fields():
    schemas = json.loads(kubectl("get", "--raw", "/openapi/v3/api/v1"))["components"]["schemas"]
    found = set()

    def refs(s):
        for x in [s, *s.get("allOf", []), s.get("items", {}), *s.get("items", {}).get("allOf", [])]:
            if isinstance(x, dict) and "$ref" in x:
                yield x["$ref"].rsplit("/", 1)[1]

    def walk(name, path, above):
        for field, s in schemas[name].get("properties", {}).items():
            at = [*path, "containers" if field in ("initContainers", "ephemeralContainers") else field]
            for ref in refs(s):
                if NAMING.search(ref):
                    found.add(".".join(at))
                elif ref not in above:
                    walk(ref, at, above | {name})
    walk("io.k8s.api.core.v1.PodSpec", [], set())
    return found


# --- The oracle ---------------------------------------------------------------------------------------------------

def valid(name):
    return len(name) <= 253 and re.fullmatch(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?", name) is not None


def pod_of(o):
    s = o["spec"]
    return s if o["kind"] == "Pod" else (s["jobTemplate"]["spec"] if o["kind"] == "CronJob" else s)["template"]["spec"]


def citations(o):
    """{(kind, name): [ways, every one optional]} and whether a name was wrong."""
    out, wrong = {}, False

    def cite(kind, name, way, optional):
        nonlocal wrong
        if not name:
            return
        if not valid(name):
            wrong = True
            return
        ways, all_optional = out.get((kind, name), (set(), True))
        out[kind, name] = (ways | {way}, all_optional and optional)

    def walk(node, path):
        if isinstance(node, list):
            for x in node:
                walk(x, path)
        elif isinstance(node, dict):
            at = ".".join(path)
            if at in KNOWN:
                kind, way = KNOWN[at]
                cite(kind, node.get("name") or node.get("secretName") or node.get("claimName"), way, node.get("optional", False))
                return
            if at == "volumes" and "ephemeral" in node:
                cite("PersistentVolumeClaimTemplate", node["name"], "ephemeral-volume", False)
            if at == "volumes" and o["kind"] == "Pod" and node["name"].startswith("kube-api-access-") and "projected" in node:
                node = {"projected": {"sources": [s for s in node["projected"]["sources"] if s.get("configMap", {}).get("name") != "kube-root-ca.crt"]}}  # put there by the server
            for k, x in node.items():
                walk(x, [*path, "containers" if k in ("initContainers", "ephemeralContainers") else k])
    walk(pod_of(o), [])
    if o["kind"] == "StatefulSet":
        for t in o["spec"].get("volumeClaimTemplates", []):
            cite("PersistentVolumeClaimTemplate", t["metadata"]["name"], "claim-template", False)
    return out, wrong


def token_volumes(pod):
    """(for the API server, for another audience)"""
    sources = [s["serviceAccountToken"] for v in pod.get("volumes", []) for s in v.get("projected", {}).get("sources", []) if "serviceAccountToken" in s]
    return any(not s.get("audience") for s in sources), any(s.get("audience") for s in sources)


def expected(objects, accounts):
    by_uid = {o["metadata"]["uid"]: o for o in objects}
    account = lambda o: pod_of(o).get("serviceAccountName") or "default"

    def owner(o):
        ref = next((r for r in o["metadata"].get("ownerReferences", []) if r.get("controller")), None)
        if not ref:
            return None, None
        group = ref["apiVersion"].split("/")[0] if "/" in ref["apiVersion"] else ""
        up = by_uid.get(ref["uid"])
        kind = "other" if KINDS.get(ref["kind"], group) != group or not re.fullmatch("[A-Za-z][A-Za-z0-9]*", ref["kind"]) else ref["kind"]
        real = (o["kind"], ref["kind"]) in PAIRS and KINDS[ref["kind"]] == group and up is not None and up["kind"] == ref["kind"] \
            and up["metadata"]["namespace"] == o["metadata"]["namespace"]
        return (up if real else None), kind

    def finished(o):
        if o["kind"] == "Pod":
            return o["status"].get("phase") in ("Succeeded", "Failed")
        return o["kind"] == "Job" and any(c["type"] in ("Complete", "Failed") and c["status"] == "True" for c in o["status"].get("conditions", []))

    listed, differing, still_running, mounting = {}, set(), set(), set()
    asks_nothing = lambda o: o["spec"].get("replicas", 1) == 0 if o["kind"] in ("Deployment", "StatefulSet", "ReplicaSet") else bool(o["spec"].get("suspend"))
    pulls = {(a["metadata"]["namespace"], a["metadata"]["name"]): {s["name"] for s in a.get("imagePullSecrets", [])} for a in accounts}
    for o in objects:
        top = o
        while owner(top)[0]:
            top = owner(top)[0]
        if top is not o and (finished(o) or account(o) == account(top)):
            if not finished(o) and (o["kind"] == "Pod" or o["kind"] == "Job" and not asks_nothing(o)):
                still_running.add(top["metadata"]["uid"])
            if o["kind"] == "Pod" and not finished(o) and token_volumes(o["spec"])[0]:
                mounting.add(top["metadata"]["uid"])
            if o["kind"] == "Pod" and not finished(o):
                mine, wrong = citations(o)
                theirs = set(citations(top)[0]) if not (top["kind"] == "ReplicaSet" and owner(top)[1] == "Deployment") else set()
                claims = {("PersistentVolumeClaim", f"{n}-{o['metadata']['name']}") for k, n in theirs
                          if k == "PersistentVolumeClaimTemplate" and top["kind"] == "StatefulSet"}
                copied = {("Secret", n) for n in pulls.get((o["metadata"]["namespace"], account(o)), ()) if mine.get(("Secret", n), [0])[0] == {"image-pull"}}
                if wrong or set(mine) - theirs - claims - copied:
                    differing.add(top["metadata"]["uid"])
            continue
        spec, kind = pod_of(o), o["kind"]
        revision = kind == "ReplicaSet" and owner(o)[1] == "Deployment"  # found or not: the connector keeps no more of it
        idle = asks_nothing(o)
        cites, wrong = ({}, False) if revision else citations(o)
        plain, other = token_volumes(spec)
        sa = next((a for a in accounts if a["metadata"]["name"] == account(o) and a["metadata"]["namespace"] == o["metadata"]["namespace"]), None)
        automount = spec.get("automountServiceAccountToken", (sa or {}).get("automountServiceAccountToken", True) if sa else None)
        without = "custom-audience" if other else "not-mounted"
        token = "not-determinable" if revision else "mounted" if plain \
            else without if kind == "Pod" else "not-determinable" if automount is None else "mounted" if automount else without
        listed[o["metadata"]["uid"]] = {
            "namespace": o["metadata"]["namespace"], "kind": kind, "name": o["metadata"]["name"], "account": account(o),
            "state": "finished" if finished(o) else "running" if not idle else "kept-revision" if revision else "idle", "token": token,
            "controller": owner(o)[1],
            "host_path": not revision and any("hostPath" in v for v in spec.get("volumes", [])), "wrong": wrong or revision,
            "cites": {f"{k}/{n}": [sorted(w), opt] for (k, n), (w, opt) in cites.items()}}
    for uid, w in listed.items():
        w["differ"] = uid in differing
        w["pods_mount"] = uid in mounting and w["token"] != "mounted"
        if uid in still_running and w["state"] != "running":
            w["state"] = "still-running"
    return listed


def reported(report):
    """The same shape, from the report."""
    out, cites = {}, collections.defaultdict(dict)
    for r in report["resources"]:
        for c in r.get("cited_by", []):
            cites[c["id"]][f"{r['type']}/{r['name']}"] = [c["ways"], c["optional"]]
    for a in report["service_accounts"]:
        for w in a["workloads"]:
            out[w["id"]] = {"namespace": a["namespace"], "kind": w["kind"], "name": w["name"], "account": a["name"], "state": w["state"], "token": w["token"],
                            "controller": w.get("controller_kind"), "host_path": w.get("mounts_a_path_of_the_node", False),
                            "wrong": w.get("citations_incomplete", False), "cites": cites.pop(w["id"], {}), "differ": w.get("a_pod_cites_more", False),
                            "pods_mount": w.get("a_pod_still_mounts_the_token", False)}
    assert not cites, "a citation of a workload that no account lists"
    return out


def conclusions(listed, accounts):
    out = {(a["metadata"]["namespace"], a["metadata"]["name"]): "none-observed" for a in accounts}
    for w in listed.values():
        key = w["namespace"], w["account"]
        if w["state"] in ("running", "still-running"):
            out[key] = "workloads-observed"
        elif out.get(key) != "workloads-observed":
            out[key] = "only-not-running"
    return out


# --- The generator ------------------------------------------------------------------------------------------------

class Generator:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.seen = collections.Counter()

    def name(self, wrong=False, empty=False):
        """The server refuses a wrong name in a container and takes it in a volume; some credentials may be empty too."""
        x = self.r.random()
        if empty and x > 0.95:
            self.seen["empty-name"] += 1
            return ""
        if wrong and x < 0.04:
            self.seen["wrong-name"] += 1
            return self.r.choice([f"Not_{PLANTED}", "a b"])
        return self.r.choice(["db", "tls", "cfg", "reg.cred", "cache"])

    def ref(self, wrong=False):
        x = {"name": self.name(wrong)}
        if self.r.random() < 0.4:
            x["optional"] = self.r.random() < 0.7
        return x

    def container(self, name):
        r, env, env_from = self.r, [{"name": "PLAIN", "value": PLANTED}], []
        for i in range(r.choice([0, 0, 1, 2])):
            kind = r.choice(["secretKeyRef", "configMapKeyRef"])
            env.append({"name": f"E{i}", "valueFrom": {kind: {**self.ref(), "key": PLANTED}}})
        for _ in range(r.choice([0, 0, 1])):
            env_from.append({"prefix": PLANTED, r.choice(["secretRef", "configMapRef"]): self.ref()})
        return {"name": name, "image": f"registry.invalid/{PLANTED.lower()}", "command": [PLANTED], "args": [PLANTED], "env": env, "envFrom": env_from}

    def volume(self, i):
        r = self.r
        local, credential = lambda: {"name": self.name(True)}, lambda: {"name": self.name(True, True)}
        source = r.choice([
            lambda: {"secret": {"secretName": self.name(True), "optional": r.random() < 0.5}}, lambda: {"configMap": self.ref(True)},
            lambda: {"persistentVolumeClaim": {"claimName": self.name(True)}}, lambda: {"hostPath": {"path": f"/{PLANTED}"}},
            lambda: {"projected": {"sources": [{r.choice(["secret", "configMap"]): self.ref(True)}]}},
            lambda: {"projected": {"sources": [{"serviceAccountToken": {"path": "t", **({"audience": PLANTED} if r.random() < 0.5 else {})}}]}},
            lambda: {"csi": {"driver": "d.invalid", "nodePublishSecretRef": {"name": self.name()}}}, lambda: {"azureFile": {"secretName": self.name(True), "shareName": PLANTED}},
            lambda: {"cephfs": {"monitors": [PLANTED], "secretRef": credential()}}, lambda: {"cinder": {"volumeID": PLANTED, "secretRef": local()}},
            lambda: {"flexVolume": {"driver": "d.invalid/x", "secretRef": credential()}}, lambda: {"storageos": {"volumeName": "v", "secretRef": local()}},
            lambda: {"iscsi": {"targetPortal": "10.0.0.1:3260", "iqn": "iqn.2001-04.com.example:s", "lun": 0, "secretRef": credential()}},
            lambda: {"rbd": {"monitors": [PLANTED], "image": PLANTED, "secretRef": credential()}},
            lambda: {"scaleIO": {"gateway": PLANTED, "system": PLANTED, "volumeName": "v", "secretRef": credential()}},
            lambda: {"ephemeral": {"volumeClaimTemplate": {"spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}}}])()
        self.seen["volume:" + next(iter(source))] += 1
        return {"name": f"v{i}", **source}

    def pod(self, restart="Always"):
        r = self.r
        spec = {"restartPolicy": restart, "containers": [self.container("app")], "volumes": [self.volume(i) for i in range(r.choice([0, 0, 1, 2, 3]))]}
        if r.random() < 0.2:
            spec["initContainers"] = [self.container("init")]
        account = r.choice([None, "plain", "silent", "loud", "ghost"])
        if account:
            spec["serviceAccountName"] = account
        if r.random() < 0.4:
            spec["automountServiceAccountToken"] = r.random() < 0.5
        if r.random() < 0.2:
            spec["imagePullSecrets"] = [{"name": self.name(True, True)}]
        return spec

    def top(self, i):
        """A workload without a controller."""
        r = self.r
        kind = r.choice(["Deployment", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"])
        labels = {"app": f"w{i}"}
        spec = self.pod("Never" if kind in ("Job", "CronJob") else "Always")
        if kind == "Pod":
            spec["serviceAccountName"] = spec.get("serviceAccountName", "default").replace("ghost", "plain")
            return self.item(kind, f"w{i}", spec)
        body = {"template": {"metadata": {"labels": labels, "annotations": {"note": PLANTED}}, "spec": spec}}
        if kind not in ("Job", "CronJob"):
            body["selector"] = {"matchLabels": labels}
        if kind in ("Deployment", "StatefulSet", "ReplicaSet") and r.random() < 0.6:
            body["replicas"] = r.choice([0, 1, 3])
        if kind == "StatefulSet":
            body["serviceName"] = "s"
            body["volumeClaimTemplates"] = [{"metadata": {"name": n}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}
                                            for n in r.sample(["data", "logs"], r.choice([0, 1, 2]))]
        if kind == "Job" and r.random() < 0.4:
            body["suspend"] = r.random() < 0.5
        if kind == "CronJob":
            body = {"schedule": "0 0 1 1 *", "suspend": r.random() < 0.4, "jobTemplate": {"spec": body}}
        return self.item(kind, f"w{i}", body)

    @staticmethod
    def item(kind, name, spec, owner=None):
        group = KINDS[kind]
        meta = {"name": name, "annotations": {"note": PLANTED}, "labels": {"label": PLANTED, "app": name.split("-")[0]}}
        if owner:
            meta["ownerReferences"] = [owner]
        return {"apiVersion": f"{group}/v1" if group else "v1", "kind": kind, "metadata": meta, "spec": spec}

    @staticmethod
    def owner(o, **changes):
        return {"apiVersion": o["apiVersion"], "kind": o["kind"], "name": o["metadata"]["name"], "uid": o["metadata"]["uid"], "controller": True, **changes}

    def child(self, up, n):
        """What a controller would make of `up`, changed at times: another account, another citation, a forged reference."""
        r, name = self.r, f"{up['metadata']['name']}-{n}"
        spec = json.loads(json.dumps(pod_of(up)))
        kind = {"Deployment": "ReplicaSet", "CronJob": "Job"}.get(up["kind"], "Pod")
        owner = self.owner(up)
        for what, chance in (("another-account", 0.2), ("another-citation", 0.2), ("forged", 0.15)):
            if r.random() < chance:
                self.seen[what] += 1
                if what == "another-account":
                    spec["serviceAccountName"] = r.choice(["plain", "silent"])
                    spec.pop("serviceAccount", None)
                elif what == "another-citation":
                    spec["containers"][0].setdefault("env", []).append({"name": "MORE", "valueFrom": {"secretKeyRef": {"name": "only-the-pod", "key": "k"}}})
                else:
                    owner = self.owner(up, **r.choice([{"uid": "00000000-0000-4000-8000-000000000000"}, {"apiVersion": "other.invalid/v1"},
                                                       {"kind": "Rollout", "apiVersion": "argoproj.io/v1alpha1"}, {"kind": "Deployment", "apiVersion": "apps/v1"}]))
        if kind == "Pod":
            if spec.get("serviceAccountName") == "ghost":  # admission refuses it: a controller would never make this pod
                spec["serviceAccountName"] = "plain"
                spec.pop("serviceAccount", None)
            if r.random() < 0.1:  # the name that the server gives to its own volume, taken by somebody
                self.seen["volume-named-as-the-server-does"] += 1
                spec["automountServiceAccountToken"] = False
                spec["volumes"] = spec.get("volumes", []) + [{"name": "kube-api-access-mine", "projected": {"sources": [
                    {"configMap": {"name": n}} for n in r.sample(["kube-root-ca.crt", "settings-of-the-pod"], r.choice([1, 2]))]}}]
            if up["kind"] == "StatefulSet":
                spec["volumes"] = spec.get("volumes", []) + [{"name": t["metadata"]["name"], "persistentVolumeClaim": {"claimName": f"{t['metadata']['name']}-{name}"}}
                                                             for t in up["spec"].get("volumeClaimTemplates", [])]
            return self.item(kind, name, spec, owner)
        body = {"template": {"metadata": {"labels": {"app": up["metadata"]["name"]}}, "spec": spec}}
        if kind == "ReplicaSet":
            body.update(selector={"matchLabels": {"app": up["metadata"]["name"]}}, replicas=r.choice([0, 1]))
        return self.item(kind, name, body, owner)


def create(ns, objects, *options):
    """What the server answers: one document for each object, in order."""
    if not objects:
        return []
    text = kubectl("create", "-n", ns, "-o", "json", "--validate=false", *options, "-f", "-",
                   stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})).strip()
    out, at = [], 0
    while at < len(text):
        o, end = json.JSONDecoder().raw_decode(text, at)
        out.append(o)
        at = end + len(text[end:]) - len(text[end:].lstrip())
    assert len(out) == len(objects)
    return out


def sample(g):
    for ns in NAMESPACES:
        kubectl("delete", RESOURCES, "--all", "-n", ns, "--grace-period=0", "--force", "--cascade=background", "--timeout=60s")
        level = create(ns, [g.top(i) for i in range(g.r.randint(3, 10))])
        made = list(level)
        while level:
            if g.r.random() < 0.3:  # the pods already made keep what admission gave them, the templates follow the account
                g.seen["account-changed"] += 1
                kubectl("patch", "serviceaccount", g.r.choice(["plain", "silent", "loud"]), "-n", ns, "--type=merge",
                        "-p", json.dumps({"automountServiceAccountToken": g.r.choice([True, False, None])}))
            level = create(ns, [g.child(up, f"{n}") for up in level if up["kind"] != "Pod" for n in range(g.r.choice([0, 1, 2]))])
            made += level
        if g.r.random() < 0.5:  # the token is taken away while the pods run
            g.seen["token-taken-away"] += 1
            for name in g.r.sample(["plain", "silent", "loud"], 2):
                kubectl("patch", "serviceaccount", name, "-n", ns, "--type=merge", "-p", '{"automountServiceAccountToken": false}')
            for o in made:
                if o["kind"] in ("Deployment", "StatefulSet", "DaemonSet") and g.r.random() < 0.3:
                    kubectl("patch", o["kind"].lower(), o["metadata"]["name"], "-n", ns, "--type=merge",
                            "-p", '{"spec": {"template": {"spec": {"automountServiceAccountToken": false}}}}')
        for o in made:
            if o["kind"] in ("Pod", "Job") and g.r.random() < 0.2:
                g.seen["finished"] += 1
                status = {"phase": g.r.choice(["Succeeded", "Failed"])} if o["kind"] == "Pod" else {
                    "startTime": "2026-12-01T10:00:00Z", "completionTime": "2026-12-01T10:01:00Z",
                    "conditions": [{"type": t, "status": "True", "lastTransitionTime": "2026-12-01T10:01:00Z"} for t in ("SuccessCriteriaMet", "Complete")]}
                kubectl("patch", o["kind"].lower(), o["metadata"]["name"], "-n", ns, "--subresource=status", "--type=merge", "-p", json.dumps({"status": status}))


def mounted_by_server(listed, objects):
    """For each listed template, the token volumes of a pod that the server would admit from it."""
    out = {}
    for ns in NAMESPACES:
        wanted = [o for o in objects if o["metadata"]["uid"] in listed and o["kind"] != "Pod" and o["metadata"]["namespace"] == ns
                  and listed[o["metadata"]["uid"]]["token"] != "not-determinable"
                  and listed[o["metadata"]["uid"]]["account"] != "ghost"]  # admission refuses a pod whose account is missing
        pods = [{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": f"try-{i}"}, "spec": pod_of(o)} for i, o in enumerate(wanted)]
        for o, pod in zip(wanted, create(ns, pods, "--dry-run=server")):
            plain, other = token_volumes(pod["spec"])
            out[o["metadata"]["uid"]] = "mounted" if plain else "custom-audience" if other else "not-mounted"
    return out


def setup():
    rules = [{"apiGroups": ["apps"], "resources": ["deployments", "statefulsets", "daemonsets", "replicasets"], "verbs": ["list"]},
             {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": ["list"]}, {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]
    rbac, subject = "rbac.authorization.k8s.io", [{"kind": "ServiceAccount", "name": "discovery", "namespace": HOME}]
    role = lambda name, rules: {"apiVersion": f"{rbac}/v1", "kind": "ClusterRole", "metadata": {"name": name}, "rules": rules}
    items = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in [HOME, *NAMESPACES]]
    items += [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "discovery", "namespace": HOME}},
              role("wl-cluster", [{"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"]},
                                  {"apiGroups": [rbac], "resources": ["clusterroles", "clusterrolebindings"], "verbs": ["list"]}]),
              role("wl-namespace", [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["list"]},
                                    {"apiGroups": [rbac], "resources": ["roles", "rolebindings"], "verbs": ["list"]}]), role("wl-workloads", rules),
              {"apiVersion": f"{rbac}/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "wl-cluster"}, "subjects": subject,
               "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": "wl-cluster"}}]
    for ns in NAMESPACES:
        items += [{"apiVersion": f"{rbac}/v1", "kind": "RoleBinding", "metadata": {"name": n, "namespace": ns}, "subjects": subject,
                   "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": n}} for n in ("wl-namespace", "wl-workloads")]
        items += [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "plain", "namespace": ns}, "imagePullSecrets": [{"name": "from-account"}]},
                  {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "silent", "namespace": ns}, "automountServiceAccountToken": False},
                  {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "loud", "namespace": ns}, "automountServiceAccountToken": True,
                   "secrets": [{"name": "tls"}]}]
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))


def main():
    global CONFIG
    p = argparse.ArgumentParser()
    for name in ("kubeconfig", "ca", "classpath", "java"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--samples", type=int, default=40)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out")
    a = p.parse_args()
    CONFIG = a.kubeconfig
    server = json.loads(kubectl("config", "view", "-o", "json"))["clusters"][0]["cluster"]["server"]
    if not re.fullmatch(r"https://127\.0\.0\.1:\d+", server):
        raise SystemExit("the server is not on the loopback address")
    version = json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    fields = naming_fields()
    if fields != set(KNOWN):
        raise SystemExit(f"the schema of {version} names objects in other fields: {sorted(fields ^ set(KNOWN))}")
    setup()
    g, wrong, counts = Generator(a.seed), [], collections.Counter()
    work = pathlib.Path(tempfile.mkdtemp())
    token = work / "token"
    token.write_text(kubectl("create", "token", "discovery", "-n", HOME, "--duration=4h").strip())
    token.chmod(0o600)
    java = subprocess.Popen([a.java, "--enable-native-access=ALL-UNNAMED", "-cp", a.classpath, "io.identivyr.app.core.access.WorkloadsReal", server, a.ca, str(token),
                             ",".join(NAMESPACES)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    out = work / "out.json"
    for n in range(a.samples):
        sample(g)
        objects, accounts = items(RESOURCES), items("serviceaccounts")
        java.stdin.write(f"true {out}\n")
        java.stdin.flush()
        while (line := java.stdout.readline().strip()) != "done":
            if not line and java.poll() is not None:
                raise SystemExit("the product stopped")
        text = out.read_text()
        got = json.loads(text)
        want = expected(objects, accounts)
        have = reported(got["report"])
        for uid in sorted(want.keys() | have.keys()):
            counts["workloads"] += 1
            counts["citations"] += len(want.get(uid, {}).get("cites", {}))
            if want.get(uid) != have.get(uid):
                wrong.append({"sample": n, "workload": uid, "expected": want.get(uid), "reported": have.get(uid)})
        for (ns, name), conclusion in conclusions(want, accounts).items():
            counts["accounts"] += 1
            counts["conclusion:" + conclusion] += 1
            row = next((x for x in got["report"]["service_accounts"] if (x["namespace"], x["name"]) == (ns, name)), None)
            depends = sorted({c for w in want.values() if (w["namespace"], w["account"]) == (ns, name) for c in w["cites"]})
            # A wrong name makes the citations of its namespace partial, not the workloads.
            if row is None or row["conclusion"] != conclusion or sorted(f"{d['type']}/{d['name']}" for d in row["depends_on"]) != depends:
                wrong.append({"sample": n, "account": f"{ns}/{name}", "expected": [conclusion, depends], "reported": row})
        for uid, answer in mounted_by_server(want, objects).items():
            counts["tokens"] += 1
            counts["token:" + answer] += 1
            if have.get(uid, {}).get("token") != answer:
                wrong.append({"sample": n, "token of": uid, "server": answer, "reported": have.get(uid)})
        counts["planted-in-the-cluster"] += PLANTED in json.dumps(objects)
        if PLANTED.lower() in text.lower():
            wrong.append({"sample": n, "a planted value": re.findall(".{60}" + PLANTED + ".{20}", text, re.I)[:3]})
        for w in want.values():
            counts["kind:" + w["kind"]] += 1
            counts["state:" + w["state"]] += 1
            counts["differ"] += w["differ"]
            counts["pods-mount"] += w["pods_mount"]
            counts["wrong-names"] += w["wrong"]
        counts["objects"] += len(objects)
    java.stdin.close()
    java.wait(60)
    token.unlink()
    result = {"server": version, "samples": a.samples, "seed": a.seed, "counts": dict(sorted(counts.items())), "generated": dict(sorted(g.seen.items())),
              "disagreements": len(wrong), "first": wrong[:5]}
    print(json.dumps(result, indent=1))
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(result, indent=1) + "\n")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
