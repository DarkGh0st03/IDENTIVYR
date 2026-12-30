"""Whoever steals the discovery identity of the cluster, and what the collection keeps (B06, B07, C08, S03). verification.sh drives it.

  python3 -m gate.discovery rights off|on       every right of the discovery token, in every namespace: without and with the optional right on the workloads
  python3 -m gate.discovery plant               workloads with a recognisable secret in each place where people write one
  python3 -m gate.discovery asked off|on|invalid        what the read plane asked the API server in the discovery just made
  python3 -m gate.discovery misname             one more workload, which cites a Secret by a name that cannot be one
  python3 -m gate.discovery kept FILE...        whether a secret of a workload is in the core's database or in one of these files
  python3 -m gate.discovery remove              the workloads again

The cluster is the product's laboratory; the identity is the one that its own script makes.
"""

import base64
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from . import blast
from .cluster import RBAC_GROUP, Api
from .verification import EXPECTED, WORK, kubectl

HOME, ACCOUNT = "identivyr-system", "identivyr-discovery"
WORKLOADS = [("apps", r) for r in ("deployments", "statefulsets", "daemonsets", "replicasets")] + [("batch", r) for r in ("jobs", "cronjobs")] + [("", "pods")]
CARRIER, MISNAMED, REQUESTS, MARKS = "gate-s03", "gate-s03-name", WORK / "requests.log", WORK / "marks.json"


def covered() -> list[str]:
    return os.environ["GATE_V_NAMESPACES"].split(",")


def verdict(case: str, problems: list, note: str = "") -> bool:
    print(f"{'FAIL' if problems else 'ok  '} {case} {EXPECTED[case]['given']}; {EXPECTED[case]['action']}" + (": " + "; ".join(problems) if problems else "") + (f"\n     {note}" if note else ""))
    return bool(problems)


# --- The stolen token --------------------------------------------------------------------------------------------


def wanted(on: bool) -> set[tuple]:
    rights = {(blast.CLUSTER_WIDE, RBAC_GROUP, r, "", "list") for r in ("clusterroles", "clusterrolebindings")}
    rights |= {(blast.CLUSTER_WIDE, "", "namespaces", n, "get") for n in ("kube-system", *covered())}
    rights |= {(n, g, r, "", "list") for n in covered() for g, r in ((RBAC_GROUP, "roles"), (RBAC_GROUP, "rolebindings"), ("", "serviceaccounts"))}
    return rights | ({(n, g, r, "", "list") for n in covered() for g, r in WORKLOADS} if on else set())


def attempts(api: Api, on: bool, others: list[str]) -> list[tuple]:
    """Real requests that must be refused: name, method, path, body."""
    first, out = covered()[0], []
    base = lambda group, namespace: (f"/apis/{group}/v1" if group else "/api/v1") + f"/namespaces/{namespace}"  # noqa: E731
    probe = {"metadata": {"name": "gate-probe"}}
    for group, resource in WORKLOADS:
        path = f"{base(group, first)}/{resource}"
        out += [(f"read one of {resource}", "GET", f"{path}/{CARRIER}", None), (f"watch {resource}", "GET", f"{path}?watch=1&timeoutSeconds=1", None),
                (f"create {resource}", "POST", path, probe), (f"change {resource}", "PATCH", f"{path}/{CARRIER}", {}), (f"delete {resource}", "DELETE", f"{path}/{CARRIER}", None),
                (f"delete all {resource}", "DELETE", path, None), (f"list {resource} of the whole cluster", "GET", path.replace(f"/namespaces/{first}", ""), None),
                *((f"list {resource} in {n}", "GET", f"{base(group, n)}/{resource}", None) for n in others)]
        if not on:
            out.append((f"list {resource}", "GET", path, None))
    pod = f"/api/v1/namespaces/{first}/pods/{CARRIER}"
    out += [("read the log of a Pod", "GET", f"{pod}/log", None), ("run a command in a Pod", "POST", f"{pod}/exec?command=id&stdout=1", None), ("attach to a Pod", "POST", f"{pod}/attach?stdout=1", None),
            ("reach a port of a Pod", "POST", f"{pod}/portforward", None), ("reach a Pod through the API server", "GET", f"{pod}/proxy/", None),
            ("add a container to a Pod", "PATCH", f"{pod}/ephemeralcontainers", {}), ("bind a Pod to a node", "POST", f"{pod}/binding", probe)]
    for resource in ("secrets", "configmaps", "persistentvolumeclaims", "events", "services", "endpoints"):
        out += [(f"list {resource}", "GET", f"/api/v1/namespaces/{first}/{resource}", None), (f"read one of {resource}", "GET", f"/api/v1/namespaces/{first}/{resource}/gate-none", None)]
    rbac = f"/apis/{RBAC_GROUP}/v1/namespaces/{first}"
    return out + [("read nodes", "GET", "/api/v1/nodes", None), ("list the namespaces", "GET", "/api/v1/namespaces", None), ("create a RoleBinding", "POST", f"{rbac}/rolebindings", probe),
                  ("delete a RoleBinding", "DELETE", f"{rbac}/rolebindings/{ACCOUNT}", None), ("change a Role", "PATCH", f"{rbac}/roles/gate-none", {}),
                  ("widen its own ClusterRole", "PATCH", f"/apis/{RBAC_GROUP}/v1/clusterroles/{ACCOUNT}-namespace", {}),
                  ("make a token", "POST", f"/api/v1/namespaces/{HOME}/serviceaccounts/{ACCOUNT}/token", {"spec": {}}),
                  ("ask what another may do", "POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", {"spec": {"user": "x", "nonResourceAttributes": {"path": "/", "verb": "get"}}})]


def call(api: Api, method: str, path: str, body) -> tuple[int, dict]:
    """The API server answers some of these in plain text."""
    try:
        return api.call(method, path, body, "application/merge-patch+json" if method == "PATCH" else None)
    except json.JSONDecodeError:
        return 200, {}


def rights(state: str) -> int:
    on, case = state == "on", "B07" if state == "on" else "B06"
    url, ca = os.environ["GATE_V_CLUSTER"], Path(os.environ["GATE_V_CLUSTER_CA"])
    mint = lambda account, namespace: kubectl("create", "token", account, "-n", namespace, "--duration", "10m").strip()  # noqa: E731
    api, baseline = Api(url, ca, token=mint(ACCOUNT, HOME)), Api(url, ca, token=mint("default", "default"))
    namespaces = [n["metadata"]["name"] for n in json.loads(kubectl("get", "namespaces", "-o", "json"))["items"]]
    others = [n for n in namespaces if n not in covered()]
    if not {"kube-system", HOME} <= set(others) or not set(covered()) <= set(namespaces):
        raise SystemExit(f"FAIL the namespaces are not those of the laboratory: {namespaces}")
    found = blast.measure(None, api, baseline, namespaces)
    problems, tries = blast.compare("the discovery", found, wanted(on)), attempts(api, on, others)
    for text, method, path, body in tries:
        if (status := call(api, method, path, body)[0]) != 403:
            problems.append(f"the discovery can {text}: {status} instead of 403")
    if (status := blast.Api_impersonating(api).call("GET", "/api/v1/namespaces/kube-system")[0]) != 403:
        problems.append(f"the discovery can act as another user: {status}")
    note = f"exactly {len(found)} rights in {len(namespaces)} namespaces; {len(tries) + 1} real requests to be refused"
    if on and not blast.compare("the discovery", found, wanted(False)):
        problems.append("control: the seven rights that were added are not seen")
    if on:
        # Not a passed test: it says how much the optional right costs.
        marks, namespace = json.loads(MARKS.read_text()), covered()[0]
        seen = "".join(json.dumps(api.expect("GET", (f"/apis/{g}/v1" if g else "/api/v1") + f"/namespaces/{namespace}/{r}")) for g, r in WORKLOADS)
        readable = sorted(k for k, v in marks.items() if v in seen)
        if not readable:
            problems.append("control: the token does not see the planted workloads, so nothing is said about their secrets")
        note += f"\nnote B07: with the token alone, {len(readable)} of {len(marks)} secrets written in clear in a workload can be read ({', '.join(readable)}): a residual risk, not a passed test."
    return verdict(case, problems, note)


# --- What is asked and what is kept ------------------------------------------------------------------------------


def plant() -> int:
    marks = {k: f"gate{secrets.token_hex(20)}" for k in ("value of a variable", "argument", "command", "annotation", "text of a probe", "annotation of the template")}
    MARKS.touch(mode=0o600)
    MARKS.write_text(json.dumps(marks))
    container = {"name": "main", "image": "registry.invalid/none:0", "command": ["/bin/none", "--password", marks["command"]], "args": [f"--token={marks['argument']}"],
                 "env": [{"name": "GATE_PASSWORD", "value": marks["value of a variable"]}], "livenessProbe": {"exec": {"command": ["check", marks["text of a probe"]]}}}
    spec, labels = {"containers": [container], "automountServiceAccountToken": False}, {"gate": CARRIER}
    template = {"metadata": {"labels": labels, "annotations": {"gate/note": marks["annotation of the template"]}}, "spec": spec}
    job = {**template, "spec": {**spec, "restartPolicy": "Never"}}
    head = {"name": CARRIER, "namespace": covered()[0], "annotations": {"gate/note": marks["annotation"]}}
    choose, many = {"selector": {"matchLabels": labels}, "template": template}, []
    for kind, s in (("Deployment", {"replicas": 0, **choose}), ("ReplicaSet", {"replicas": 0, **choose}), ("StatefulSet", {"replicas": 0, "serviceName": CARRIER, **choose}),
                    ("DaemonSet", {**choose, "template": {**template, "spec": {**spec, "nodeSelector": {"gate": "nowhere"}}}})):
        many.append({"apiVersion": "apps/v1", "kind": kind, "metadata": head, "spec": s})
    many += [{"apiVersion": "batch/v1", "kind": "Job", "metadata": head, "spec": {"suspend": True, "template": job}},
             {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": head, "spec": {"suspend": True, "schedule": "0 0 1 1 *", "jobTemplate": {"spec": {"template": job}}}},
             # It never starts: no node has that label.
             {"apiVersion": "v1", "kind": "Pod", "metadata": head, "spec": {**spec, "nodeSelector": {"gate": "nowhere"}}}]
    kubectl("apply", "-f", "-", item={"apiVersion": "v1", "kind": "List", "items": many})
    print(f"     {len(many)} workloads, one of each kind, with {len(marks)} recognisable secrets")
    return 0


def deployment(called: str, **spec) -> dict:
    labels = {"gate": called}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": called, "namespace": covered()[0]}, "spec": {"replicas": 0, "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": {"automountServiceAccountToken": False, "containers": [{"name": "main", "image": "registry.invalid/none:0", **spec.pop("container", {})}], **spec}}}}


def misname() -> int:
    """The way of the errors: a text that the connector refuses is the one that ends in a log."""
    marks = json.loads(MARKS.read_text()) | {"name that no Secret can have": f"Gate{secrets.token_hex(20).upper()}"}
    MARKS.write_text(json.dumps(marks))
    kubectl("apply", "-f", "-", item=deployment(MISNAMED, volumes=[{"name": "v", "secret": {"secretName": marks["name that no Secret can have"], "optional": True}}]))
    return 0


def remove() -> int:
    kubectl("delete", "deployment", MISNAMED, "-n", covered()[0], "--ignore-not-found")
    kubectl("delete", "deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,pods", CARRIER, "-n", covered()[0], "--ignore-not-found", "--wait=false")
    return 0


def parts(path: str) -> tuple:
    """Namespace, group, resource and the rest of a path of the API server."""
    m = re.fullmatch(r"/(?:api|apis/([^/]+))/v1(?:/namespaces/([^/]+))?(?:/([a-z]+))?(?:/(.+))?", urlsplit(path).path)
    return (m[2] or "", m[1] or "", m[3] or "", m[4] or "") if m else ("?", path, "", "")


def asked(state: str) -> int:
    on, problems, seen = state == "on", [], set()
    lines = [line.split(" ", 1) for line in REQUESTS.read_text().splitlines()]
    if state == "invalid":      # a value that is neither yes nor no is not taken for one of them
        return verdict("C08", [f"invalid: {len(lines)} requests were sent"] if lines else [], "invalid: no request")
    for method, path in lines:
        namespace, group, resource, rest = parts(path)
        if group == "authorization.k8s.io":
            continue            # the access verifier, by the same way
        known = (group, resource) in WORKLOADS
        if known:
            seen.add((namespace, group, resource))
        allowed = {*WORKLOADS} if on else set()
        reads = allowed | {(RBAC_GROUP, r) for r in ("roles", "rolebindings", "clusterroles", "clusterrolebindings")} | {("", "serviceaccounts"), ("", "")}
        if method != "GET" or (group, resource) not in reads or rest or re.search(r"[?&]watch=", path) or namespace not in ("", "kube-system", *covered()) \
                or known and namespace not in covered():
            problems.append(f"asked {method} {path[:120]}")
    if not any(parts(p)[2] == "rolebindings" for _, p in lines):
        problems.append("control: the proxy saw no discovery")
    if on and (missing := {(n, *w) for n in covered() for w in WORKLOADS} - seen):
        problems.append(f"control: {len(missing)} lists of workloads were never asked")
    return verdict("C08", [f"{state}: {p}" for p in problems[:10]], f"{state}: {len(lines)} requests, {len(seen)} lists of workloads")


def kept(*files: str) -> int:
    marks = json.loads(MARKS.read_text())
    problems, database = [], os.environ["GATE_V_PLATFORM_DB"]
    with tempfile.TemporaryFile(dir=WORK) as dump:
        subprocess.run(["docker", "exec", "-u", "postgres", database, "pg_dump", "--inserts", "--restrict-key=gate", "-d", "identivyr"], check=True, stdout=dump, stderr=subprocess.PIPE)
        dump.seek(0)
        places = {"the core's database": dump.read(), **{Path(f).name: Path(f).read_bytes() for f in files}}
    # Without this, not finding anything could mean looking in the wrong place.
    for where in ("the core's database", Path(files[-1]).name):
        if CARRIER.encode() not in places[where]:
            problems.append(f"control: the workloads themselves are not in {where}")
    for name, value in marks.items():
        raw = value.encode()
        # As it is, in hexadecimal, in base64 at each of the three alignments, and a part of it.
        forms = {raw, raw.hex().encode(), raw[:16], *(base64.b64encode(b"\0" * n + raw)[4:-4] for n in range(3))}
        problems += [f"the {name} is in {where}" for where, held in places.items() if any(f in held for f in forms)]
    return verdict("S03", problems, f"{len(marks)} secrets sought in the dump of the database and in {len(files)} files")


if __name__ == "__main__":
    commands = {"rights": rights, "plant": plant, "asked": asked, "kept": kept, "remove": remove, "misname": misname}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or sys.argv[1] in ("rights", "asked") and sys.argv[2:] not in (["on"], ["off"], *([["invalid"]] if sys.argv[1] == "asked" else [])) or sys.argv[1] == "kept" and len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(commands[sys.argv[1]](*sys.argv[2:]))
