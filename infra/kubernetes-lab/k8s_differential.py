"""M2-5: generated RBAC configurations, the evaluator of M2-4 and a disposable cluster asked the same questions.

NOT product code. Laboratory only: the cluster is a disposable one, such as that of apiserver-lab.sh, every user and group exists
only as a name in a SubjectAccessReview, and the script refuses a kubeconfig whose server is not on the loopback address.

For every sample: write a generated configuration, wait until the authorizer has it, read all RBAC objects back, ask both
sides, read the objects again. If anything changed in between, the whole sample is INVALID and counts for nothing.

Three identities, never mixed. The administrator of the disposable cluster writes the generated objects. The ORACLE is a ServiceAccount
that may only create SubjectAccessReviews and list RBAC objects and ServiceAccounts: every reading and every answer comes from it, and
the script stops if it can do more. The discovery identity of the laboratory is used by the read plane alone.

With --pipeline, one sample in --every goes the whole way: the real read plane discovers the cluster, the real core ingests and publishes
the run in a real database, and the evaluator answers from what SourceLoader reads back. The same sources are used again and again, so the
history of the earlier samples is there, retired objects included. At the end two fixed samples go the same way (`fixed`), because few random
ones have rules that differ in one list only. A withheld namespace is one that the policy of the source does not cover.

With --requests, questions about identities that can log in (the generated ServiceAccounts and the anonymous user) are also sent as real
HTTP requests, with their own tokens, as a dry run. SubjectAccessReview answers whatever is asked; the endpoint does not. The
evaluator gets what was read back, aggregated rules as materialized and the cluster's own roles included, never what was
generated.

Every question is classed before anybody is asked, by rules that look at the question only (`classify`):
  decided            all groups are known: UNKNOWN is a result to be explained, not an agreement
  name-open          a create without a name: POST is one, and the oracle answers for it, but an apply carries the name. UNKNOWN is right if the
                     oracle says no to it, and yes with one of the generated names; the reason must say so. DENIED is then wrong
  name-unseen        a create or deletecollection with a name that the server may not see. The oracle is asked with the name and without:
                     if the two differ no answer is right but UNKNOWN, and the reason must say so. The real request is the one without
  groups-unknown     the evaluator is not told the groups; the oracle is, and holds the truth. An UNKNOWN is wrong if the oracle allows it to the
                     user without any of those groups: then the name, or being authenticated, is enough
  uncovered          a namespace that does not exist, or that is withheld from the evaluator; the oracle holds the truth
  no-request         no endpoint of this server takes such a request, says its own discovery document; not compared. SubjectAccessReview
                     answers all the same, so an agreement would prove nothing. The evaluator may refuse these, and only these
  oracle-artefact    a request that the server authorizes with other attributes, or for a name nobody can present; not compared
  out-of-domain      another authorizer decides: anything but UNKNOWN is an error

  python -I k8s_differential.py --classpath <test-classes;classes;deps> --java <java> [--samples 50] [--questions 80]
         [--seed 1] --kubeconfig FILE [--mistake NAME] [--disturb 0.0] [--requests] [--out k8s_differential_results.json]
         [--pipeline <class path of core-app and its tests> --read-plane <jar or class path> --every 50]
Exit code 1 if there is a disagreement, an unexplained UNKNOWN, an undetected disturbance, or a real request that contradicts the oracle.
"""
from __future__ import annotations

import argparse
import base64
import collections
import copy
import hashlib
import http.client
import json
import os
import pathlib
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

KUBECTL = os.environ.get("KUBECTL", "kubectl")
RBAC = "rbac.authorization.k8s.io"
LABEL = "idv-differential"
A, B, C = "diff-a", "diff-b", "diff-c"
SA = "system:serviceaccount"
AUTH, MASTERS = "system:authenticated", "system:masters"
LAB = "idv-differential"
ERRORS = ("FALSE", "UNEXPLAINED", "OUT-OF", "REFUSED", "DENIED", "MISSED")
KINDS = ("roles", "clusterroles", "rolebindings", "clusterrolebindings")

USERS = ["ann", "bob", "CN=eve;O=corp", "ops", f"{SA}:{A}:sa1", f"{SA}:{B}:sa1", f"{SA}:{A}:ghost", "system:anonymous", "system:node:n1"]
GROUPS = ["ops", "dev", "ann", "corp:auditors"]
VERBS = ["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "impersonate"]
API = ["", "apps", "batch"]
HOME = {"pods": "", "secrets": "", "deployments": "apps", "nodes": "", "namespaces": "", "jobs": "batch", "serviceaccounts": ""}
RESOURCES = list(HOME)
SUBS = ["log", "exec", "status", "scale", "token"]
# What makes a generated question a likely request. Whether it is one is decided by the discovery document of the server, not here.
CALLS = {("pods", "log"): ["get"], ("pods", "exec"): ["get", "create"], ("deployments", "scale"): ["get", "update", "patch"],
         ("serviceaccounts", "token"): ["create"], **{(x, "status"): ["get", "update", "patch"] for x in ("pods", "deployments", "nodes", "namespaces", "jobs")}}
METHODS = ["get", "post", "head", "list"]  # any word can be the method of a request: LIST /healthz is authorized as "list"
NAMES = ["x", "y", A, B]
URLS = ["/healthz", "/idv", "/idv/", "/idv/a", "/idv/a/b", "/idvx", "/api/v1", "/apis/apps/v1"]


# --- The cluster ----------------------------------------------------------------------------------------------------------------

class Cluster:
    """Through `kubectl proxy` on the loopback address: one connection, so thousands of questions are possible."""

    def __init__(self, kubeconfig):
        server = subprocess.run([KUBECTL, "--kubeconfig", kubeconfig, "config", "view", "-o", "jsonpath={.clusters[*].cluster.server}"],
                                capture_output=True, text=True, check=True).stdout
        if not re.fullmatch(r"https://127\.0\.0\.1:\d+", server):
            raise SystemExit("not the disposable cluster of this laboratory")
        self.proxy = subprocess.Popen([KUBECTL, "--kubeconfig", kubeconfig, "proxy", "--address=127.0.0.1", "--port=0"],
                                      stdout=subprocess.PIPE, text=True)
        self.port = int(self.proxy.stdout.readline().rsplit(":", 1)[1])
        self.http = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        view = json.loads(subprocess.run([KUBECTL, "--kubeconfig", kubeconfig, "config", "view", "--raw", "--flatten", "-o", "json"],
                                         capture_output=True, text=True, check=True).stdout)
        self.server, self.ca = server, base64.b64decode(view["clusters"][0]["cluster"]["certificate-authority-data"]).decode()
        self.oracle = Identity(self, self.identity("oracle", [
            {"apiGroups": ["authorization.k8s.io"], "resources": ["subjectaccessreviews"], "verbs": ["create"]},
            {"apiGroups": [RBAC], "resources": list(KINDS), "verbs": ["list"]},
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["list"]}]))
        self.limits()
        self.reviews = 0
        self.endpoints = {}
        versions = ["/api/v1"] + ["/apis/" + v["groupVersion"] for g in self.oracle.call("GET", "/apis")[1]["groups"] for v in g["versions"]]
        for path in versions:
            for x in self.oracle.call("GET", path)[1]["resources"]:
                group = path.split("/")[2] if path.startswith("/apis/") else ""
                self.endpoints.setdefault((group, x["name"]), (x["namespaced"], set()))[1].update(x["verbs"])

    def close(self):
        self.proxy.terminate()

    def identity(self, name, rules, namespaces=None):
        """A ServiceAccount of the laboratory with these rules, for the cluster or for some namespaces, and a short-lived token."""
        self.call("POST", "/api/v1/namespaces", {"metadata": {"name": LAB}}, ok=(201, 409))
        self.call("POST", f"/api/v1/namespaces/{LAB}/serviceaccounts", {"metadata": {"name": name}, "automountServiceAccountToken": False}, ok=(201, 409))
        full = f"{LAB}-{name}" + ("-ns" if namespaces else "")
        who = [{"kind": "ServiceAccount", "namespace": LAB, "name": name}]
        ref = {"apiGroup": RBAC, "kind": "ClusterRole", "name": full}
        self.call("POST", f"/apis/{RBAC}/v1/clusterroles", {"metadata": {"name": full}, "rules": rules}, ok=(201, 409))
        for ns in namespaces or [None]:
            kind = "rolebindings" if ns else "clusterrolebindings"
            self.call("POST", f"/apis/{RBAC}/v1/" + (f"namespaces/{ns}/" if ns else "") + kind, {"metadata": {"name": full}, "roleRef": ref, "subjects": who},
                      ok=(201, 409))
        return self.token(LAB, name)

    def token(self, ns, name):
        return self.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts/{name}/token",
                         {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 7200}})[1]["status"]["token"]

    def limits(self):
        """The oracle can do what it needs, and the obvious next steps are refused by the server itself."""
        wait(lambda: self.oracle.send("GET", f"/apis/{RBAC}/v1/roles")[0] == 200, "the oracle has no rights yet")
        wait(lambda: self.oracle.send("GET", "/api/v1/serviceaccounts")[0] == 200, "the oracle has no rights yet")
        everyone = {"metadata": {"name": "x"}, "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": "view"}}
        for method, path, body, headers in (("GET", "/api/v1/secrets", None, {}), ("GET", "/api/v1/pods", None, {}), ("GET", "/api/v1/namespaces", None, {}),
                                            ("POST", f"/apis/{RBAC}/v1/clusterrolebindings", everyone, {}), ("DELETE", f"/apis/{RBAC}/v1/clusterroles/x", None, {}),
                                            ("POST", f"/api/v1/namespaces/{LAB}/serviceaccounts/oracle/token", {}, {}),
                                            ("GET", "/api/v1/namespaces", None, {"Impersonate-User": "ann"})):
            if self.oracle.send(method, path, body, headers)[0] != 403:
                raise SystemExit(f"the oracle can do more than it needs: {method} {path}")

    def call(self, method, path, body=None, ok=(200, 201)):
        self.http.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
        r = self.http.getresponse()
        data = r.read()
        if r.status not in ok:
            raise RuntimeError(f"{method} {path}: {r.status} {data[:300]!r}")
        return r.status, json.loads(data)

    def read(self):
        """Every RBAC object and ServiceAccount, and a digest that changes with any of them."""
        lists = {k: self.oracle.call("GET", f"/apis/{RBAC}/v1/{k}")[1]["items"] for k in KINDS}
        lists["serviceaccounts"] = self.oracle.call("GET", "/api/v1/serviceaccounts")[1]["items"]
        ids = sorted((k, o["metadata"]["uid"], o["metadata"]["resourceVersion"]) for k, v in lists.items() for o in v)
        return lists, hashlib.sha256(json.dumps(ids).encode()).hexdigest()

    def review(self, user, groups, q):
        if "url" in q:
            spec = {"nonResourceAttributes": {"path": q["url"], "verb": q["verb"]}}
        else:
            spec = {"resourceAttributes": {k: v for k, v in dict(verb=q["verb"], group=q["group"], resource=q["resource"], subresource=q["sub"],
                                                                 namespace=q["ns"], name=q["name"]).items() if v}}
        self.reviews += 1
        status = self.oracle.call("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                           {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": {"user": user, "groups": groups, **spec}})[1]["status"]
        if status.get("evaluationError") and "not found" not in status["evaluationError"]:
            raise RuntimeError(f"the oracle did not evaluate: {status}")  # a dangling roleRef is reported here, and it is a regular answer
        return status["allowed"]

    def write(self, objects, mark):
        """Replaces the generated objects. The marks are written last: when each kind of them answers, the authorizer has everything."""
        for ns in (A, B, C):
            for k in ("roles", "rolebindings"):
                self.call("DELETE", f"/apis/{RBAC}/v1/namespaces/{ns}/{k}?labelSelector={LABEL}")
        for k in ("clusterroles", "clusterrolebindings"):
            self.call("DELETE", f"/apis/{RBAC}/v1/{k}?labelSelector={LABEL}")
        for o in objects:
            self.create(o)
        for o in objects:
            if "aggregationRule" in o:
                label = next(iter(o["aggregationRule"]["clusterRoleSelectors"][0]["matchLabels"]))
                rules = {json.dumps(r, sort_keys=True) for x in objects if label in x["metadata"]["labels"] for r in x["rules"]}
                path = f"/apis/{RBAC}/v1/clusterroles/{o['metadata']['name']}"
                wait(lambda: len(self.call("GET", path)[1].get("rules") or []) >= len(rules), "the rules were not aggregated")
        for o in marks(mark):
            self.create(o)
        wanted = {"diff-mark-ns-" + mark: True, "diff-mark-all-" + mark: True}
        if getattr(self, "mark", None):
            wanted.update({"diff-mark-ns-" + self.mark: False, "diff-mark-all-" + self.mark: False})
        self.mark = mark
        for user, answer in wanted.items():
            wait(lambda: self.review(user, [], request("get", "", "pods", ns=C)) == answer, "the authorizer did not follow")

    def create(self, o):
        ns = o["metadata"].get("namespace")
        plural = o["kind"].lower() + "s"
        self.call("POST", f"/apis/{RBAC}/v1/" + (f"namespaces/{ns}/" if ns else "") + plural, o)


class Identity:
    """One identity that talks to the server itself, with its own token or with none."""

    def __init__(self, cluster, token=None):
        host, port = cluster.server.removeprefix("https://").split(":")
        self.http = http.client.HTTPSConnection(host, int(port), timeout=30, context=ssl.create_default_context(cadata=cluster.ca))
        self.headers = {"Authorization": "Bearer " + token} if token else {}

    def send(self, method, path, body=None, headers=None):
        """The status and what the server says. A stream (watch) is not read: its status is the answer."""
        self.http.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json", **self.headers, **(headers or {})})
        r = self.http.getresponse()
        data = r.read()
        return r.status, data

    def call(self, method, path, body=None):
        status, data = self.send(method, path, body)
        if status not in (200, 201):
            raise RuntimeError(f"{method} {path}: {status} {data[:300]!r}")
        return status, json.loads(data)


def http_request(q, endpoints):
    """The request that a client sends for this question: method, path, body. As a dry run, so nothing is written."""
    if "url" in q:
        return q["verb"].upper(), q["url"], None
    group = q["group"]
    path = "/api/v1" if not group else f"/apis/{group}/v1"
    query = {}
    if q["ns"] and q["resource"] != "namespaces":
        path += f"/namespaces/{q['ns']}"
    path += "/" + q["resource"]
    verb, collection = q["verb"], q["verb"] in ("list", "watch", "create", "deletecollection") and not q["sub"]
    if q["name"] and not collection:
        path += "/" + q["name"]
    elif q["name"]:
        query["fieldSelector"] = "metadata.name=" + q["name"]
    if q["sub"]:
        path += "/" + q["sub"]
    if verb == "watch":
        query.update(watch="1", timeoutSeconds="1")
    if verb in ("create", "update", "patch", "delete", "deletecollection"):
        query["dryRun"] = "All"
    method = {"get": "GET", "list": "GET", "watch": "GET", "create": "POST", "update": "PUT", "patch": "PATCH", "delete": "DELETE", "deletecollection": "DELETE"}[verb]
    return method, path + ("?" + urllib.parse.urlencode(query) if query else ""), {} if method in ("POST", "PUT", "PATCH") else None


class Requests:
    """Questions as real requests. Authorization comes before everything else, so any other answer than its refusal means: allowed."""

    def __init__(self, cluster):
        self.cluster = cluster
        self.who = {f"{SA}:{ns}:sa1": Identity(cluster, cluster.token(ns, "sa1")) for ns in (A, B)} | {"system:anonymous": Identity(cluster)}
        self.count, self.wrong = collections.Counter(), []

    def check(self, user, q, allowed):
        """Sends the request, if this identity can log in, and notes every answer that is not the one of the oracle."""
        if user not in self.who or q["verb"] == "impersonate" or q["verb"] == "watch" and allowed:
            return  # an allowed watch stays open for a second and more; the refused ones answer at once
        method, path, body = http_request(q, self.cluster.endpoints)
        status, data = self.who[user].send(method, path, body, {"Content-Type": "application/merge-patch+json"} if method == "PATCH" else None)
        text = data.decode("utf-8", "replace")
        refused = status == 403 and (method == "HEAD" or f'User \\"{user}\\" cannot ' in text)  # an answer to HEAD has no text
        if "url" not in q and (status in (405, 401) or "the server could not find the requested resource" in text):
            self.wrong.append(dict(problem="no endpoint, although the harness says that this request exists", user=user, request=q, status=status))
        elif refused == allowed:
            self.wrong.append(dict(problem=f"the oracle says {allowed}", user=user, request=q, status=status, text=text[:300]))
        self.count["refused" if refused else "allowed"] += 1
        self.count[f"status {status}"] += 1


def wait(true, why):
    for _ in range(400):
        if true():
            return
        time.sleep(0.02)
    raise RuntimeError(why)


# --- The generator --------------------------------------------------------------------------------------------------------------

def meta(name, ns=None, **labels):
    return {"name": name, "labels": {LABEL: "1", **labels}, **({"namespace": ns} if ns else {})}


def role(name, rules, ns=None, **labels):
    return {"apiVersion": f"{RBAC}/v1", "kind": "Role" if ns else "ClusterRole", "metadata": meta(name, ns, **labels), "rules": rules}


def subject(kind, name):
    if kind == "ServiceAccount":
        ns, n = name.split(":")
        return {"kind": kind, "namespace": ns, "name": n}
    return {"kind": kind, "apiGroup": RBAC, "name": name}


def binding(name, ref_kind, ref, subjects, ns=None):
    return {"apiVersion": f"{RBAC}/v1", "kind": "RoleBinding" if ns else "ClusterRoleBinding", "metadata": meta(name, ns),
            "roleRef": {"apiGroup": RBAC, "kind": ref_kind, "name": ref}, "subjects": subjects}


def marks(mark):
    pods = [{"verbs": ["get"], "apiGroups": [""], "resources": ["pods"]}]
    name = "diff-mark-" + mark  # a new name each time: an old role in the authorizer's memory does not answer for the new one
    return [role(name, pods, C), role(name, pods), binding(name, "Role", name, [subject("User", "diff-mark-ns-" + mark)], C),
            binding(name, "ClusterRole", name, [subject("User", "diff-mark-all-" + mark)])]


def some(r, values, most=2):
    return r.sample(values, r.randint(1, min(most, len(values))))


def generated_rule(r, cluster):
    if cluster and r.random() < 0.25:
        return {"verbs": ["*"] if r.random() < 0.2 else some(r, METHODS),
                "nonResourceURLs": some(r, ["*", "/healthz", "/idv", "/idv/*", "/idv/a", "/idv/a/*", "/idv*"])}
    plain = some(r, RESOURCES)
    resources = [x + ("/" + r.choice([b for a, b in CALLS if a == x] or SUBS) if r.random() < 0.3 else "") for x in plain]
    if r.random() < 0.18:
        resources[0] = r.choice(["*", "*", "*/log", "*/scale", "pods/*"])
    of_sub = sorted({v for x in resources for v in CALLS.get(tuple(x.split("/")), [])})
    out = {"verbs": ["*"] if r.random() < 0.12 else some(r, of_sub if of_sub and r.random() < 0.7 else VERBS, 3), "apiGroups": ["*"] if r.random() < 0.12 else
           sorted({HOME[x] for x in plain}) if r.random() < 0.75 else some(r, API), "resources": resources}
    if r.random() < 0.25:
        out["resourceNames"] = some(r, [*NAMES, ""])  # the API server accepts the empty name
    return out


def configuration(r):
    """Up to ~25 objects: equal names at different places, dangling references, repeated rules and subjects, aggregation."""
    out, names = [], ["r1", "r2", "r3"]
    for ns in (A, B, None):
        for n in names:
            if r.random() < 0.7:
                rules = [generated_rule(r, ns is None) for _ in range(r.randint(0, 3))]
                if rules and r.random() < 0.15:
                    rules.append(copy.deepcopy(r.choice(rules)))
                labels = {"diff-agg": "1"} if ns is None and r.random() < 0.4 else {}
                out.append(role(n if ns else "diff-" + n, rules, ns, **labels))
    if r.random() < 0.4:
        out.append({**role("diff-agg", []), "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"diff-agg": "1"}}]}})
    subjects = [("User", u) for u in USERS[:6]] + [("Group", g) for g in GROUPS + [AUTH, "system:serviceaccounts", f"system:serviceaccounts:{A}",
                "system:unauthenticated"]] + [("ServiceAccount", f"{A}:sa1"), ("ServiceAccount", f"{B}:sa1"), ("ServiceAccount", f"{A}:ghost")]
    for i in range(r.randint(3, 9)):
        ns = r.choice([A, A, B, B, None])
        cluster = ns is None or r.random() < 0.4
        ref = r.choice(["diff-r1", "diff-r2", "diff-r3", "diff-agg", "diff-gone"] if cluster else names + ["gone"])
        who = [subject(*s) for s in r.sample(subjects, r.choice([0, 1, 1, 1, 2, 3]))]
        out.append(binding(f"b{i}" if ns else f"diff-b{i}", "ClusterRole" if cluster else "Role", ref, who, ns))
    return out


def fixed():
    """Samples that a connector which takes two different rules for one answers wrongly: (seed, objects, withheld, questions)."""
    seed = "20261223/898"  # rules that differ in their names only, the empty name included
    r = random.Random(seed)
    config = configuration(r)
    withheld = (B,) if r.random() < 0.25 else ()
    yield seed, config, withheld, [(*question(r, config), r.random() < 0.7) for _ in range(100)]
    # Rules that differ in their verbs only, of a role and of a cluster role.
    rules = [{"verbs": [v], "apiGroups": [""], "resources": ["pods"]} for v in ("get", "list", "delete")]
    who = [subject("User", USERS[0]), subject("ServiceAccount", f"{A}:sa1")]
    config = [role("r1", rules, A), role("diff-r1", rules), binding("b1", "Role", "r1", who, A), binding("b2", "ClusterRole", "diff-r1", who, B)]
    yield "verbs-only", config, (), [(user, [], request(v, "", "pods", ns=ns, name=name), True) for user in (USERS[0], f"{SA}:{A}:sa1") for ns in (A, B, C)
                                     for v, name in (("get", "x"), ("list", None), ("delete", "x"), ("patch", "x"))]


def request(verb, group=None, resource=None, sub=None, ns=None, name=None, url=None):
    return {"verb": verb, "url": url} if url else {"verb": verb, "group": group, "resource": resource, "sub": sub, "ns": ns, "name": name}


def question(r, config):
    """Most of them start from a rule and a binding that exists, and then miss by one attribute or not at all."""
    user, groups = r.choice(USERS), r.sample(GROUPS, r.choice([0, 0, 1, 2]))
    if r.random() < 0.02:
        groups = groups + [MASTERS]
    q = (request(r.choice(METHODS), url=r.choice(URLS)) if r.random() < 0.15 else
         request(r.choice(VERBS), r.choice(API), r.choice(RESOURCES), r.choice([None, None, r.choice(SUBS)]), r.choice([None, A, A, B, C]),
                 r.choice([None, *NAMES])))
    bound = [b for b in config if "roleRef" in b and b["subjects"]]
    if bound and r.random() < 0.8:
        b = r.choice(bound)
        ns = b["metadata"].get("namespace")
        kind = b["roleRef"]["kind"]
        rules = [x for o in config if o["kind"] == kind and o["metadata"]["name"] == b["roleRef"]["name"]
                 and (kind == "ClusterRole" or o["metadata"]["namespace"] == ns) for x in o["rules"]]
        if rules:
            x, s = r.choice(rules), r.choice(b["subjects"])
            if s["kind"] == "User":
                user = s["name"]
            elif s["kind"] == "ServiceAccount":
                user = f"{SA}:{s['namespace']}:{s['name']}"
            elif s["name"] in GROUPS:
                user, groups = r.choice(["ann", "bob"]), sorted({*groups, s["name"]})
            pick = lambda values, other: r.choice(other) if r.choice(values) == "*" else r.choice([v for v in values if v != "*"])
            if "nonResourceURLs" in x:
                q = request(pick(x["verbs"], METHODS), url=r.choice([u for u in URLS if u.startswith(x["nonResourceURLs"][0].rstrip("*").rstrip("/"))] or URLS))
            else:
                res, _, sub = pick(x["resources"], RESOURCES).partition("/")
                q = request(pick(x["verbs"], VERBS), pick(x["apiGroups"], API), r.choice([a for a, b in CALLS if b == sub] or RESOURCES) if res == "*" else res,
                            r.choice(SUBS) if sub == "*" else sub or None, ns or r.choice([None, A, C]),
                            r.choice(x["resourceNames"]) or None if "resourceNames" in x else r.choice([None, "x"]))
            if r.random() < 0.4:
                for k, values in [r.choice([("verb", VERBS), ("group", API), ("resource", RESOURCES), ("sub", [None, *SUBS]), ("ns", [None, A, B, C]),
                                            ("name", [None, *NAMES])] if "url" not in q else [("url", URLS), ("verb", METHODS)])]:
                    q[k] = r.choice(values)
    if "url" not in q and r.random() < 0.94:
        likely(r, q)
    # Questions that cannot be compared are kept, but few.
    if user in (USERS[6], USERS[8]) and r.random() < 0.7:
        user = USERS[4]
    if user.startswith(SA) or user == "system:anonymous":
        groups = []  # these identities have no other groups than those of their kind
    return user, groups, q


def likely(r, q):
    """Makes a request of it, changing as little as possible."""
    if q["verb"] == "impersonate":
        q.update(group="", resource="serviceaccounts", sub=None)
    q["group"] = HOME[q["resource"]]
    if q["sub"]:
        verbs = CALLS.get((q["resource"], q["sub"]))
        if not verbs:
            q["sub"] = None
        elif q["verb"] not in verbs:
            q["verb"] = r.choice(verbs)
    if q["resource"] == "namespaces" and q["verb"] == "deletecollection":
        q["verb"] = "list"
    collection = not q["sub"] and q["verb"] in ("list", "watch", "create", "deletecollection")
    if q["verb"] in ("create", "deletecollection") and not q["sub"] and r.random() < 0.92:
        q["name"] = None
    elif not collection and not q["name"]:
        q["name"] = r.choice(NAMES)
    if q["resource"] == "namespaces":
        q["ns"] = q["name"] if not collection or q["verb"] == "watch" and q["ns"] and q["name"] else None
    elif q["resource"] == "nodes":
        q["ns"] = None
    elif q["verb"] not in ("list", "watch") and not q["ns"]:
        q["ns"] = r.choice([A, A, B, C])


def exists(q, endpoints):
    """Whether a client can send this request to an endpoint of the server. Written from requestinfo.go and the discovery document; it
    shares nothing with the evaluator, which has its own list of resources."""
    if "url" in q:
        return True
    verb, group, resource, sub, ns, name = (q[k] for k in ("verb", "group", "resource", "sub", "ns", "name"))
    if verb == "impersonate":
        return not sub and bool(name) and group == "" and (resource == "serviceaccounts" and bool(ns) or resource in ("users", "groups") and not ns)
    namespaced, verbs = endpoints.get((group, resource + ("/" + sub if sub else "")), (False, ()))
    if verb not in verbs:
        return False
    if (verb in ("get", "update", "patch", "delete") or sub) and not name :
        return False
    if (group, resource) == ("", "namespaces"):
        return not ns if verb in ("create", "list") and not sub else ns == name or verb == "watch" and not ns
    return bool(ns) or verb in ("list", "watch") if namespaced else not ns


def derived(user):
    if user == "system:anonymous":
        return ["system:unauthenticated"]
    m = re.fullmatch(f"{SA}:([^:]+):[^:]+", user)
    return [AUTH] + (["system:serviceaccounts", f"system:serviceaccounts:{m[1]}"] if m else [])


def classify(user, groups, q, told, withheld, accounts, endpoints):
    if not exists(q, endpoints):
        return "no-request"
    if MASTERS in groups and told or user.startswith("system:node:"):
        return "out-of-domain"
    if user.startswith(SA) and user not in accounts:
        return "oracle-artefact"  # nobody can present this name
    unseen = "url" not in q and q["name"] and not q["sub"] and q["verb"] in ("create", "deletecollection")
    if unseen and (withheld or not told and not user.startswith(SA) and user != "system:anonymous"):
        return "oracle-artefact"  # two questions at once: compared only if everything else is known
    if withheld:
        return "uncovered"
    if not told and not user.startswith(SA) and user != "system:anonymous":
        return "groups-unknown"
    if unseen:
        return "name-unseen"
    return "name-open" if "url" not in q and q["verb"] == "create" and not q["name"] else "decided"


# --- The evaluator ----------------------------------------------------------------------------------------------------------------

class Evaluator:
    def __init__(self, java, classpath, mistake):
        self.p = subprocess.Popen([java, "-cp", classpath, "io.identivyr.access.kubernetes.DifferentialAdapter", *([mistake] if mistake else [])],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")

    def load(self, lists, withheld):
        one, out = (lambda v: v or "-"), ["clear"]
        many = lambda v: ",".join("core" if x == "" else x for x in v or []) or "-"
        names = lambda v: ",".join(x or '""' for x in v or []) or "-"
        spaces = sorted({o["metadata"]["namespace"] for o in lists["serviceaccounts"]} - set(withheld))
        out += [f"namespace\t{n}" for n in spaces]
        seen = lambda o: o["metadata"].get("namespace") in (None, *spaces)
        out += [f"account\t{o['metadata']['namespace']}\t{o['metadata']['name']}" for o in lists["serviceaccounts"] if seen(o)]
        for plural, kind in (("roles", "Role"), ("clusterroles", "ClusterRole")):
            for o in filter(seen, lists[plural]):
                key = [kind, one(o["metadata"].get("namespace")), o["metadata"]["name"]]
                out.append("\t".join(["role", *key]))
                out += ["\t".join(["rule", *key, *((names if k == "resourceNames" else many)(x.get(k)) for k in ("verbs", "apiGroups", "resources", "resourceNames", "nonResourceURLs"))])
                        for x in o.get("rules") or []]
        for plural, kind in (("rolebindings", "RoleBinding"), ("clusterrolebindings", "ClusterRoleBinding")):
            for o in filter(seen, lists[plural]):
                for s in o.get("subjects") or []:
                    out.append("\t".join(["binding", kind, one(o["metadata"].get("namespace")), o["metadata"]["name"], o["roleRef"]["kind"],
                                          o["roleRef"]["name"], s["kind"], one(s.get("namespace")), s["name"]]))
        self.p.stdin.write("\n".join(out) + "\n")

    def ask(self, user, groups, q, how="ask"):
        """groups None: not declared."""
        one = lambda v: v or "-"
        g = "?" if groups is None else ",".join(groups) or "-"
        parts = [q["verb"], "-", "-", "-", "-", "-", q["url"]] if "url" in q else [
            q["verb"], q["group"] or "core", q["resource"], one(q["sub"]), one(q["ns"]), one(q["name"]), "-"]
        self.p.stdin.write("\t".join([how, user, g, *parts]) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline().rstrip("\n")
        if not line:
            raise RuntimeError("the evaluator ended")
        return line.split("\t")


class Pipeline:
    """The whole way: cluster, read plane, core, database, loader. One source sees all three namespaces, the other does not see B."""

    SOURCES = {(): ("k8s-full", (A, B, C)), (B,): ("k8s-part", (A, C))}

    def __init__(self, java, core, read_plane, cluster):
        self.java, self.cluster = java, cluster
        self.read_plane = ["-jar", read_plane] if read_plane.endswith(".jar") and os.pathsep not in read_plane else ["-cp", read_plane, "io.identivyr.app.readplane.ReadPlaneApplication"]
        self.directory = pathlib.Path(tempfile.mkdtemp(prefix="idv-differential-"))  # mode 0700: it holds the disposable keys
        listing = {"apiGroups": [RBAC], "verbs": ["list"]}
        cluster.identity("discovery", [{**listing, "resources": ["clusterroles", "clusterrolebindings"]},
                                       {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"], "resourceNames": ["kube-system", A, B, C]}])
        cluster.identity("discovery", [{**listing, "resources": ["roles", "rolebindings"]},
                                       {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["list"]}], (A, B, C))
        uid = cluster.call("GET", "/api/v1/namespaces/kube-system")[1]["metadata"]["uid"]
        self.log = open(self.directory / "core.log", "w", encoding="utf-8")
        self.p = subprocess.Popen([java, "-cp", core, "io.identivyr.app.core.access.DifferentialCore", str(self.directory), uid,
                                   *(f"{name}={','.join(spaces)}" for name, spaces in self.SOURCES.values())],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True, encoding="utf-8",
                                  cwd=pathlib.Path(__file__).resolve().parents[2] / "backend/apps/core-app")  # its tests look for the description of the API from there
        if self.p.stdout.readline().strip() != "ready":
            raise RuntimeError(f"the core did not start: {self.directory / 'core.log'}")
        (self.directory / "ca.crt").write_text(cluster.ca)
        for name, _ in self.SOURCES.values():
            with open(self.directory / f"{name}.properties", "a", encoding="utf-8") as f:
                f.write(f"connector.setting.api-server={cluster.server}\nconnector.setting.ca-file={self.directory / 'ca.crt'}\nconnector.setting.page-size=7\n")
        self.runs, self.seconds, self.items = [], 0.0, 0

    def load(self, withheld):
        """One discovery with a new token, and the state that it published. The answers rest on that run and no other."""
        name, spaces = self.SOURCES[tuple(withheld)]
        start = time.time()
        (self.directory / "secrets/kubernetes_token").write_text(self.cluster.token(LAB, "discovery"))
        r = subprocess.run([self.java, *self.read_plane, "discover"], capture_output=True, text=True,
                           env={**os.environ, "IDENTIVYR_READ_PLANE_CONFIG": str(self.directory / f"{name}.properties"),
                                "IDENTIVYR_READ_PLANE_SECRETS_DIR": str(self.directory / "secrets")})
        m = re.search(r"discover: run (\S+) COMPLETE", r.stdout)
        if r.returncode or not m:
            raise RuntimeError(f"the discovery failed ({r.returncode}): {r.stdout[-500:]} {r.stderr[-500:]}")
        self.p.stdin.write(f"load\t{name}\n")
        self.p.stdin.flush()
        answer = self.p.stdout.readline().rstrip("\n").split("\t")
        if answer[:2] != ["loaded", m[1]]:
            raise RuntimeError(f"the loaded state is not that of run {m[1]}: {answer}")
        self.runs.append(m[1])
        self.items = max(self.items, int(answer[2]) + int(answer[3]))
        self.seconds += time.time() - start
        return set(spaces)

    ask = Evaluator.ask

    def changes(self):
        """In what the answers of the access API differ from those of the direct evaluator, and how often (M2-11-b)."""
        self.p.stdin.write("changes\n")
        self.p.stdin.flush()
        return {k: int(v) for k, _, v in (x.rpartition("=") for x in self.p.stdout.readline().rstrip("\n").split("\t")) if k}

    def close(self):
        self.p.stdin.close()
        self.p.wait(60)
        self.log.close()
        shutil.rmtree(self.directory)


# --- The comparison --------------------------------------------------------------------------------------------------------------

def verdict(cls, outcome, allowed, reasons, without_groups=False, without_name=None, for_a_name=None):
    if cls == "no-request":
        return "not-compared:" + ("refused" if outcome == "REFUSED" else "answered")
    if outcome == "REFUSED":
        return "REFUSED-REQUEST"  # the evaluator says that this request does not exist, and it does
    if cls == "oracle-artefact":
        return "not-compared"
    if cls == "out-of-domain":
        return "out-of-domain-unknown" if outcome == "UNKNOWN" else "OUT-OF-DOMAIN-DECIDED"
    if cls == "name-unseen":
        if outcome == "UNKNOWN":
            return "unknown" if (allowed or without_name) and reasons == "name-not-known-when-authorized" else "UNEXPLAINED-UNKNOWN"
        if outcome == "CONFIRMED":
            return "agreement" if allowed and without_name else "FALSE-CONFIRMATION"
        return "FALSE-DENIAL" if allowed or without_name else "agreement"
    if cls == "name-open" and outcome == "UNKNOWN":
        return "UNEXPLAINED-UNKNOWN" if allowed or for_a_name is False or reasons != "request-name-not-given" else "unknown"
    if cls == "name-open" and outcome == "DENIED" and for_a_name:
        return "FALSE-DENIAL"  # an apply that carries this name is let through
    if cls == "groups-unknown" and outcome == "UNKNOWN" and without_groups:
        return "MISSED-CONFIRMATION"
    if outcome == "UNKNOWN":
        return "UNEXPLAINED-UNKNOWN" if cls == "decided" else "unknown"
    if outcome == "DENIED" and cls in ("groups-unknown", "uncovered"):
        return "DENIED-WITHOUT-KNOWLEDGE"  # also if the oracle says no: the evaluator cannot know that
    if (outcome == "CONFIRMED") == allowed:
        return "agreement"
    return "FALSE-CONFIRMATION" if outcome == "CONFIRMED" else "FALSE-DENIAL"


def compare(cluster, evaluator, config, questions, mark, withheld=(), disturb=None, pipeline=None, requests=None):
    """None if the state was not the same before and after."""
    cluster.write(config, mark)
    lists, before = cluster.read()
    accounts = {f"{SA}:{o['metadata']['namespace']}:{o['metadata']['name']}" for o in lists["serviceaccounts"]}
    disturbance = lambda: cluster.create(binding("disturbance", "ClusterRole", "cluster-admin", [subject("Group", AUTH)], C))
    if pipeline:
        if disturb is not None:
            disturbance()  # before the discovery: the state is not the one of the first reading, although it does not change any more
            disturb = None
        spaces = pipeline.load(withheld)  # between the two readings: the digest covers the interval of the discovery
        evaluator = pipeline
    else:
        spaces = {o["metadata"]["namespace"] for o in lists["serviceaccounts"]} - set(withheld)
        evaluator.load(lists, withheld)
    rows = []
    for i, (user, groups, q, told) in enumerate(questions):
        if disturb == i:
            disturbance()
        cls = classify(user, groups, q, told, q.get("ns") not in {None, *spaces}, accounts, cluster.endpoints)
        own = user.startswith(SA) or user == "system:anonymous"
        answer = evaluator.ask(user, None if own or not told else groups, q)
        allowed = cluster.review(user, derived(user) + groups, q)
        without_groups = allowed and cls == "groups-unknown" and cluster.review(user, derived(user), q)
        without_name = cls == "name-unseen" and cluster.review(user, derived(user) + groups, {**q, "name": None})
        for_a_name = any(cluster.review(user, derived(user) + groups, {**q, "name": n}) for n in NAMES) if cls == "name-open" and not allowed else None
        if requests and cls in ("decided", "name-open", "uncovered", "name-unseen"):
            requests.check(user, q, without_name if cls == "name-unseen" else allowed)
        rows.append(dict(user=user, groups=groups, told=told, request=q, **{"class": cls}, outcome=answer[0], currency=answer[1], definitive=answer[2],
                         reasons=answer[3], allowed=allowed, without_name=without_name,
                         verdict=verdict(cls, answer[0], allowed, answer[3], without_groups, without_name, for_a_name)))
    return rows if cluster.read()[1] == before else None


def partition(q):
    """Where what is asked for is: the partition of the observation that an UNKNOWN is counted under."""
    return f"namespace:{q['ns']}" if q.get("ns") else "cluster"


def digest(lines):
    """Of the lines in any order. The same seed has to give the same one again (M2-13, gate 5)."""
    return hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


def reduce(cluster, evaluator, config, asked, wrong, withheld, mark, pipeline=None):
    """The smallest configuration, one part at a time, on which the same question still gets the same wrong verdict."""
    tries = [0]

    def still(c):
        tries[0] += 1
        rows = compare(cluster, evaluator, c, [asked], f"{mark}-{tries[0]}", withheld, pipeline=pipeline)
        return rows is not None and rows[0]["verdict"] == wrong

    changed = True
    while changed:
        changed = False
        for i in reversed(range(len(config))):
            if still(config[:i] + config[i + 1:]):
                config, changed = config[:i] + config[i + 1:], True
        for i in range(len(config)):
            for part in ("rules", "subjects"):
                for j in reversed(range(len(config[i].get(part) or []))):
                    c = copy.deepcopy(config)
                    del c[i][part][j]
                    if still(c):
                        config, changed = c, True
            for x, one in enumerate(config[i].get("rules") or []):
                for k in one:
                    for j in reversed(range(len(config[i]["rules"][x][k]))):
                        c = copy.deepcopy(config)
                        del c[i]["rules"][x][k][j]
                        if (c[i]["rules"][x][k] or k == "resourceNames") and still(c):
                            config, changed = c, True
    return config, tries[0]


def main():
    p = argparse.ArgumentParser()
    for name, kind, default in (("samples", int, 50), ("questions", int, 80), ("seed", int, 1), ("disturb", float, 0.0), ("reduce", int, 3)):
        p.add_argument("--" + name, type=kind, default=default)
    p.add_argument("--classpath", required=True)
    p.add_argument("--java", required=True)
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--mistake")
    p.add_argument("--out")
    p.add_argument("--requests", action="store_true")
    p.add_argument("--pipeline")
    p.add_argument("--read-plane")
    p.add_argument("--every", type=int, default=50)
    a = p.parse_args()
    cluster, start = Cluster(a.kubeconfig), time.time()
    evaluator = Evaluator(a.java, a.classpath, a.mistake)
    pipeline = requests = None
    try:
        for ns in (A, B, C):
            cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns}}, ok=(201, 409))
        for ns in (A, B):
            cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": "sa1"}}, ok=(201, 409))
        for ns in (A, B, C):
            wait(lambda: any(o["metadata"]["name"] == "default" for o in cluster.call("GET", f"/api/v1/namespaces/{ns}/serviceaccounts")[1]["items"]), "no account")
        requests = Requests(cluster) if a.requests else None
        pipeline = Pipeline(a.java, a.pipeline, a.read_plane, cluster) if a.pipeline else None
        whole, whole_objects = collections.Counter(), collections.Counter()
        count, currencies = collections.defaultdict(collections.Counter), collections.Counter()
        invalid, disturbed, missed, definitive, shapes, found, objects = [], 0, 0, 0, set(), [], 0
        unknown, lines = collections.defaultdict(collections.Counter), {"questions": [], "answers": []}
        run = f"{int(start)}"
        always = list(fixed()) if pipeline else []
        for n in range(a.samples + len(always)):
            if n >= a.samples:
                (seed, config, withheld, questions), disturb, way = always[n - a.samples], None, pipeline
            else:
                seed = f"{a.seed}/{n}"  # one sample can be made again without the ones before it
                r = random.Random(seed)
                config = configuration(r)
                withheld = (B,) if r.random() < 0.25 else ()
                questions = [(*question(r, config), r.random() < 0.7) for _ in range(a.questions)]
                disturb = r.randrange(a.questions) if r.random() < a.disturb else None
                way = pipeline if pipeline and n % a.every == a.every // 2 else None
            if way and a.disturb and n < a.samples and n // a.every == 1:
                disturb = 0  # at least one disturbance during a discovery
            rows = compare(cluster, evaluator, config, questions, f"{run}-{n}", withheld, disturb, way, requests)
            disturbed += disturb is not None
            if rows is None:
                invalid.append(seed)
                continue
            missed += disturb is not None
            objects += len(config)
            if way:
                whole["samples"] += 1
                whole["samples with a namespace that the source does not cover"] += bool(withheld)
                shape = whole_objects
                shape["aggregated roles"] += sum("aggregationRule" in o for o in config)
                shape["rules with the empty name"] += sum("" in x.get("resourceNames", []) for o in config for x in o.get("rules", []))
                shape["roles with a repeated rule"] += sum(len({json.dumps(x, sort_keys=True) for x in o["rules"]}) < len(o["rules"]) for o in config if "rules" in o)
                shape["bindings to a role that does not exist"] += sum(o["roleRef"]["name"] in ("gone", "diff-gone") for o in config if "roleRef" in o)
            for x, asked in zip(rows, questions):
                count[x["class"]][x["verdict"] + ("" if x["verdict"] != "agreement" else ":" + x["outcome"].lower())] += 1
                currencies[x["currency"]] += 1
                if way:
                    whole[f"{x['class']} {x['verdict']}" + (":" + x["outcome"].lower() if x["verdict"] == "agreement" else "")] += 1
                definitive += x["definitive"] == "true"
                what = json.dumps([x["user"], x["groups"], x["request"]], sort_keys=True)
                shapes.add(what)
                lines["questions"].append(f"{seed} {x['told']} {what}")
                lines["answers"].append(f"{seed} {x['told']} {what} {x['outcome']} {x['currency']} {x['reasons']} {x['allowed']}")
                if x["outcome"] == "UNKNOWN" and not x["verdict"].startswith("not-compared"):
                    for reason in x["reasons"].split(","):
                        unknown[reason][partition(x["request"])] += 1
                if x["verdict"].startswith(ERRORS):
                    item = dict(seed=seed, withheld=list(withheld), **x)
                    if len(found) < a.reduce:
                        small, tries = reduce(cluster, evaluator, config, asked, x["verdict"], withheld, f"{run}-{n}-r", way)
                        item.update(reduced=small, objects_before=len(config), objects_after=len(small), reduction_steps=tries)
                        found.append(item)
                        break  # the state of this sample is gone; its other findings are counted by their verdict
                    found.append(item)
        total = collections.Counter()
        for c in count.values():
            total.update(c)
        changes = pipeline.changes() if pipeline else {}
        bad = sum(v for k, v in total.items() if k.startswith(ERRORS)) + len(requests.wrong if requests else []) + sum(v for k, v in changes.items() if k.startswith("WRONG"))
        result = dict(server=cluster.call("GET", "/version")[1]["gitVersion"], evaluator=a.mistake or "kubernetes-rbac/1", seed=a.seed, samples=a.samples, fixed_samples=[x[0] for x in always],
                      questions_per_sample=a.questions, invalid_samples=invalid, disturbed_samples=disturbed, disturbances_not_noticed=missed,
                      generated_objects=objects, asked=sum(total.values()), compared=sum(v for k, v in total.items() if not k.startswith('not-compared')), distinct_questions=len(shapes), reviews=cluster.reviews,
                      by_class={k: dict(sorted(v.items())) for k, v in sorted(count.items())}, currencies=dict(currencies), definitive=definitive,
                      unknown_by_reason={k: dict(sorted(v.items())) for k, v in sorted(unknown.items())}, digests={k: digest(v) for k, v in lines.items()},
                      end_to_end=dict(whole, objects=dict(whole_objects), runs=len(pipeline.runs), most_items_loaded=pipeline.items,
                                      answers_of_the_api=changes, seconds_per_discovery_and_load=round(pipeline.seconds / max(1, len(pipeline.runs)), 1)) if pipeline else None,
                      real_requests=dict(sorted(requests.count.items()), contradictions=len(requests.wrong), examples=requests.wrong[:10]) if requests else None,
                      findings=bad, examples=found[:10], seconds=round(time.time() - start))
        text = json.dumps(result, indent=1, ensure_ascii=False)
        if a.out:
            pathlib.Path(a.out).write_text(text + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({k: v for k, v in result.items() if k != "examples"}, indent=1))
        for f in found[:3]:
            print(f["verdict"], f["seed"], f["user"], f["groups"], json.dumps(f["request"]), "->", f["outcome"], "| oracle:", f["allowed"],
                  "| objects", f.get("objects_before"), "->", f.get("objects_after"))
        return 1 if bad or missed else 0
    finally:
        if pipeline:
            pipeline.close()
        cluster.close()
        evaluator.p.terminate()


if __name__ == "__main__":
    sys.exit(main())
