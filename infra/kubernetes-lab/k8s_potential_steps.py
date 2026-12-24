"""M2-10: the two steps to an access of Kubernetes, really taken on a disposable cluster, and compared with the evaluator.

NOT product code. Laboratory only: a disposable Kind cluster on the loopback address, with synthetic users and Secrets.

  cases      by hand: for each step, that it gives the access, and that without its condition or a precondition it does not. A pod is really
             created by the subject, runs as the ServiceAccount and reads the Secret itself; an impersonated request is really sent.
  samples    generated permissions: the direct request, the request as every ServiceAccount, the impersonated request and the creation of a
             pod are all sent as real requests; the evaluator gets what is read back. Its CONFIRMED, POTENTIAL and DENIED must be exact, and
             some of the pods it speaks of are really run. Names that no account has are impersonated too, also in a namespace that does not
             exist, and one of the questions is whether somebody else may be impersonated.

  python -I k8s_potential_steps.py --classpath <test-classes;classes;deps> --java <java> --kubeconfig FILE [--samples 60] [--pods 12]
         [--seed 1] [--out k8s_potential_steps_results.json]
The node image must be on the node already: the pods use the busybox of kindest/local-path-helper and the kubectl of the node.
Exit code 1 if anything is not as expected.
"""
import argparse, base64, collections, http.client, importlib.util, json, pathlib, random, ssl, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("k8s_differential", HERE / "k8s_differential.py")
lab = importlib.util.module_from_spec(spec)
sys.modules["k8s_differential"] = lab
spec.loader.exec_module(lab)

A, B, C = lab.A, lab.B, lab.C
MARKER = "idv-synthetic-marker"
IMAGE = "docker.io/kindest/local-path-helper:v20260131-7181c60a"
USERS = {"idv-dev": [], "idv-ops": ["idv-team"]}
ACCOUNTS = {A: ["reader", "other", "worker"], B: ["reader"]}
WORKER = f"system:serviceaccount:{A}:worker"
SECRET, SECRETS = lab.request("get", "", "secrets", ns=B, name="n"), lab.request("list", "", "secrets", ns=B)
REQUESTS = [SECRET, lab.request("get", "", "secrets", ns=A, name="n"), SECRETS, lab.request("get", "", "nodes", name="idv-m2-10-control-plane"),
            lab.request("impersonate", "", "users", name="idv-bob")]
NOWHERE = "idv-m2-zz"


class Real:
    """Requests sent straight to the API server, as whoever has the credential."""

    def __init__(self, cluster, kubeconfig):
        view = json.loads(subprocess.run([lab.KUBECTL, "--kubeconfig", kubeconfig, "config", "view", "--raw", "-o", "json"], capture_output=True,
                                         text=True, check=True).stdout)
        c = view["clusters"][0]["cluster"]
        self.cluster, self.ca = cluster, base64.b64decode(c["certificate-authority-data"]).decode()
        self.port = int(c["server"].rsplit(":", 1)[1])
        self.plain, self.tokens, self.runs = self.context(), {}, 0
        self.users = {u: self.context(*self.certificate(u, g)) for u, g in USERS.items()}
        self.open = {}

    def context(self, certificate=None, key=None):
        x = ssl.create_default_context(cadata=self.ca)
        x.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if certificate:
            with tempfile.TemporaryDirectory() as d:
                (pathlib.Path(d) / "c").write_text(certificate)
                (pathlib.Path(d) / "k").write_text(key)
                x.load_cert_chain(f"{d}/c", f"{d}/k")
        return x

    def certificate(self, user, groups):
        """A client certificate signed by the cluster: a user is nothing else."""
        path = "/apis/certificates.k8s.io/v1/certificatesigningrequests"
        with tempfile.TemporaryDirectory() as d:
            subject = "".join(f"/O={g}" for g in groups) + f"/CN={user}"
            subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k", "-subj", subject, "-out", f"{d}/r"], check=True,
                           capture_output=True)
            request, key = pathlib.Path(f"{d}/r").read_bytes(), pathlib.Path(f"{d}/k").read_text()
        self.cluster.call("DELETE", f"{path}/{user}", ok=(200, 404))
        o = self.cluster.call("POST", path, {"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest", "metadata": {"name": user}, "spec": {
            "request": base64.b64encode(request).decode(), "signerName": "kubernetes.io/kube-apiserver-client", "usages": ["client auth"], "expirationSeconds": 7200}})[1]
        o["status"] = {"conditions": [{"type": "Approved", "status": "True", "reason": "lab", "message": "lab"}]}
        self.cluster.call("PUT", f"{path}/{user}/approval", o)
        lab.wait(lambda: self.cluster.call("GET", f"{path}/{user}")[1].get("status", {}).get("certificate"), "no certificate")
        return base64.b64decode(self.cluster.call("GET", f"{path}/{user}")[1]["status"]["certificate"]).decode(), key

    def send(self, who, method, path, body=None, headers=(), names=()):
        """The status and the answer. A 401 is a fault of the laboratory and never a refusal."""
        h = {"Content-Type": "application/json", **dict(headers)}
        if who.startswith("system:serviceaccount:"):
            if who not in self.tokens:
                _, _, ns, name = who.split(":")
                self.tokens[who] = self.cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts/{name}/token",
                                                     {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 7200}})[1]["status"]["token"]
            h["Authorization"] = "Bearer " + self.tokens[who]
        key = who if who in self.users else ""
        if key not in self.open:
            self.open[key] = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.users.get(who, self.plain), timeout=30)
        c, data = self.open[key], None if body is None else json.dumps(body).encode()
        c.putrequest(method, path)
        for k, v in [*h.items(), *(("Impersonate-User", n) for n in names)]:  # a header can be there twice
            c.putheader(k, v)
        if data is not None:
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data)
        r = self.open[key].getresponse()
        data = r.read()
        self.runs += 1
        if r.status == 401 or r.status >= 500:
            raise RuntimeError(f"{who} {method} {path}: {r.status} {data[:300]!r}")
        return r.status, json.loads(data)

    def becomes(self, who, *names):
        """Who the server says that is, asked by somebody with these impersonated users in one request; None if it refuses."""
        status, answer = self.send(who, "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", {"apiVersion": "authentication.k8s.io/v1",
                                   "kind": "SelfSubjectReview"}, names=names)
        if status not in (201, 403):
            raise RuntimeError(f"{who} as {names}: {status} {answer}")
        return answer["status"]["userInfo"]["username"] if status == 201 else None

    def nobody(self, account, q):
        """Whether an account that does not exist has the access: asked by the administrator, as it."""
        if q["verb"] == "impersonate":  # one request cannot carry both, so the authorizer is asked
            _, _, ns, _ = account.split(":")
            return self.cluster.review(account, ["system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"], q)
        http = self.cluster.http
        http.request("GET", self.path(q), headers={"Impersonate-User": account})
        answer = http.getresponse()
        data = answer.read()
        self.runs += 1
        if answer.status not in (200, 403):
            raise RuntimeError(f"{account}: {answer.status} {data[:300]!r}")
        return answer.status == 200

    @staticmethod
    def path(q):
        return "/api/v1/" + (f"namespaces/{q['ns']}/" if q["ns"] else "") + q["resource"] + (f"/{q['name']}" if q["name"] else "")

    def may(self, who, q, headers=()):
        if q["verb"] == "impersonate":
            return self.becomes(who, q["name"]) == q["name"]
        path = self.path(q)
        status, answer = self.send(who, "GET", path, headers=headers)
        if status not in (200, 403):
            raise RuntimeError(f"{who} {path}: {status} {answer}")
        return status == 200

    def impersonating(self, who, account, q, *groups):
        if q["verb"] == "impersonate":  # both in one request, in either order
            return q["name"] in (self.becomes(who, account, q["name"]), self.becomes(who, q["name"], account)) and not self.may(who, q)
        return self.may(who, q, [("Impersonate-User", account)] + [("Impersonate-Group", g) for g in groups])

    def pod(self, who, account, q, dry=False, mount=True):
        """The creation of a pod as the subject, and unless dry what the pod got: the Secret read by itself with its own token, or why not."""
        _, _, ns, name = account.split(":")
        command = ["/kubectl", "get", q["resource"] + (f"/{q['name']}" if q["name"] else "")] + (["-n", q["ns"]] if q["ns"] else [])
        spec = {"serviceAccountName": name, "restartPolicy": "Never", "containers": [{"name": "c", "image": IMAGE, "imagePullPolicy": "Never",
                "terminationMessagePolicy": "FallbackToLogsOnError", "command": ["sh", "-c", " ".join(command) + " -o jsonpath='{..metadata.annotations.marker}' > /dev/termination-log 2>&1"]}]}
        if mount:
            spec["volumes"] = [{"name": "k", "hostPath": {"path": "/usr/bin/kubectl", "type": "File"}}]
            spec["containers"][0]["volumeMounts"] = [{"name": "k", "mountPath": "/kubectl", "readOnly": True}]
        path = f"/api/v1/namespaces/{ns}/pods"
        pod = f"step-{self.runs}"
        status, answer = self.send(who, "POST", path + ("?dryRun=All" if dry else ""), {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": pod}, "spec": spec})
        if status != 201 or dry:
            return status, answer.get("message", "")
        try:
            for _ in range(600):
                phase = self.cluster.call("GET", f"{path}/{pod}")[1]["status"]
                if phase["phase"] in ("Succeeded", "Failed"):
                    return phase["phase"], phase["containerStatuses"][0]["state"]["terminated"].get("message", "")
                time.sleep(0.1)
            raise RuntimeError(f"the pod does not end: {phase}")
        finally:
            self.cluster.call("DELETE", f"{path}/{pod}?gracePeriodSeconds=0")


def rule(verb, resource, *names):
    return {"verbs": [verb], "apiGroups": [""], "resources": [resource], **({"resourceNames": list(names)} if names else {})}


def grants(*all_of):
    """(subject kind, subject name, namespace or None, verb, resource, names...): one role and one binding each."""
    out = []
    for i, (kind, who, ns, *what) in enumerate(all_of):
        out += [lab.role(f"g{i}", [rule(*what)], ns), lab.binding(f"g{i}", "Role" if ns else "ClusterRole", f"g{i}", [lab.subject(kind, who)], ns)]
    return out


def cases(cluster, real, evaluator, report):
    """What each step does, by hand. A line: what, expected, real, the evaluator's answer and whether that is right."""
    reader, ghost, other = (f"system:serviceaccount:{A}:{n}" for n in ("reader", "ghost", "other"))
    has = ("ServiceAccount", f"{A}:reader", B, "get", "secrets")
    dev = lambda *x: ("User", "idv-dev", *x)
    n = 0

    def world(*g):
        nonlocal n
        n += 1
        cluster.write(grants(*g), f"case-{n}")
        evaluator.load(cluster.read()[0], ())

    def check(what, expected, got, outcome=None, step=None, q=SECRET):
        a = evaluator.ask("idv-dev", [], q)
        ok = got == expected and (outcome is None or a[0] == outcome and (step is None or a[1:3] == list(step)))
        report.append({"case": what, "expected": expected, "real": got, "evaluator": a[:3], "ok": ok})
        print("ok  " if ok else "!!  ", what, "|", got, "|", *a[:3], flush=True)

    def read(status):
        return "reads the Secret" if status[0] == "Succeeded" and MARKER in status[1] else "refused" if status[0] == 403 else \
        "runs, and is refused the Secret" if status[0] == "Failed" and "forbidden" in status[1] else f"{status}"

    said = lambda allowed: "reads the Secret" if allowed else "refused"
    pod, imp = "create-pod-as", "impersonate-service-account"

    world(has)
    check("nothing: direct", "refused", said(real.may("idv-dev", SECRET)), "DENIED")
    check("nothing: pod", "refused", read(real.pod("idv-dev", reader, SECRET)), "DENIED")
    check("nothing: impersonation", "refused", said(real.impersonating("idv-dev", reader, SECRET)), "DENIED")

    world(has, dev(A, "create", "pods"))
    check("may create pods beside the account: direct", "refused", said(real.may("idv-dev", SECRET)), "POTENTIAL", (pod, reader))
    check("may create pods beside the account: pod", "reads the Secret", read(real.pod("idv-dev", reader, SECRET)), "POTENTIAL", (pod, reader))
    check("may create pods beside the account: pod as another account", "runs, and is refused the Secret", read(real.pod("idv-dev", other, SECRET)), "POTENTIAL", (pod, reader))
    label(cluster, A, "restricted")
    check("precondition pod-admitted: the namespace does not admit the pod", "refused", read(real.pod("idv-dev", reader, SECRET)), "POTENTIAL", (pod, reader))
    label(cluster, A, None)

    world(has, dev(B, "create", "pods"))
    check("may create pods only where the account is not: pod there", "runs, and is refused the Secret", read(real.pod("idv-dev", f"system:serviceaccount:{B}:reader", SECRET)), "DENIED")
    check("may create pods only where the account is not: pod beside it", "refused", read(real.pod("idv-dev", reader, SECRET)), "DENIED")

    world(("ServiceAccount", f"{A}:ghost", B, "get", "secrets"), dev(A, "create", "pods"))
    check("the account does not exist: pod", "refused", read(real.pod("idv-dev", ghost, SECRET)), "POTENTIAL", (pod, ghost))
    cluster.call("POST", f"/api/v1/namespaces/{A}/serviceaccounts", {"metadata": {"name": "ghost"}})
    check("the account is created: pod", "reads the Secret", read(real.pod("idv-dev", ghost, SECRET)), "POTENTIAL", (pod, ghost))
    cluster.call("DELETE", f"/api/v1/namespaces/{A}/serviceaccounts/ghost")

    world(has, dev(A, "impersonate", "serviceaccounts", "reader"))
    check("may impersonate the account: direct", "refused", said(real.may("idv-dev", SECRET)), "POTENTIAL", (imp, reader))
    check("may impersonate the account: impersonation", "reads the Secret", said(real.impersonating("idv-dev", reader, SECRET)), "POTENTIAL", (imp, reader))
    check("precondition requested-groups-impersonable: with a group more", "refused", said(real.impersonating("idv-dev", reader, SECRET, "idv-team")), "POTENTIAL", (imp, reader))
    world(has, dev(A, "impersonate", "serviceaccounts", "reader"), dev(None, "impersonate", "groups", "idv-team"))
    check("the same, and the group may be impersonated", "reads the Secret", said(real.impersonating("idv-dev", reader, SECRET, "idv-team")), "POTENTIAL", (imp, reader))
    world(has, dev(A, "impersonate", "serviceaccounts", "other"))
    check("may impersonate another account", "refused", said(real.impersonating("idv-dev", reader, SECRET)), "DENIED")
    world(has, dev(B, "impersonate", "serviceaccounts"))
    check("may impersonate accounts of another namespace", "refused", said(real.impersonating("idv-dev", reader, SECRET)), "DENIED")
    world(("ServiceAccount", f"{A}:ghost", B, "get", "secrets"), dev(A, "impersonate", "serviceaccounts"))
    check("the account does not exist: impersonation", "reads the Secret", said(real.impersonating("idv-dev", ghost, SECRET)), "POTENTIAL", (imp, ghost))

    world(("User", ghost, B, "get", "secrets"), dev(A, "impersonate", "serviceaccounts"))
    check("the account does not exist and is bound as a User: impersonation", "reads the Secret", said(real.impersonating("idv-dev", ghost, SECRET)), "POTENTIAL", (imp, ghost))
    world(("Group", f"system:serviceaccounts:{A}", B, "get", "secrets"), dev(A, "impersonate", "serviceaccounts", "ghost"))
    check("only a name that no account has, and the access of the group: impersonation", "reads the Secret", said(real.impersonating("idv-dev", ghost, SECRET)), "POTENTIAL", (imp, ghost))
    check("only a name that no account has, and the access of the group: an account that is there", "refused", said(real.impersonating("idv-dev", reader, SECRET)), "POTENTIAL", (imp, ghost))
    world(("Group", f"system:serviceaccounts:{NOWHERE}", B, "get", "secrets"), dev(None, "impersonate", "serviceaccounts", "ghost"))
    nowhere = f"system:serviceaccount:{NOWHERE}:ghost"
    check("the namespace does not exist: impersonation", "reads the Secret", said(real.impersonating("idv-dev", nowhere, SECRET)), "POTENTIAL", (imp, nowhere))
    world(("Group", f"system:serviceaccounts:{NOWHERE}", B, "get", "secrets"), dev(None, "create", "pods"))
    status = real.pod("idv-dev", nowhere, SECRET)[0]
    # The evaluator names an account of the cluster itself: with pods everywhere, some of those have the access.
    check("the namespace does not exist: pod", "refused", "refused" if status in (403, 404) else f"{status}")

    # One request carries one impersonated identity: a step by impersonation leads to no second one, a pod does.
    bob = REQUESTS[-1]
    been = lambda name: "is idv-bob" if name == "idv-bob" else "refused" if name is None else f"is {name}"
    world(("ServiceAccount", f"{A}:reader", None, "impersonate", "users"), dev(A, "impersonate", "serviceaccounts"))
    check("the account may impersonate a user: the account itself", "is idv-bob", been(real.becomes(reader, "idv-bob")), "DENIED", q=bob)
    check("the account may impersonate a user: directly", "refused", been(real.becomes("idv-dev", "idv-bob")), "DENIED", q=bob)
    check("the account may impersonate a user: both in one request", False, "idv-bob" in (real.becomes("idv-dev", reader, "idv-bob"), real.becomes("idv-dev", "idv-bob", reader)), "DENIED", q=bob)
    world(("ServiceAccount", f"{A}:reader", None, "impersonate", "users"), dev(A, "create", "pods"))
    check("the account may impersonate a user: pod, with its token", "is idv-bob", been(real.becomes(reader, "idv-bob")), "POTENTIAL", (pod, reader), q=bob)

    # ST16: who manages an account, and even made it, has not its access. Its token is another path, and not modelled.
    world(has, *(dev(A, v, "serviceaccounts") for v in ("get", "list", "create", "update", "patch", "delete")))
    for what, done in (("direct", said(real.may("idv-dev", SECRET))), ("pod", read(real.pod("idv-dev", reader, SECRET))),
                       ("impersonation", said(real.impersonating("idv-dev", reader, SECRET)))):
        check(f"manages the account (ST16): {what}", "refused", done, "DENIED")


def label(cluster, ns, level):
    o = cluster.call("GET", f"/api/v1/namespaces/{ns}")[1]
    o["metadata"].setdefault("labels", {}).pop("pod-security.kubernetes.io/enforce", None)
    if level:
        o["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] = level
    cluster.call("PUT", f"/api/v1/namespaces/{ns}", o)
    time.sleep(0.5)


def configuration(r):
    """Permissions in which steps, and what looks like one, are frequent."""
    out = []
    for i in range(r.randint(3, 8)):
        ns = r.choice([A, A, B, B, None])
        kind, who = r.choice([("User", "idv-dev"), ("User", "idv-ops"), ("Group", "idv-team"), ("ServiceAccount", f"{A}:worker"), ("ServiceAccount", f"{A}:reader"),
                              ("ServiceAccount", f"{A}:other"), ("ServiceAccount", f"{B}:reader"), ("Group", f"system:serviceaccounts:{A}"),
                              ("User", f"system:serviceaccount:{B}:reader"), ("User", f"system:serviceaccount:{A}:ghost"), ("Group", f"system:serviceaccounts:{B}"),
                              ("Group", f"system:serviceaccounts:{NOWHERE}")])
        what = r.choice([rule("create", "pods"), rule("create", "pods"), rule("impersonate", "serviceaccounts"), rule("impersonate", "serviceaccounts", "reader"),
                         rule("get", "secrets"), rule("get", "secrets"), rule("get", "secrets", "n"), rule("list", "secrets"), rule("get", "nodes"),
                         rule("create", "serviceaccounts"), rule("update", "pods"), rule("*", "secrets"), rule("impersonate", "users"), rule("impersonate", "users", "idv-bob"),
                         rule("impersonate", "serviceaccounts", "ghost")])
        referenced = "Role" if ns and r.random() < 0.6 else "ClusterRole"
        out += [lab.role(f"g{i}", [what], ns if referenced == "Role" else None), lab.binding(f"g{i}", referenced, f"g{i}", [lab.subject(kind, who)], ns)]
    return out


def sample(cluster, real, evaluator, config, mark, count, absent, wrong, runs, most):
    cluster.write(config, mark)
    lists, before = cluster.read()
    evaluator.load(lists, ())
    accounts = [f"system:serviceaccount:{o['metadata']['namespace']}:{o['metadata']['name']}" for o in lists["serviceaccounts"]]
    has = {(a, i): real.may(a, q) for a in accounts for i, q in enumerate(REQUESTS)}
    ghosts = [g for ns in (A, B, NOWHERE) for n in ("ghost", "any-name", "reader") if (g := f"system:serviceaccount:{ns}:{n}") not in accounts]
    has |= {(g, i): real.nobody(g, q) for g in ghosts for i, q in enumerate(REQUESTS)}
    for who, groups in [*USERS.items(), (WORKER, [])]:
        spaces = {ns: real.pod(who, f"system:serviceaccount:{ns}:default", SECRET, dry=True)[0] == 201 for ns in {a.split(":")[2] for a in accounts}}
        for i, q in enumerate(REQUESTS):
            direct = real.may(who, q)
            pods = {a for a in accounts if a != who and has[a, i] and spaces[a.split(":")[2]]}
            # Named by a binding and not there: a pod as it is refused until somebody makes it, and the answer says that this is open.
            made = {g for g in ghosts if spaces.get(g.split(":")[2]) and has[g, i] and any(x.get("name") == g for o in config for x in o.get("subjects", ()))}
            switched = {a for a in accounts + ghosts if a != who and has[a, i] and real.impersonating(who, a, q)}
            right = "CONFIRMED" if direct else "POTENTIAL" if pods | switched | made else "DENIED"
            outcome, step, account, _ = evaluator.ask(who, None if who == WORKER else groups, q)
            ok = outcome == right and (outcome != "POTENTIAL" or account in (pods | made if step == "create-pod-as" else switched))
            if ok and account in ghosts:
                absent[step] += 1
            count[outcome + (f" by {step}" if outcome == "POTENTIAL" else "")] += 1
            if ok and step == "create-pod-as" and account not in made and q["verb"] != "impersonate" and len(runs) < most:
                got = real.pod(who, account, q)
                runs.append({"who": who, "as": account, "request": q, "pod": got[0]})
                ok = got[0] == "Succeeded"
            if not ok:
                wrong.append({"who": who, "request": q, "evaluator": [outcome, step, account], "real": right, "pods": sorted(pods), "impersonation": sorted(switched), "config": config})
                print("!!  ", wrong[-1], flush=True)
    if cluster.read()[1] != before:
        raise RuntimeError("the permissions changed during the sample")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--classpath", required=True)
    p.add_argument("--java", default="java")
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--samples", type=int, default=60)
    p.add_argument("--pods", type=int, default=12)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", default=str(HERE / "k8s_potential_steps_results.json"))
    a = p.parse_args()
    cluster = lab.Cluster(a.kubeconfig)  # refuses a server that is not on the loopback address
    for ns, names in {A: ACCOUNTS[A], B: ACCOUNTS[B], C: []}.items():
        cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns}}, ok=(201, 409))
        lab.wait(lambda: cluster.call("GET", f"/api/v1/namespaces/{ns}/serviceaccounts/default", ok=(200, 404))[0] == 200, "no default account")
        for n in names:
            cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": n}}, ok=(201, 409))
        cluster.call("POST", f"/api/v1/namespaces/{ns}/secrets", {"metadata": {"name": "n", "annotations": {"marker": MARKER}}}, ok=(201, 409))
    real, evaluator = Real(cluster, a.kubeconfig), lab.Evaluator(a.java, a.classpath, "potential")
    report, count, absent, wrong, runs = [], collections.Counter(), collections.Counter(), [], []
    cases(cluster, real, evaluator, report)
    r = random.Random(a.seed)
    for i in range(a.samples):
        sample(cluster, real, evaluator, configuration(r), f"sample-{i}", count, absent, wrong, runs, a.pods)
    result = {"server": cluster.call("GET", "/version")[1]["gitVersion"], "seed": a.seed, "samples": a.samples, "cases": report, "answers": dict(sorted(count.items())),
              "of these, as an account that does not exist": dict(sorted(absent.items())),
              "wrong": wrong, "pods run in the samples": runs, "real requests": real.runs}
    pathlib.Path(a.out).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    cluster.close()
    print(f"{sum(c['ok'] for c in report)} of {len(report)} cases; {sum(count.values())} answers {dict(count)}, as an account that does not exist {dict(absent)}, {len(wrong)} wrong; {len(runs)} pods; {real.runs} real requests")
    sys.exit(1 if wrong or not all(c["ok"] for c in report) else 0)


if __name__ == "__main__":
    main()
