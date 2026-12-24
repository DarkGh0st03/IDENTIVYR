#!/usr/bin/env python3
"""IDENTIVYR M2-13: the potential access of Kubernetes (M2-10) against an API server without nodes. Laboratory only.

  kubernetes_potential.py --java JAVA --classpath CLASSES --kubeconfig FILE --pki DIRECTORY --seed N --samples N --out FILE

The questions, the permissions and what counts as right are those of infra/kubernetes-lab/k8s_potential_steps.py: every direct request, the
same request as every ServiceAccount and by impersonation, and the creation of a pod are really sent. Without nodes no pod runs: the server
only admits it (dry run). That a pod which was admitted gets the access of its account is shown by the campaign of M2-10, on Kind.
The evaluator gets what is read back from the server, and not what a connector delivered.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
import pathlib
import random
import subprocess
import sys
import tempfile

LAB = pathlib.Path(__file__).resolve().parents[1] / "kubernetes-lab"
spec = importlib.util.spec_from_file_location("k8s_potential_steps", LAB / "k8s_potential_steps.py")
steps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(steps)
lab = steps.lab


class Real(steps.Real):
    """Nothing signs certificate requests here, so the certificates of the users are signed with the key of the laboratory."""

    pki = None

    def certificate(self, user, groups):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True)
            run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k", "-subj", "".join(f"/O={g}" for g in groups) + f"/CN={user}", "-out", f"{d}/r")
            run("x509", "-req", "-in", f"{d}/r", "-CA", str(self.pki / "ca.crt"), "-CAkey", str(self.pki / "ca.key"), "-set_serial",
                str(random.SystemRandom().getrandbits(64)), "-days", "1", "-out", f"{d}/c")
            return pathlib.Path(f"{d}/c").read_text(), pathlib.Path(f"{d}/k").read_text()


class Remembering:
    """The evaluator, and a digest of everything it was asked and said."""

    def __init__(self, evaluator):
        self.evaluator, self.load, self.sample = evaluator, evaluator.load, ""
        self.digests = {k: hashlib.sha256() for k in ("questions", "answers")}

    def ask(self, user, groups, q):
        answer = self.evaluator.ask(user, groups, q)
        asked = json.dumps([self.sample, user, groups, q], sort_keys=True)
        self.digests["questions"].update((asked + "\n").encode())
        self.digests["answers"].update((asked + json.dumps(answer) + "\n").encode())
        return answer


def prepare(cluster):
    make = lambda path, name, **more: cluster.call("POST", path, {"metadata": {"name": name}, **more}, ok=(201, 409))
    for ns in (steps.A, steps.B, steps.C):
        make("/api/v1/namespaces", ns)
        for name in [*steps.ACCOUNTS.get(ns, []), "default"]:
            make(f"/api/v1/namespaces/{ns}/serviceaccounts", name)
        cluster.call("POST", f"/api/v1/namespaces/{ns}/secrets", {"metadata": {"name": "n", "annotations": {"marker": steps.MARKER}}}, ok=(201, 409))
    make("/api/v1/nodes", next(q["name"] for q in steps.REQUESTS if q["resource"] == "nodes"))
    # The bindings that every server makes name accounts that a cluster with all its parts has. The questions suppose such a cluster.
    for kind in ("clusterrolebindings", "rolebindings"):
        for o in cluster.call("GET", f"/apis/rbac.authorization.k8s.io/v1/{kind}")[1]["items"]:
            for s in o.get("subjects") or []:
                if s["kind"] == "ServiceAccount" and s["namespace"].startswith("kube-"):
                    make(f"/api/v1/namespaces/{s['namespace']}/serviceaccounts", s["name"])


def campaign(cluster, a):
    prepare(cluster)
    Real.pki = a.pki
    count, absent, wrong, r = collections.Counter(), collections.Counter(), [], random.Random(a.seed)
    evaluator = Remembering(lab.Evaluator(a.java, a.classpath, "potential"))
    with tempfile.TemporaryDirectory() as d:
        flat = pathlib.Path(d) / "config"  # with the certificates in it, as the program expects
        flat.write_text(subprocess.run([lab.KUBECTL, "--kubeconfig", a.kubeconfig, "config", "view", "--raw", "--flatten"], check=True, capture_output=True, text=True).stdout)
        real = Real(cluster, str(flat))
    for i in range(a.samples):
        evaluator.sample = f"{a.seed}/{i}"
        steps.sample(cluster, real, evaluator, steps.configuration(r), f"potential-{i}", count, absent, wrong, [], 0)
    a.out.write_text(json.dumps({"server": cluster.call("GET", "/version")[1]["gitVersion"], "seed": a.seed, "samples": a.samples, "answers": dict(sorted(count.items())),
                                 "as an account that does not exist": dict(sorted(absent.items())), "wrong": wrong, "real requests": real.runs,
                                 "digests": {k: v.hexdigest() for k, v in evaluator.digests.items()}}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{sum(count.values())} answers {dict(count)}, {len(wrong)} wrong, {real.runs} real requests")
    return 1 if wrong else 0


def main():
    p = argparse.ArgumentParser()
    for name in ("java", "classpath", "kubeconfig"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--pki", type=pathlib.Path, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--samples", type=int, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    a = p.parse_args()
    cluster = lab.Cluster(a.kubeconfig)  # refuses a server that is not on the loopback address
    try:
        return campaign(cluster, a)
    finally:
        cluster.close()  # its proxy would outlive this program


if __name__ == "__main__":
    sys.exit(main())
