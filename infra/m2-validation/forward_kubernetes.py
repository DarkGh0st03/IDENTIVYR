#!/usr/bin/env python3
"""IDENTIVYR M2-13: the potential access in the answers of the access API (M2-11-b) against an API server without nodes. Laboratory only.

  forward_kubernetes.py --java JAVA --pipeline CLASSES --read-plane CLASSES --kubeconfig FILE --pki DIRECTORY --seed N --samples N --out FILE

The permissions, the requests and the users are those of kubernetes_potential.py. Here the facts come the whole way (a real discovery, the
core, the database, the loader) and the question is answered as the API answers it, so the answer has both the direct access and the step.
Every question is asked with the groups declared, without them, and of a source that does not see one of the namespaces.

Before the step the server has to refuse what is DENIED directly, and to allow it after the step that a POTENTIAL names. Where the direct
access is UNKNOWN, what the server says before the step is counted and is no error. A step that exists and is not named is an error, unless
the answer says that this very step was not decided: as this account, or as an account of its namespace that nothing names (ADR-055 B6).
Two cases are counted apart, both about an account that nothing names in a namespace that is not observed. If nothing names the namespace
either, that is a limit which every DENIED states in general (B5). If a binding names the namespace, the creation of a pod there should be
named as open (B6) and is not: a known deviation of the evaluator. The same about an impersonation is wrong.
Nor may it say so where nothing is missing: the groups are known, and the namespaces of the account and of what is asked for are observed.
"""
import argparse
import collections
import importlib.util
import json
import pathlib
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("kubernetes_potential", HERE / "kubernetes_potential.py")
potential = importlib.util.module_from_spec(spec)
spec.loader.exec_module(potential)
steps, lab = potential.steps, potential.lab
OPEN = "step-not-decided"
KNOWN_GAP = "an account that nothing names in a namespace that only a binding names (deviation from B6)"
ANY_NAME = "any-name"  # an account that nothing names, for the impersonation of which it need not exist


class World:
    """What the server really does with the permissions of one sample; everything is asked once."""

    def __init__(self, cluster, real, config, accounts):
        self.cluster, self.real, self.accounts, self.known = cluster, real, accounts, {}
        self.config = config
        self.bound = self.named((steps.A, steps.B, steps.C))

    def named(self, namespaces):
        """The accounts that a binding names, of those that somebody sees who sees these namespaces."""
        return {x["name"] if x["kind"] == "User" else "system:serviceaccount:" + ":".join((x["namespace"], x["name"]))
                for o in self.config if o["metadata"].get("namespace") in (None, *namespaces)
                for x in o.get("subjects", ()) if x["kind"] in ("User", "ServiceAccount")}

    def named_namespaces(self, namespaces):
        """Those of the accounts above, and of the groups of accounts."""
        groups = {x["name"] for o in self.config if o["metadata"].get("namespace") in (None, *namespaces) for x in o.get("subjects", ()) if x["kind"] == "Group"}
        return {n.split(":")[2] for n in self.named(namespaces) | groups if n.startswith(("system:serviceaccount:", "system:serviceaccounts:")) and n.count(":") >= 2}

    def once(self, key, f):
        if key not in self.known:
            self.known[key] = f()
        return self.known[key]

    def direct(self, who, i):
        q = steps.REQUESTS[i]
        exists = not who.startswith("system:serviceaccount:") or who in self.accounts
        return self.once((who, i), lambda: self.real.may(who, q) if exists else self.real.nobody(who, q))

    def after(self, step, who, account, i):
        """Whether the step can be taken by that subject, and gives the access."""
        if account == who:
            return False
        if step == "impersonate-service-account":
            return self.once((step, who, account, i), lambda: self.real.impersonating(who, account, steps.REQUESTS[i])) and self.direct(account, i)
        ns = account.split(":")[2]
        # An account that is named by a binding and is not there: the pod is refused until somebody makes it, and the answer says so.
        return (account in self.accounts or account in self.bound) and self.direct(account, i) and self.once(
            (step, who, ns), lambda: self.real.pod(who, f"system:serviceaccount:{ns}:default", steps.SECRET, dry=True)[0] == 201)

    def steps(self, who, i):
        spaces = {a.split(":")[2] for a in self.accounts}
        ghosts = [f"system:serviceaccount:{ns}:{n}" for ns in (steps.A, steps.B, steps.NOWHERE) for n in ("ghost", "any-name", "reader")]
        return [(s, a) for a in dict.fromkeys([*self.accounts, *ghosts]) for s in ("create-pod-as", "impersonate-service-account")
                if (s != "create-pod-as" or a.split(":")[2] in spaces) and self.after(s, who, a, i)]


def judge(answer, world, who, i, known, observed):
    """What was seen, and what is wrong with it (None if nothing). known: the groups; observed: the namespaces that the source sees."""
    outcome, step, account, _, direct, _, undecided = answer
    before = world.direct(who, i)
    said = "allowed" if before else "refused"
    if outcome == "NONE":
        return "no answer", "no answer"
    if direct == ("DENIED" if before else "CONFIRMED"):
        return f"direct {direct}", f"the server says {said}"
    if outcome == "POTENTIAL":
        after = world.after(step, who, account, i)
        seen = f"{step} where the direct access is {direct}: {said} before, {'allowed' if after else 'refused'} after"
        return seen, None if after else "the step does not give the access"
    if outcome == "CONFIRMED":
        return "CONFIRMED: allowed", None
    exist = world.steps(who, i)
    if exist:
        said_open, asked = undecided.split(","), steps.REQUESTS[i]["ns"]
        decidable = [(s, a) for s, a in exist if known and a.split(":")[2] in observed and (not asked or asked in observed)]
        if decidable:
            return f"{outcome}: a step exists", f"steps that exist, and nothing is missing to decide them: {decidable[:5]}"
        if OPEN in said_open:
            return f"{outcome}, more steps open than are named: a step exists", None
        silent, seen = [], world.named(observed)
        for s, a in exist:
            ns, named = a.split(":")[2], a in seen
            as_whom = [a] if named else [a, f"another-account-of/{ns}", f"system:serviceaccount:{ns}:{ANY_NAME}"]
            if not any(d.startswith(f"{s}/{x}/") for d in said_open for x in as_whom):
                silent.append((s, a))
        spaces, hidden = world.named_namespaces(observed), [(s, a) for s, a in silent if a not in seen and a.split(":")[2] not in observed]
        known_gap = [(s, a) for s, a in hidden if a.split(":")[2] in spaces and s == "create-pod-as"]
        unnamed = [(s, a) for s, a in hidden if a.split(":")[2] not in spaces]
        if silent and len(known_gap) + len(unnamed) == len(silent):
            return f"{outcome}, {KNOWN_GAP if known_gap else 'a namespace that nothing names (B5)'}: a step exists", None
        if silent:
            return f"{outcome}: a step exists", f"steps that exist and are not said to be open: {silent[:5]}"
        return f"{outcome}, {OPEN}: a step exists", None
    return f"{outcome}: {said}, no step", None


def campaign(cluster, a):
    potential.prepare(cluster)
    potential.Real.pki = a.pki
    r, count, wrong, apart = random.Random(a.seed), {}, [], []
    with tempfile.TemporaryDirectory() as d:
        flat = pathlib.Path(d) / "config"  # with the certificates in it, as the program expects
        flat.write_text(subprocess.run([lab.KUBECTL, "--kubeconfig", a.kubeconfig, "config", "view", "--raw", "--flatten"], check=True, capture_output=True, text=True).stdout)
        real = potential.Real(cluster, str(flat))
    pipeline = lab.Pipeline(a.java, a.pipeline, a.read_plane, cluster)
    try:
        for n in range(a.samples):
            config = steps.configuration(r)
            cluster.write(config, f"forward-{n}")
            lists, before = cluster.read()
            world = World(cluster, real, config, [f"system:serviceaccount:{o['metadata']['namespace']}:{o['metadata']['name']}" for o in lists["serviceaccounts"]])
            for source, withheld in (("everything", ()), ("one namespace not seen", (steps.B,))):
                seen_by_it = pipeline.load(withheld)
                for who, groups in [*steps.USERS.items(), (steps.WORKER, None)]:
                    for way in [groups, None] if groups is not None else [None]:
                        name = source + ("" if way is not None or who == steps.WORKER else ", groups not declared")
                        for i, q in enumerate(steps.REQUESTS):
                            answer = pipeline.ask(who, way, q, "forward")
                            seen, fault = judge(answer, world, who, i, way is not None or who == steps.WORKER, seen_by_it)
                            count.setdefault(name, collections.Counter())[seen] += 1
                            if KNOWN_GAP in seen:
                                apart.append({"sample": n, "source": name, "who": who, "request": q, "answer": answer[:3], "steps": world.steps(who, i)})
                            if fault:
                                wrong.append({"sample": n, "source": name, "who": who, "request": q, "answer": answer, "fault": fault, "config": config})
                                print("!!  ", json.dumps({k: v for k, v in wrong[-1].items() if k != "config"}), flush=True)
            if cluster.read()[1] != before:
                raise RuntimeError("the permissions changed during the sample")
        changes = pipeline.changes()
    finally:
        pipeline.close()
    broken = sum(v for k, v in changes.items() if k.startswith("WRONG"))
    a.out.write_text(json.dumps({"server": cluster.call("GET", "/version")[1]["gitVersion"], "seed": a.seed, "samples": a.samples, "discoveries": len(pipeline.runs),
                                 "beside the direct evaluator": changes, "beside the server": {k: dict(sorted(v.items())) for k, v in count.items()},
                                 "wrong": wrong, "deviations from B6": apart, "real requests": real.runs}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"beside the direct evaluator": changes, "beside the server": count}, indent=1))
    print(f"{sum(sum(c.values()) for c in count.values())} answers, {len(wrong)} wrong beside the server, {broken} beside the direct evaluator, {real.runs} real requests")
    return 1 if wrong or broken else 0


def main():
    p = argparse.ArgumentParser()
    for name in ("java", "pipeline", "read-plane", "kubeconfig"):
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
