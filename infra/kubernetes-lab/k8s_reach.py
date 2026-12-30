"""FR-049: what a ServiceAccount reaches, compared with what the API server tells the account itself.

NOT product code. Laboratory only: a disposable API server on the loopback address (`apiserver-lab.sh`), with generated permissions.

For each generated configuration, both generated ServiceAccounts ask the server with their own token, namespace by namespace, for a
SelfSubjectRulesReview: the rules of their roles as they are written. The list of the product, asked within the same namespace over what
was read from the server, has to hold the same rules, no more and no fewer. A rule of which the server tells and the list does not must be
one that gives nothing there: it has a URL and no binding of the whole cluster, or no request that the server offers. The number of
those is the one that the list counts, unless a rule is there twice. The list may call itself incomplete only where a binding of the account
names a role that is not there.

  python -I k8s_reach.py --classpath <test-classes:classes:deps> --java <java> --kubeconfig FILE [--samples 150] [--seed 1]
         [--drop-a-line] [--out k8s_reach_results.json]

--drop-a-line takes the last line of every list away before the comparison, which then has to fail: the control of this script.
Exit code 1 if anything differs.
"""
import argparse, collections, importlib.util, json, pathlib, random, sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("k8s_differential", HERE / "k8s_differential.py")
lab = importlib.util.module_from_spec(spec)
sys.modules["k8s_differential"] = lab
spec.loader.exec_module(lab)

ACCOUNTS = [(lab.A, "sa1"), (lab.B, "sa1")]


def key(verbs, groups=(), resources=(), names=(), urls=()):
    return tuple(tuple(sorted(set(x or ()))) for x in (verbs, groups, resources, names, urls))


def told(identity, namespace):
    """The rules that the server tells the account it has in this namespace."""
    status = identity.call("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                           {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": {"namespace": namespace}})[1]["status"]
    return ({key(x["verbs"], x.get("apiGroups"), x.get("resources"), x.get("resourceNames")) for x in status["resourceRules"]}
            | {key(x["verbs"], urls=x.get("nonResourceURLs")) for x in status["nonResourceRules"]})


def listed(evaluator, user, namespace):
    evaluator.p.stdin.write(f"reach\t{user}\t{namespace}\n")
    evaluator.p.stdin.flush()
    why, nothing, *rest = evaluator.p.stdout.readline().rstrip("\n").split("\t")
    lines = [(rest[i], key(*map(json.loads, rest[i + 1:i + 6]))) for i in range(0, len(rest), 6)]
    return why, int(nothing), lines


def offered(rule, namespace, endpoints, everywhere):
    """Whether the server offers any request that this rule could be about: in this namespace or for it, or `everywhere`."""
    verbs, groups, resources, names, _ = rule
    for (group, resource), (namespaced, known) in endpoints.items():
        for r in resources:
            of = r == "*" or r == resource or r.startswith("*/") and resource.endswith(r[1:])
            if not of or not {"*", group} & set(groups):
                continue
            own = resource.split("/")[0] == "namespaces" and group == "" and (not names or namespace in names)
            known = known | {"impersonate"} if (group, resource) == ("", "serviceaccounts") else known
            verb = [v for v in known if v in verbs or "*" in verbs]
            # The request for a collection carries no name: a rule for names, without the empty one, does not cover it.
            verb = [v for v in verb if v != "deletecollection" or not names or "" in names]
            if own and not everywhere:
                verb = [v for v in verb if v not in ("list", "watch", "create", "deletecollection")]
            if verb and (namespaced or own or everywhere):
                return True
    return False


def dangling(lists, user, namespace):
    """Whether a binding of the account names a role that is not there: only then the list may call itself incomplete."""
    _, _, home, name = user.split(":")
    roles = {(o["metadata"].get("namespace"), o["metadata"]["name"]) for k in ("roles", "clusterroles") for o in lists[k]}
    mine = lambda s: (s["kind"], s.get("namespace"), s["name"]) in (
        ("ServiceAccount", home, name), ("User", None, user), *(("Group", None, g) for g in (lab.AUTH, "system:serviceaccounts", f"system:serviceaccounts:{home}")))
    return any(any(map(mine, o.get("subjects") or [])) and (o["metadata"].get("namespace") if o["roleRef"]["kind"] == "Role" else None, o["roleRef"]["name"]) not in roles
               for k in ("rolebindings", "clusterrolebindings") for o in lists[k] if o["metadata"].get("namespace") in (None, namespace))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--classpath", required=True)
    p.add_argument("--java", default="java")
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--samples", type=int, default=150)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--drop-a-line", action="store_true")
    p.add_argument("--out", default=str(HERE / "k8s_reach_results.json"))
    a = p.parse_args()
    cluster = lab.Cluster(a.kubeconfig)  # refuses a server that is not on the loopback address
    for ns in (lab.A, lab.B, lab.C):
        cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns}}, ok=(201, 409))
    for ns, name in ACCOUNTS:
        cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": name}}, ok=(201, 409))
    who = {f"{lab.SA}:{ns}:{name}": lab.Identity(cluster, cluster.token(ns, name)) for ns, name in ACCOUNTS}
    evaluator = lab.Evaluator(a.java, a.classpath, None)
    count, wrong = collections.Counter(), []
    for i in range(a.samples):
        config = lab.configuration(random.Random(f"{a.seed}/{i}"))
        cluster.write(config, f"reach-{a.seed}-{i}")
        lists, before = cluster.read()
        evaluator.load(lists, ())
        for user, identity in who.items():
            everywhere = told(identity, lab.C)  # no binding of an account is generated there: these come from the whole cluster
            for ns in (lab.A, lab.B, lab.C):
                server = told(identity, ns)
                why, nothing, lines = listed(evaluator, user, ns)
                complete = why == ("role-not-found" if dangling(lists, user, ns) else "")
                if a.drop_a_line:
                    lines = lines[:-1]
                ours = {rule for _, rule in lines}
                more, fewer = ours - server, server - ours
                given = [r for r in fewer if r[4] and r in everywhere or not r[4] and offered(r, ns, cluster.endpoints, r in everywhere)]
                count.update({"lists": 1, "rules told by the server": len(server), "lines": len(lines), "lines not known": sum(o != "CONFIRMED" for o, _ in lines),
                              "rules of the whole cluster": len(everywhere), "rules without effect": len(fewer), "lists with a missing role": why != ""})
                if more or given or not complete or len(fewer) > nothing:
                    wrong.append({"sample": i, "user": user, "namespace": ns, "only in the list": sorted(more), "only at the server": sorted(given),
                                  "why": why, "without effect": [len(fewer), nothing]})
                    print("!!  ", wrong[-1], flush=True)
        if cluster.read()[1] != before:
            raise RuntimeError("the permissions changed during the sample")
    result = {"server": cluster.call("GET", "/version")[1]["gitVersion"], "seed": a.seed, "samples": a.samples, "control": a.drop_a_line, "count": dict(count),
              "differences": len(wrong), "first": wrong[:20]}
    pathlib.Path(a.out).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    cluster.close()
    print(json.dumps({k: v for k, v in result.items() if k != "first"}))
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
