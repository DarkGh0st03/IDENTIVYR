"""FR-048: as whom a ServiceAccount could act step by step, compared with the steps themselves, really asked of an API server.

NOT product code. Laboratory only: a disposable API server on the loopback address (`apiserver-lab.sh`), with generated permissions.

One is an account in two ways: with its token, or by impersonating it with somebody else's. From each that is reached, every step is a real
request with that very credential: the creation of a pod as each account that is there (a dry run: there is no node; the token that the pod
would get is asked of the server by the administrator), and the impersonation of each name in each namespace, after which the server says
who the request is. A request that already impersonates carries no second name. The names are those of the accounts, those that a rule or a
binding has, and one that nothing has. The search goes on from the nearest, so it finds the shortest chain to each; the list of the product
has to hold the same accounts in the same way at the same length, no more and no fewer. Then each line is taken by itself: its chain is made
again from the first step on, each step by the account that the line names.

An account that a binding names and that is not there can be run as once somebody makes it, and the list says that this is open. So the server is
asked twice: as it is, when it may let one be nobody that is not on the list; and after those accounts were made, when the two have to be equal.

First three chains by hand: one of five steps, whose list is complete; one of six, after which nobody looks any further, and the list says
so; and one of seven, of which the last step is not listed.

  python -I k8s_step_chains.py --classpath <test-classes:classes:deps> --java <java> --kubeconfig FILE [--samples 40] [--seed 1]
         [--drop-a-line] [--out k8s_step_chains_results.json]

--drop-a-line takes the last line of every list away before the comparison, which then has to fail: the control of this script.
Exit code 1 if anything differs.
"""
import argparse, collections, importlib.util, json, pathlib, random, sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("k8s_differential", HERE / "k8s_differential.py")
lab = importlib.util.module_from_spec(spec)
sys.modules["k8s_differential"] = lab
spec.loader.exec_module(lab)

SPACES = [f"chain-{i}" for i in range(8)]
ACCOUNTS = ["s0", "s1"]
TOKEN, IMPERSONATION = "TOKEN", "IMPERSONATION"
MOST = 6
UNNAMED = "nobody-names-this"


class Cluster(lab.Cluster):
    def write(self, objects, mark):
        for ns in SPACES:
            for k in ("roles", "rolebindings"):
                self.call("DELETE", f"/apis/{lab.RBAC}/v1/namespaces/{ns}/{k}?labelSelector={lab.LABEL}")
        super().write(objects, mark)


def user(ns, name):
    return f"{lab.SA}:{ns}:{name}"


class Steps:
    """The requests, each with the credential of whoever takes the step."""

    def __init__(self, cluster):
        self.cluster, self.identities, self.requests = cluster, {}, collections.Counter()

    def send(self, holder, impersonated, path, body):
        if holder not in self.identities:
            self.identities[holder] = lab.Identity(self.cluster, self.cluster.token(*holder.split(":")[2:]))
        status, data = self.identities[holder].send("POST", path, body, {"Impersonate-User": impersonated} if impersonated else None)
        if status not in (201, 403):
            raise RuntimeError(f"{holder} as {impersonated}: {path}: {status} {data[:300]!r}")
        self.requests["allowed" if status == 201 else "refused"] += 1
        return status == 201, json.loads(data)

    def pod(self, holder, impersonated, ns, name):
        return self.send(holder, impersonated, f"/api/v1/namespaces/{ns}/pods?dryRun=All", {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "step"}, "spec": {
            "serviceAccountName": name, "containers": [{"name": "c", "image": "x"}]}})[0]

    def impersonate(self, holder, who):
        ok, answer = self.send(holder, who, "/apis/authentication.k8s.io/v1/selfsubjectreviews", {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
        if ok and answer["status"]["userInfo"]["username"] != who:
            raise RuntimeError(f"{holder} impersonates {who} and is {answer}")
        return ok


def explore(steps, start, there, names, known):
    """{(account, way): length}, the shortest first. `known`: what each credential was already seen to be able to, by the account and the way."""
    found, now = {}, [(start, TOKEN, start)]
    done = set()
    for length in range(1, MOST + 1):
        later = []
        for who, way, holder in now:
            if (who, way) in done:
                continue
            done.add((who, way))
            if (who, way) not in known:
                other = None if way == TOKEN else who
                can = [(user(ns, n), TOKEN) for ns in there for n in there[ns] if steps.pod(holder, other, ns, n)]
                if way == TOKEN:
                    can += [(user(ns, n), IMPERSONATION) for ns in there for n in names if steps.impersonate(holder, user(ns, n))]
                known[who, way] = can
            for target in known[who, way]:
                if target[0] != start and target not in found:
                    found[target] = length
                    later.append((*target, holder if target[1] == IMPERSONATION else target[0]))
        now = later
    return found, any((who, way) not in done and (who, TOKEN) not in done for who, way, _ in now)


def listed(evaluator, who):
    evaluator.p.stdin.write(f"chains\t{who}\n")
    evaluator.p.stdin.flush()
    why, undecided, *rest = evaluator.p.stdout.readline().rstrip("\n").split("\t")
    fields = ("before", "by", "step", "as", "length", "namespace", "account", "observed")
    lines = [dict(zip(fields, rest[i:i + 8])) for i in range(0, len(rest), 8)]
    for l in lines:
        l.update(before=int(l["before"]), length=int(l["length"]), observed=int(l["observed"]))
    return why, int(undecided), lines


def covers(line, there, names):
    """The accounts that a line is about, among those that were tried."""
    if line["account"] != "-":
        return [user(line["namespace"], line["account"])]
    return [user(line["namespace"], n) for n in (there.get(line["namespace"], ()) if line["as"] == TOKEN else names)]


def made(steps, start, lines, at, there, names):
    """The chain of one line, from the first step on; None if it can be made, otherwise what cannot."""
    chain = []
    while at >= 0:
        chain.insert(0, lines[at])
        at = lines[at]["before"]
    who, way, holder = start, TOKEN, start
    for i, l in enumerate(chain):
        if l["by"] != who:
            return f"step {i + 1} is of {l['by']}, and the one before leads to {who}"
        # Whom the next step needs, or for the last one anybody the line is about.
        target = chain[i + 1]["by"] if i + 1 < len(chain) else next((x for x in covers(l, there, names) if x != start), None)
        if target is None or target not in covers(l, there, names):
            return f"step {i + 1} does not lead to {target}"
        if l["as"] == TOKEN:
            if not steps.pod(holder, None if way == TOKEN else who, *target.split(":")[2:]):
                return f"step {i + 1} is refused: a pod as {target}"
            who, way, holder = target, TOKEN, target
        else:
            if way != TOKEN or not steps.impersonate(holder, target):
                return f"step {i + 1} is refused: {who} by {way} impersonates {target}"
            who, way = target, IMPERSONATION
    return None if len(chain) == chain[-1]["length"] else "its length is not that of its chain"


def rule(verb, resource, *names):
    return {"verbs": [verb], "apiGroups": [""], "resources": [resource], **({"resourceNames": list(names)} if names else {})}


def grant(i, kind, who, ns, *rules):
    return [lab.role(f"g{i}", list(rules), ns), lab.binding(f"g{i}", "Role" if ns else "ClusterRole", f"g{i}", [lab.subject(kind, who)], ns)]


def by_hand(last):
    """The first account of each namespace may run pods in the next one, and nothing else may be done."""
    out = []
    for i in range(last):
        out += grant(i, "ServiceAccount", f"{SPACES[i]}:s0", SPACES[i + 1], rule("create", "pods"))
    return out


def configuration(r):
    """Few permissions for each, so that chains are long, and what looks like a step and is none."""
    out = []
    for i in range(r.randint(8, 22)):
        ns = r.choice(SPACES) if r.random() < 0.95 else None
        own = r.choice(SPACES)
        kind, who = r.choice([("ServiceAccount", f"{own}:s0"), ("ServiceAccount", f"{own}:s0"), ("ServiceAccount", f"{own}:s1"), ("User", user(own, "s1")),
                              ("User", user(own, "ghost")), ("Group", f"system:serviceaccounts:{own}"), ("ServiceAccount", f"{own}:default"),
                              ("Group", "system:serviceaccounts") if r.random() < 0.15 else ("ServiceAccount", f"{own}:s0")])
        what = r.choice([rule("create", "pods"), rule("create", "pods"), rule("create", "pods"), rule("impersonate", "serviceaccounts", "s0"),
                         rule("impersonate", "serviceaccounts", "s1", "ghost"), rule("impersonate", "serviceaccounts"), rule("get", "secrets"),
                         rule("create", "pods/exec"), rule("create", "serviceaccounts/token"), rule("impersonate", "users"), rule("*", "pods"), rule("update", "pods")])
        out += grant(i, kind, who, ns, what)
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--classpath", required=True)
    p.add_argument("--java", default="java")
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--samples", type=int, default=40)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--drop-a-line", action="store_true")
    p.add_argument("--out", default=str(HERE / "k8s_step_chains_results.json"))
    a = p.parse_args()
    cluster = Cluster(a.kubeconfig)  # refuses a server that is not on the loopback address
    for ns in (*SPACES, lab.A, lab.B, lab.C):
        cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": ns}}, ok=(201, 409))
        lab.wait(lambda: cluster.call("GET", f"/api/v1/namespaces/{ns}/serviceaccounts/default", ok=(200, 404))[0] == 200, "no default account")
    for ns in SPACES:
        for n in ACCOUNTS:
            cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": n}}, ok=(201, 409))
    evaluator, steps = lab.Evaluator(a.java, a.classpath, "potential"), Steps(cluster)
    count, lengths, wrong = collections.Counter(), collections.Counter(), []
    names = ["s0", "s1", "default", "ghost", UNNAMED]
    subjects = [user(ns, n) for ns in SPACES for n in ACCOUNTS]

    def compare(name, config, whom):
        cluster.write(config, name)
        lists, before = cluster.read()
        evaluator.load(lists, ())
        there = collections.defaultdict(set)
        for o in lists["serviceaccounts"]:
            there[o["metadata"]["namespace"]].add(o["metadata"]["name"])
        result, lists_of = {}, {who: listed(evaluator, who) for who in whom}
        known = {}
        now = {who: explore(steps, who, there, names, known)[0] for who in whom}
        if cluster.read()[1] != before:
            raise RuntimeError("the permissions changed during the sample")
        absent = {tuple(s["name"].split(":")[2:]) for o in config for s in o.get("subjects", ()) if s["name"].endswith(":ghost")}
        for ns, n in absent:
            cluster.call("POST", f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": n}})
            there[ns].add(n)
        known = {}
        for who in whom:
            found, cut = explore(steps, who, there, names, known)
            why, undecided, lines = lists_of[who]
            if a.drop_a_line:
                lines = lines[:-1]
            ours = {}
            for l in lines:
                for x in covers(l, there, names):
                    if x != who:
                        ours[x, l["as"]] = min(l["length"], ours.get((x, l["as"]), 99))
            problems = []
            if ours != found:
                problems.append({"only in the list": sorted(map(str, ours.items() - found.items())), "only at the server": sorted(map(str, found.items() - ours.items()))})
            if any(ours.get(x, 99) > n for x, n in now[who].items()):
                problems.append({"the server lets it be, as it is": sorted(map(str, now[who].items()))})
            if undecided or why != ("chain-max-length" if cut else ""):
                problems.append({"why": why, "not decided": undecided, "goes on after the last step": cut})
            for i, l in enumerate(lines):
                bad = made(steps, who, lines, i, there, names)
                if bad:
                    problems.append({"line": l, "chain": bad})
                lengths[l["length"]] += 1
                count[f"lines: {l['step']}, " + ("one account" if l["account"] != "-" else "every account of the namespace")] += 1
            count.update({"lists": 1, "lists that say they are cut": cut, "accounts reached with a token": sum(w == TOKEN for _, w in found),
                          "accounts reached by impersonation": sum(w == IMPERSONATION for _, w in found)})
            count["accounts reached only once an account is made that a binding names"] += len(found.keys() - now[who].keys())
            result[who] = (why, max((l["length"] for l in lines), default=0))
            if problems:
                wrong.append({"sample": name, "who": who, "problems": problems, "config": config})
                print("!!  ", json.dumps(problems)[:1500], flush=True)
        for ns, n in absent:
            cluster.call("DELETE", f"/api/v1/namespaces/{ns}/serviceaccounts/{n}")
            steps.identities.pop(user(ns, n), None)
        return result

    first = user(SPACES[0], "s0")
    hand = {n: compare(f"hand-{n}", by_hand(n), [first])[first] for n in (5, 6, 7)}
    hand_ok = hand == {5: ("", 5), 6: ("chain-max-length", 6), 7: ("chain-max-length", 6)}
    for i in range(a.samples):
        r = random.Random(f"{a.seed}/{i}")
        compare(f"chains-{a.seed}-{i}", configuration(r), r.sample(subjects, 8))
    result = {"server": cluster.call("GET", "/version")[1]["gitVersion"], "seed": a.seed, "samples": a.samples, "control": a.drop_a_line, "chains of five, six and seven steps": hand,
              "count": dict(sorted(count.items())), "chains made, by length": dict(sorted(lengths.items())), "real requests": dict(steps.requests), "differences": len(wrong), "first": wrong[:5]}
    pathlib.Path(a.out).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    cluster.close()
    print(json.dumps({k: v for k, v in result.items() if k != "first"}))
    sys.exit(1 if wrong or not hand_ok else 0)


if __name__ == "__main__":
    main()
