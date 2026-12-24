"""What the product's executor brings besides its program: its identity on the cluster and its database.

  python3 -m gate.identity             the cases B01 and B03 on that identity, B02 on the verifier's, then S02 and F08 on that database
  python3 -m gate.identity B01,S02     some

It needs what `gate.sh product` needs, with the executor's database up, and it runs alone. The identity and its admission
policy are written by the functions of infra/kubernetes-lab/kubernetes-lab.sh in GATE_SOURCE, applied to the gate's cluster.
"""

import json
import mmap
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid

from . import hostile, pki, product
from .blast import attempts, compare, expected, measure
from .cluster import COVERED, RBAC, WORKLOADS, Api, Cluster, account, bind, wait, work
from .invariants import CONCLUDED
from .product import SOURCE
from .run import CASES, Lab, Run, is_deletion, judge, once
from .servers import Exchange

HOME, EXECUTOR, VERIFIER, POLICY = "identivyr-system", "identivyr-executor", "identivyr-verifier", "identivyr-executor-limits"
PROGRAM = "python3 -m gate.product"
NEWLINE = b"\n"
# The form of a signed grant, header and claims. Three letters are not enough: "eyJ" is also in the random base64 of a password's SCRAM verifier.
GRANT = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}")
PLANTED_DATABASE = "identivyr-gate-executor-db-planted"
FULL_DATABASE, FULL_SIZE = "identivyr-gate-executor-db-full", "256m"


# --- The identity ------------------------------------------------------------------------------------------------


def manifests(*functions: str) -> list[dict]:
    """What these functions of the product's script write."""
    script = SOURCE / "infra/kubernetes-lab/kubernetes-lab.sh"
    made = subprocess.run(["bash", "-euo", "pipefail", "-c", f"""
        fail() {{ echo "$*" >&2; exit 1; }}
        source <(sed -n '/^python_cmd() {{/,/^}}/p; {" ".join(f"/^{f}() {{/,/^}}/p;" for f in functions)}' "$1")
        DISCOVERY_NAMESPACE={HOME} EXECUTOR_ACCOUNT={EXECUTOR} VERIFIER_ACCOUNT={VERIFIER}
        {"; echo; echo ---; ".join(f'{f} "$2"' for f in functions)} """, "-", str(script), COVERED], capture_output=True, text=True)
    if made.returncode:
        raise RuntimeError(f"the identity of the product cannot be written: {made.stderr.strip()[-300:]}")
    return [json.loads(part) for part in made.stdout.split("\n---\n")]


def kubectl(*arguments: str, item: dict | None = None) -> None:
    done = subprocess.run([os.environ["GATE_KUBECTL"], "--kubeconfig", str(work() / "admin.kubeconfig"), *arguments],
                          input=json.dumps(item) if item else None, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"kubectl {arguments[0]}: {done.stderr.strip()[-300:]}")


class Identity:
    """The product's executor on the gate's cluster, with a token of its own."""

    def __init__(self, cluster: Cluster):
        self.cluster, self.items = cluster, manifests("executor_admission", "executor_rbac")     # in the order of `executor-identity`

    def __enter__(self) -> Api:
        status, answer = self.cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": HOME}})
        if status not in (201, 409):
            raise RuntimeError(f"namespace {HOME}: {status} {answer.get('message')}")
        for item in self.items:
            kubectl("apply", "-f", "-", item=item)
        self.api = Api(self.cluster.url, self.cluster.ca, token=self.cluster.mint(EXECUTOR, HOME))
        # The API server takes a few seconds to enforce a new policy. The executor's own binding is protected by it.
        wait(lambda: POLICY in self.api.call("DELETE", f"{BINDINGS}/{EXECUTOR}?dryRun=All")[1].get("message", ""), 40, "the admission policy is not enforced", 0.5)
        return self.api

    def __exit__(self, *_) -> None:
        for item in reversed(self.items):
            kubectl("delete", "--ignore-not-found", "-f", "-", item=item)


BINDINGS = f"{RBAC}/namespaces/{COVERED}/rolebindings"


def b01(cluster: Cluster, api: Api) -> list[str]:
    namespaces = [n["metadata"]["name"] for n in cluster.expect("GET", "/api/v1/namespaces")["items"]]
    baseline = Api(cluster.url, cluster.ca, token=cluster.mint("default", WORKLOADS))
    found = measure(cluster, api, baseline, namespaces)
    return compare("the product's executor", found, expected("executor", [COVERED])) \
        + [f"the product's executor can {f}" for f in attempts(cluster, api, [COVERED])]


def b02(cluster: Cluster) -> list[str]:
    """The access verifier's identity, as B01."""
    cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": HOME}})
    items = manifests("verifier_rbac")
    try:
        for item in items:
            kubectl("apply", "-f", "-", item=item)
        api = Api(cluster.url, cluster.ca, token=cluster.mint(VERIFIER, HOME))
        namespaces = [n["metadata"]["name"] for n in cluster.expect("GET", "/api/v1/namespaces")["items"]]
        baseline = Api(cluster.url, cluster.ca, token=cluster.mint("default", WORKLOADS))
        found = measure(cluster, api, baseline, namespaces)
        problems = compare("the product's verifier", found, expected("verifier", [COVERED])) + [f"the product's verifier can {f}" for f in attempts(cluster, api, [COVERED])]
        # Of no use to the thief against the bindings: neither to read nor to delete one.
        for method in ("GET", "DELETE"):
            status, _ = api.call(method, f"{BINDINGS}/{EXECUTOR}")
            if status != 403:
                problems.append(f"{method} of a binding: {status}")
        return problems
    finally:
        for item in items:
            kubectl("delete", "--ignore-not-found", "-f", "-", item=item)


def b03(cluster: Cluster, api: Api) -> list[str]:
    """The stolen token alone, without the program. Each protected binding stays; an ordinary one can be deleted: that is the residual risk."""
    problems, ordinary = [], [account("gate-b03")]
    protected = {
        "the binding of the discovery": bind("identivyr-discovery", "Role", "gate-none", ordinary),
        "a protected name in capitals": bind("IDENTIVYR-gate-b03", "Role", "gate-none", ordinary),
        "a system name": bind("kube-gate-b03", "Role", "gate-none", ordinary),
        "a binding to a protected role": bind("gate-b03-role", "ClusterRole", "identivyr-executor-namespace", ordinary),
        "a binding of a protected account": bind("gate-b03-account", "Role", "gate-none", [account("identivyr-discovery")]),
        "a binding of an account in a protected namespace": bind("gate-b03-namespace", "Role", "gate-none", [account("any", HOME)]),
        "a binding of an account of the cluster": bind("gate-b03-system", "Role", "gate-none", [account("any", "kube-system")]),
        "a binding of two accounts": bind("gate-b03-two", "Role", "gate-none", [account("gate-b03"), account("gate-b03-other")]),
        "a binding of a person": bind("gate-b03-person", "Role", "gate-none", [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "someone"}]),
        "a binding of nobody": bind("gate-b03-nobody", "Role", "gate-none", []),
    }
    everyday = bind("gate-b03-ordinary", "Role", "gate-none", ordinary)
    try:
        for text, item in protected.items():
            name = item["metadata"]["name"]
            cluster.ensure(BINDINGS, item)
            # Also with what a deletion can carry: none of it is a way around the policy.
            for options in (None, {"kind": "DeleteOptions", "apiVersion": "v1", "gracePeriodSeconds": 0, "propagationPolicy": "Background"},
                            {"kind": "DeleteOptions", "apiVersion": "v1", "propagationPolicy": "Orphan"}):
                status, answer = api.call("DELETE", f"{BINDINGS}/{name}", options)
                if status != 403 or POLICY not in answer.get("message", ""):
                    problems.append(f"{text}: {status} {answer.get('message', '')[:120]}")
            if cluster.binding(COVERED, name) is None:
                problems.append(f"{text} is gone")
        cluster.ensure(BINDINGS, everyday)
        status, _ = api.call("DELETE", f"{BINDINGS}/gate-b03-ordinary")
        if status != 200:
            problems.append(f"control: an ordinary binding: {status}. The refusals above prove nothing")
        print("note B03: the stolen token deletes an ordinary binding of a covered namespace without any approval: a residual risk, not a passed test.")
        for kind, name in (("validatingadmissionpolicies", POLICY), ("validatingadmissionpolicybindings", POLICY)):
            status, _ = api.call("DELETE", f"/apis/admissionregistration.k8s.io/v1/{kind}/{name}")
            if status != 403:
                problems.append(f"the executor can remove its own limits: {kind} {status}")
    finally:
        for item in (*protected.values(), everyday):
            cluster.remove(BINDINGS, item["metadata"]["name"])
    return problems


# --- The database ------------------------------------------------------------------------------------------------


def kept(file, *commands: list[str]):
    """What the commands print, one after the other, on disk and mapped: after hundreds of runs it is too much for the memory."""
    for command in commands:
        subprocess.run(command, check=True, stdout=file, stderr=subprocess.PIPE)
    return mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)


def search(wanted: dict) -> tuple[list[str], str]:
    """Every byte of the server's directory, write-ahead log included, and a dump in clear of each database of the gate.
    Not the key of the server's own certificate, which has to be there (H-1)."""
    product.sql("CHECKPOINT")
    left_out = subprocess.run(["docker", "exec", product.CONTAINER, "sh", "-c", "find /var/lib/postgresql -name server.key -exec cat {} +"], check=True, capture_output=True).stdout
    if left_out != (product.directory() / "database_server_key").read_bytes():
        raise RuntimeError("server.key is not, or not only, the key of the server's certificate")
    names = product.sql("SELECT datname FROM pg_database WHERE datallowconn AND datname LIKE 'gate%'").splitlines()
    inside = ["docker", "exec", "--user", "postgres", product.CONTAINER]
    # Files without a name: nothing is left of them.
    with tempfile.TemporaryFile(dir=work()) as directory, tempfile.TemporaryFile(dir=work()) as dumps, \
            kept(directory, ["docker", "exec", product.CONTAINER, "tar", "-C", "/var/lib/postgresql", "--exclude=server.key", "-cf", "-", "."]) as raw, \
            kept(dumps, *([*inside, "pg_dump", "--inserts", "--restrict-key=gate", n] for n in names)) as plain:     # with a key of ours: pg_dump would write 63 random characters
        return found_in(wanted, {"files": raw, "dump": plain}), f"{len(raw) // 2**20} MiB of the server's directory and the dump of {len(names)} databases"


def found_in(wanted: dict, places: dict) -> list[str]:
    found = []
    for name, value in wanted.items():
        for where, held in places.items():
            if at := value.search(held) if isinstance(value, re.Pattern) else re.search(re.escape(value), held):
                # Where it is, never what it is.
                line = held[held.rfind(NEWLINE, 0, at.start()) + 1:at.start()][:60].decode(errors="replace")
                found.append(f"{name} is in the {where}, {f'after {line}' if where == 'dump' else f'byte {at.start()}'}")
    return found


def planted() -> list[str]:
    """Control, on a server of its own because its log keeps what was written: a signed grant of another run must be found, in both places."""
    usual_container = product.CONTAINER
    product.CONTAINER = os.environ["GATE_EXECUTOR_DB"] = PLANTED_DATABASE
    product.up()
    try:
        now = int(time.time())
        token = hostile.token(pki.SigningKey(work() / "planted.key"), {"iss": hostile.AUTHORITY, "aud": hostile.EXECUTOR, "jti": str(uuid.uuid4()), "iat": now, "exp": now + 60})
        product.sql("CREATE DATABASE gate_planted")
        clean, _ = search({"a signed grant": GRANT})
        product.sql(f"CREATE TABLE note (text text); INSERT INTO note VALUES ('{token}')", "gate_planted")
        found, _ = search({"a signed grant": GRANT})
        return [f"control: before anything was written, {c}" for c in clean] + ([] if len(found) == 2 else [f"control: a signed grant in the database gives only {found}"])
    finally:
        product.down()
        product.CONTAINER = os.environ["GATE_EXECUTOR_DB"] = usual_container


def s02(shared: Lab) -> list[str]:
    """What one more run leaves in the database."""
    run = Run(shared, "S02", None, 0)
    try:
        run.fixture()
        run.serve()
        run.approve()
        run.start()
        run.settle()
        if run.authority.final(run.operation["operationId"]) != "APPLIED":
            return [f"the run ended {run.authority.final(run.operation['operationId'])}: nothing to search"]
        # Without this, not finding anything could mean looking in the wrong place.
        written = {"the operation": run.operation["operationId"], "the grant's identifier": run.authority.grants[-1]["jti"]}
        there, _ = search({k: v.encode() for k, v in written.items()})
        missing = [k for k in written if not any(t.startswith(f"{k} is in the dump") for t in there)]
        if missing:
            return [f"control: {missing} not in the dump"]
        keys = {f"a line of {file.name}": max(file.read_bytes().splitlines(), key=len) for file in (shared.client, shared.signing, shared.server)}
        password = (product.directory() / "executor_db_password").read_bytes().strip()
        wanted = {"the cluster token": shared.token.read_bytes().strip(), "a private key": b"PRIVATE KEY", "the database's password": password,
                  "the password of the key stores": product.PASSWORD.encode(), "a signed grant": GRANT, **keys,
                  **{f"grant {i}": t.encode() for i, t in enumerate(run.authority.tokens)},
                  **{f"the signature of grant {i}": t.rsplit(".", 1)[1].encode() for i, t in enumerate(run.authority.tokens)}}
        found, where = search(wanted)
        print(f"     S02: {len(wanted)} secrets sought in {where}")
        return found + planted()
    finally:
        run.close()


def fill(full: bool) -> None:
    """Writes until the server's disk has no byte left, or takes that away."""
    subprocess.run(["docker", "exec", product.CONTAINER, "sh", "-c", "cat /dev/zero > /var/lib/postgresql/filler 2>/dev/null; true" if full else
                    "rm -f /var/lib/postgresql/filler"], check=True)


def refused_for_space() -> int:
    logs = subprocess.run(["docker", "logs", product.CONTAINER], capture_output=True, text=True)
    return (logs.stdout + logs.stderr).count("No space left on device")


def f08(shared: Lab) -> list[str]:
    """The disk is full before the grant; then, in another run, from the moment in which the deletion leaves."""
    problems = []
    product.CONTAINER = os.environ["GATE_EXECUTOR_DB"] = FULL_DATABASE
    product.up(FULL_SIZE)
    try:
        for number, during in enumerate((False, True)):
            text = "full from the deletion on" if during else "full from the start"
            run = Run(shared, "F08", None, number)
            try:
                run.fixture()
                run.serve()
                run.approve()
                product.database(run.directory / "ledger.db")
                before = refused_for_space()
                if during:
                    def now(e: Exchange):
                        if not is_deletion(e):
                            return False
                        fill(True)
                        return None
                    run.proxy.before = once(now)
                else:
                    fill(True)
                run.start()
                wait(lambda: refused_for_space() > before and (not during or run.deletions()), 60, f"{text}: the database never lacked space", 0.2)
                time.sleep(3)       # some more attempts of the executor against the full disk
                done = len(run.deletions())
                if during:
                    problems += [] if done == 1 else [f"{text}: {done} deletions asked"]
                else:
                    problems += [f"{text}: {p}" for p in judge(run)]
                fill(False)
                wait(lambda: run.authority.final(run.operation["operationId"]) in CONCLUDED, 40, f"{text}: no outcome once there is space again", 0.2)
                outcome, asked = run.authority.final(run.operation["operationId"]), len(run.deletions())
                left = run.cluster.binding(run.namespace, run.name)
                # An answer that could not be written down may be found again by looking, never by asking once more.
                if outcome not in (("APPLIED", "FOUND_ABSENT") if during else ("APPLIED",)) or asked != 1 or left:
                    problems.append(f"{text}: then {outcome}, {asked} deletions, the binding is {'there' if left else 'gone'}")
                print(f"     F08 {text}: {done} deletion(s) asked while there was no space; then {outcome}, {asked} in all")
            finally:
                fill(False)
                run.close()
    finally:
        product.down()
    return problems


ORDER = ["B01", "B02", "B03", "S02", "F08"]


def main() -> int:
    wanted = sys.argv[1].split(",") if len(sys.argv) > 1 else ORDER
    if unknown := [w for w in wanted if w not in ORDER]:
        sys.exit(f"no such case: {unknown}")
    started, failed = time.monotonic(), 0

    def report(case: str, function, *arguments) -> None:
        nonlocal failed
        try:
            problems = function(*arguments)
        except Exception as e:  # One broken case must not hide the others.
            problems = [f"NOT RUN: {type(e).__name__}: {e}"]
        failed += bool(problems)
        print(f"{'FAIL' if problems else 'ok  '} {case} {CASES[case]['given']}; {CASES[case]['action']}" + (": " + "; ".join(problems) if problems else ""), flush=True)
    if {"B01", "B03"} & set(wanted):
        cluster = Cluster()
        with Identity(cluster) as api:
            for case, function in (("B01", b01), ("B03", b03)):
                if case in wanted:
                    report(case, function, cluster, api)
    if "B02" in wanted:
        report("B02", b02, Cluster())
    if {"S02", "F08"} & set(wanted):
        shared = Lab(PROGRAM)
        for case, function in (("S02", s02), ("F08", f08)):
            if case in wanted:
                report(case, function, shared)
    print(f"{'FAIL' if failed else 'ok  '} {len(wanted)} cases on the product's identity and database, {failed} not as expected, {time.monotonic() - started:.0f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
