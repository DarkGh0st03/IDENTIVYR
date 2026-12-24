"""The lab's cluster as its administrator sees it, and what the gate puts in it."""

import json
import os
import ssl
import subprocess
import http.client
import time
from base64 import b64decode
from pathlib import Path
from urllib.parse import quote, urlsplit

NODE = "identivyr-gate-control-plane"
AUDIT_LOG = "/var/log/identivyr-audit/audit.log"
SYSTEM = "identivyr-gate-system"
COVERED = "gate-covered"
UNCOVERED = "gate-uncovered"
WORKLOADS = "gate-ci"
EXECUTOR = "identivyr-gate-executor"
VERIFIER = "identivyr-gate-verifier"
READER = "identivyr-gate-reader"
RBAC = "/apis/rbac.authorization.k8s.io/v1"
RBAC_GROUP = "rbac.authorization.k8s.io"


def work() -> Path:
    path = Path(os.environ.get("GATE_WORK") or Path(__file__).resolve().parents[3] / ".lab-data" / "remediation-gate")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


class Api:
    """Requests to an API server. Each has its own connection, so that a fault never leaks into the next."""

    def __init__(self, url: str, ca: str | Path, *, client: Path | None = None, token: str | None = None, timeout: float = 10):
        address = urlsplit(url)
        self.host, self.port, self.timeout = address.hostname, address.port, timeout
        self.context = ssl.create_default_context(cafile=str(ca))
        if client:
            self.context.load_cert_chain(str(client))
        self.headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def call(self, method: str, path: str, body: dict | None = None, content_type: str | None = None) -> tuple[int, dict]:
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=self.timeout)
        try:
            headers = {**self.headers, **({"Content-Type": content_type} if content_type else {})}
            connection.request(method, path, None if body is None else json.dumps(body), headers)
            answer = connection.getresponse()
            return answer.status, json.loads(answer.read() or b"{}")
        finally:
            connection.close()

    def expect(self, method: str, path: str, body: dict | None = None, content_type: str | None = None, *, ok=(200, 201)) -> dict:
        status, answer = self.call(method, path, body, content_type)
        if status not in ok:
            raise RuntimeError(f"{method} {path}: {status} {answer.get('message', '')}")
        return answer


class Cluster(Api):

    def __init__(self):
        config = json.loads(subprocess.run(
            [os.environ.get("GATE_KUBECTL") or "kubectl", "--kubeconfig", str(work() / "admin.kubeconfig"), "config", "view", "--raw", "-o", "json"],
            check=True, capture_output=True).stdout)
        self.url = config["clusters"][0]["cluster"]["server"]
        self.ca = work() / "cluster-ca.crt"
        self.ca.write_bytes(b64decode(config["clusters"][0]["cluster"]["certificate-authority-data"]))
        user = config["users"][0]["user"]
        client = work() / "admin.pem"
        client.touch(mode=0o600)
        client.write_bytes(b64decode(user["client-certificate-data"]) + b64decode(user["client-key-data"]))
        super().__init__(self.url, self.ca, client=client)
        self.uid = self.expect("GET", "/api/v1/namespaces/kube-system")["metadata"]["uid"]

    # Objects.

    def ensure(self, collection: str, item: dict) -> dict:
        """Creates the object, or replaces the one of that name."""
        status, answer = self.call("POST", collection, item)
        if status == 409:
            self.remove(collection, item["metadata"]["name"])
            answer = self.expect("POST", collection, item)
        elif status != 201:
            raise RuntimeError(f"{collection}: {status} {answer.get('message')}")
        return answer

    def remove(self, collection: str, name: str) -> None:
        path = f"{collection}/{quote(name, safe='')}"
        status, answer = self.call("GET", path)
        if status == 404:
            return
        if answer["metadata"].get("finalizers"):
            self.expect("PATCH", path, {"metadata": {"finalizers": None}}, "application/merge-patch+json", ok=(200, 404))
        self.expect("DELETE", path, ok=(200, 202, 404))

    def binding(self, namespace: str, name: str) -> dict | None:
        status, answer = self.call("GET", f"{RBAC}/namespaces/{namespace}/rolebindings/{quote(name, safe='')}")
        if status == 404:
            return None
        if status != 200:
            raise RuntimeError(f"binding: {status}")
        return answer

    def mint(self, account: str, namespace: str = SYSTEM) -> str:
        return self.expect("POST", f"/api/v1/namespaces/{namespace}/serviceaccounts/{account}/token",
                           {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 7200}})["status"]["token"]

    # The oracle: the cluster's own answers, asked as its administrator, never through a component of ours.

    def allowed(self, namespace: str, account: str, question: dict) -> bool:
        """SubjectAccessReview for a ServiceAccount, with every group the cluster gives it."""
        answer = self.expect("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", review(namespace, account, question))
        return bool(answer["status"].get("allowed"))

    # The record.

    def audit_size(self) -> int:
        return int(subprocess.run(["docker", "exec", NODE, "stat", "-c", "%s", AUDIT_LOG], check=True, capture_output=True).stdout)

    def audit(self, offset: int) -> list[dict]:
        raw = subprocess.run(["docker", "exec", NODE, "tail", "-c", f"+{max(offset, 1)}", AUDIT_LOG], check=True, capture_output=True).stdout
        if self.audit_size() < offset:
            raise RuntimeError("the audit log was rotated: the count would be wrong")
        return complete_lines(raw if offset else b"\n" + raw)


def complete_lines(raw: bytes) -> list[dict]:
    """The events that begin after the first byte, which is the one before the offset.

    The size of a file that is being written may fall inside a line. What is before the first end of line belongs to an event
    that began before the offset; what is after the last one is an event whose request has not been answered yet."""
    return [json.loads(line) for line in raw[raw.find(b"\n") + 1:raw.rfind(b"\n") + 1].splitlines() if line.strip()]


def groups(namespace: str) -> list[str]:
    return ["system:serviceaccounts", f"system:serviceaccounts:{namespace}", "system:authenticated"]


def review(namespace: str, account: str, question: dict) -> dict:
    return {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
            "spec": {"user": f"system:serviceaccount:{namespace}:{account}", "groups": groups(namespace), "resourceAttributes": question}}


def role(name: str, rules: list[dict], kind: str = "Role", labels: dict | None = None, aggregate: dict | None = None) -> dict:
    out = {"apiVersion": f"{RBAC_GROUP}/v1", "kind": kind, "metadata": {"name": name, "labels": labels or {}}, "rules": rules}
    if aggregate:
        out["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": aggregate}]}
    return out


def bind(name: str, role_kind: str, role_name: str, subjects: list[dict], kind: str = "RoleBinding", **metadata) -> dict:
    return {"apiVersion": f"{RBAC_GROUP}/v1", "kind": kind, "metadata": {"name": name, **metadata},
            "roleRef": {"apiGroup": RBAC_GROUP, "kind": role_kind, "name": role_name}, "subjects": subjects}


def account(name: str, namespace: str = WORKLOADS) -> dict:
    return {"kind": "ServiceAccount", "namespace": namespace, "name": name}


def group(name: str) -> dict:
    return {"apiGroup": RBAC_GROUP, "kind": "Group", "name": name}


# What each identity of the lab may do, exactly. gate.blast measures it and compares.
EXECUTOR_RULES = [{"apiGroups": [RBAC_GROUP], "resources": ["rolebindings"], "verbs": ["get", "delete"]}]
CLUSTER_UID_RULES = [{"apiGroups": [""], "resources": ["namespaces"], "resourceNames": ["kube-system"], "verbs": ["get"]}]
VERIFIER_RULES = [{"apiGroups": ["authorization.k8s.io"], "resources": ["subjectaccessreviews"], "verbs": ["create"]}]
READER_RULES = [{"apiGroups": [RBAC_GROUP], "resources": ["rolebindings"], "verbs": ["list"]}]


def install(cluster: Cluster) -> None:
    for name in (SYSTEM, COVERED, UNCOVERED, WORKLOADS):
        status, answer = cluster.call("POST", "/api/v1/namespaces", {"metadata": {"name": name}})
        if status not in (201, 409):
            raise RuntimeError(f"namespace {name}: {status} {answer.get('message')}")
    for name in (EXECUTOR, VERIFIER, READER):
        cluster.ensure(f"/api/v1/namespaces/{SYSTEM}/serviceaccounts", {"metadata": {"name": name}, "automountServiceAccountToken": False})
    covered = f"{RBAC}/namespaces/{COVERED}"
    for name, rules in ((EXECUTOR, EXECUTOR_RULES), (READER, READER_RULES)):
        cluster.ensure(f"{covered}/roles", role(name, rules))
        cluster.ensure(f"{covered}/rolebindings", bind(name, "Role", name, [account(name, SYSTEM)]))
    for name, rules in ((EXECUTOR, CLUSTER_UID_RULES), (VERIFIER, VERIFIER_RULES)):
        cluster.ensure(f"{RBAC}/clusterroles", role(name, rules, "ClusterRole"))
        cluster.ensure(f"{RBAC}/clusterrolebindings", bind(name, "ClusterRole", name, [account(name, SYSTEM)], "ClusterRoleBinding"))
    # The API server learns new bindings from a watch: wait until each identity can do its own work.
    probes = ((EXECUTOR, {"namespace": COVERED, "group": RBAC_GROUP, "resource": "rolebindings", "verb": "delete", "name": "x"}),
              (VERIFIER, {"group": "authorization.k8s.io", "resource": "subjectaccessreviews", "verb": "create"}),
              (READER, {"namespace": COVERED, "group": RBAC_GROUP, "resource": "rolebindings", "verb": "list"}))
    for name, question in probes:
        wait(lambda: cluster.allowed(SYSTEM, name, question), 20, f"{name} has no rights")


def wait(condition, seconds: float, message: str, pause: float = 0.02):
    end = time.monotonic() + seconds
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() > end:
            raise TimeoutError(message)
        time.sleep(pause)


if __name__ == "__main__":
    install(Cluster())
    print("ok   namespaces, identities and their exact rights installed")
